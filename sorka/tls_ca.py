"""Ephemeral per-session Root CA & per-host leaf certificate generator (stdlib + openssl CLI)."""

from __future__ import annotations

import atexit
import hashlib
import ipaddress
import os
import shutil
import ssl
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Callable

from .canonical import canonicalize_hostname


class EphemeralCAError(RuntimeError):
    """Raised when ephemeral CA or leaf certificate generation fails."""


def _find_system_ca_bundle() -> Path | None:
    """Locate system CA bundle for constructing a combined trust bundle."""
    paths = ssl.get_default_verify_paths()
    candidates = [
        paths.cafile,
        paths.openssl_cafile,
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
    ]
    for cand in candidates:
        if cand and os.path.isfile(cand):
            return Path(cand)
    return None


def _run_openssl(args: list[str], *, cwd: Path | None = None) -> None:
    proc = subprocess.run(
        ["openssl", *args],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=15,
    )
    if proc.returncode != 0:
        raise EphemeralCAError(
            f"openssl {' '.join(args[:3])} failed (rc={proc.returncode}): {proc.stderr.strip()}"
        )


def _san_entry(host: str) -> str:
    """Return proper OpenSSL SAN directive (IP:<addr> or DNS:<name>) for a canonical host."""
    try:
        ip = ipaddress.ip_address(host)
        return f"IP:{ip}"
    except ValueError:
        return f"DNS:{host}"


def _safe_filename(host: str) -> str:
    return "".join(ch if ch.isalnum() or ch in ".-_" else "_" for ch in host)


class EphemeralCA:
    """Session-scoped ephemeral ECDSA P-256 Root CA with on-the-fly cached per-host leaf certs.

    Private keys are stored under `self.private_dir` (mode 0700), strictly separated from
    `self.public_dir` (`ca.crt` + `ca_bundle.pem`), allowing OS sandboxes to deny child read
    access to private key material while still trusting the public CA bundle.
    """

    def __init__(self, *, common_name: str = "Sorka Ephemeral Session CA") -> None:
        self._root_dir = Path(tempfile.mkdtemp(prefix="veilcap_ca_"))
        os.chmod(self._root_dir, 0o700)
        self.private_dir = self._root_dir / "private"
        self.public_dir = self._root_dir / "public"
        self.private_dir.mkdir(mode=0o700)
        self.public_dir.mkdir(mode=0o700)

        self.ca_key_path = self.private_dir / "ca.key"
        self.ca_cert_path = self.public_dir / "ca.crt"
        self.ca_bundle_path = self.public_dir / "ca_bundle.pem"

        self._lock = threading.Lock()
        self._leaf_cache: dict[str, tuple[Path, Path]] = {}
        self._closed = False
        self._serial_counter = 1000

        self._generate_root_ca(common_name)
        self._write_combined_bundle()
        atexit.register(self.close)

    def _generate_root_ca(self, common_name: str) -> None:
        ca_cnf = self.private_dir / "ca.cnf"
        ca_cnf.write_text(
            "[req]\n"
            "distinguished_name = dn\n"
            "x509_extensions = v3_ca\n"
            "prompt = no\n"
            "[dn]\n"
            f"CN = {common_name}\n"
            "O = Shipmate\n"
            "[v3_ca]\n"
            "subjectKeyIdentifier = hash\n"
            "authorityKeyIdentifier = keyid:always,issuer\n"
            "basicConstraints = critical, CA:TRUE, pathlen:0\n"
            "keyUsage = critical, keyCertSign, cRLSign\n",
            encoding="utf-8",
        )
        _run_openssl(
            [
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
                str(self.ca_key_path),
            ]
        )
        os.chmod(self.ca_key_path, 0o600)
        _run_openssl(
            [
                "req",
                "-x509",
                "-new",
                "-key",
                str(self.ca_key_path),
                "-sha256",
                "-days",
                "2",
                "-config",
                str(ca_cnf),
                "-out",
                str(self.ca_cert_path),
            ]
        )

    def _write_combined_bundle(self) -> None:
        parts: list[str] = []
        sys_bundle = _find_system_ca_bundle()
        if sys_bundle is not None:
            try:
                parts.append(sys_bundle.read_text(encoding="utf-8", errors="ignore").strip())
            except OSError:
                pass
        parts.append(self.ca_cert_path.read_text(encoding="utf-8").strip())
        self.ca_bundle_path.write_text("\n\n".join(p for p in parts if p) + "\n", encoding="utf-8")

    def issue_leaf_cert(self, host: str, *, extra_sans: tuple[str, ...] = ()) -> tuple[Path, Path]:
        """Issue (or return cached) `(cert_path, key_path)` for canonical `host` with proper SANs."""
        canon_host = canonicalize_hostname(host)
        cache_key = canon_host if not extra_sans else f"{canon_host}|{'|'.join(sorted(extra_sans))}"
        with self._lock:
            if self._closed:
                raise EphemeralCAError("EphemeralCA has been closed")
            cached = self._leaf_cache.get(cache_key)
            if cached is not None:
                return cached

            self._serial_counter += 1
            serial_hex = f"{self._serial_counter:08x}"
            stem = f"leaf_{_safe_filename(canon_host)}_{serial_hex}"
            key_path = self.private_dir / f"{stem}.key"
            csr_path = self.private_dir / f"{stem}.csr"
            ext_path = self.private_dir / f"{stem}.ext"
            cert_path = self.public_dir / f"{stem}.crt"

            sans = [_san_entry(canon_host)]
            for extra in extra_sans:
                entry = _san_entry(canonicalize_hostname(extra))
                if entry not in sans:
                    sans.append(entry)

            ext_path.write_text(
                "basicConstraints = critical, CA:FALSE\n"
                "keyUsage = critical, digitalSignature\n"
                "extendedKeyUsage = serverAuth\n"
                f"subjectAltName = {', '.join(sans)}\n",
                encoding="utf-8",
            )

            _run_openssl(
                [
                    "ecparam",
                    "-name",
                    "prime256v1",
                    "-genkey",
                    "-noout",
                    "-out",
                    str(key_path),
                ]
            )
            os.chmod(key_path, 0o600)
            cn_value = (
                canon_host
                if len(canon_host) <= 64
                else f"veilcap-{hashlib.sha256(canon_host.encode('ascii')).hexdigest()[:16]}"
            )
            _run_openssl(
                [
                    "req",
                    "-new",
                    "-key",
                    str(key_path),
                    "-subj",
                    f"/CN={cn_value}",
                    "-out",
                    str(csr_path),
                ]
            )
            _run_openssl(
                [
                    "x509",
                    "-req",
                    "-in",
                    str(csr_path),
                    "-CA",
                    str(self.ca_cert_path),
                    "-CAkey",
                    str(self.ca_key_path),
                    "-set_serial",
                    f"0x{serial_hex}",
                    "-days",
                    "1",
                    "-sha256",
                    "-extfile",
                    str(ext_path),
                    "-out",
                    str(cert_path),
                ]
            )
            for tmp in (csr_path, ext_path):
                try:
                    tmp.unlink()
                except OSError:
                    pass

            self._leaf_cache[cache_key] = (cert_path, key_path)
            return cert_path, key_path

    def build_server_ssl_context(
        self,
        host: str,
        *,
        sni_callback: Callable[[ssl.SSLSocket, str | None, ssl.SSLContext], int | None] | None = None,
        extra_sans: tuple[str, ...] = (),
    ) -> ssl.SSLContext:
        """Create a TLS 1.2+ server SSLContext backed by a leaf certificate signed by this CA."""
        cert_path, key_path = self.issue_leaf_cert(host, extra_sans=extra_sans)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        if sni_callback is not None:
            ctx.sni_callback = sni_callback
        return ctx

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._leaf_cache.clear()
        shutil.rmtree(self._root_dir, ignore_errors=True)
