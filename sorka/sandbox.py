"""OS-level network & filesystem confinement wrapper (`sorka run --sandbox`).

On macOS: generates an ephemeral Seatbelt (`sandbox-exec -f ...`) profile that:
  - Denies ALL outbound TCP/UDP IP connections EXCEPT `localhost:<proxy_port>` (127.0.0.1 / ::1).
  - Denies ALL inbound network connections and IP socket binds.
  - Denies reading sensitive host credential directories (~/.ssh, ~/.aws, ~/.gnupg, ~/.kube, ~/.pi)
    plus the VeilCap ephemeral CA private key directory.
  - Restricts filesystem writes strictly to the working directory, temp dirs, and explicit allow-dirs.

On Linux: documents and emits the `unshare -n` + loopback/proxy forwarding equivalent (and fails
closed if `--sandbox` is requested on an unsupported platform without `--allow-unsandboxed`).
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Iterable


class SandboxError(RuntimeError):
    """Raised when OS sandboxing is unavailable or profile construction fails."""


def _validate_seatbelt_path(path: str | Path) -> str:
    """Resolve realpath and reject characters that could break Seatbelt S-expression syntax."""
    resolved = os.path.realpath(str(path))
    if any(ch in resolved for ch in ('"', "\\", "\n", "\r", "\x00", "(", ")")):
        raise SandboxError(f"unsafe path for Seatbelt profile: {resolved!r}")
    return resolved


def build_macos_seatbelt_profile(
    *,
    proxy_port: int,
    writable_dirs: Iterable[str | Path] = (),
    deny_read_dirs: Iterable[str | Path] = (),
) -> str:
    """Build a strict macOS Seatbelt (.sb) confinement profile pinned to `proxy_port`."""
    if not isinstance(proxy_port, int) or not (1 <= proxy_port <= 65535):
        raise SandboxError(f"invalid proxy port for sandbox: {proxy_port!r}")

    home = _validate_seatbelt_path(os.path.expanduser("~"))
    default_deny_reads = [
        f"{home}/.ssh",
        f"{home}/.aws",
        f"{home}/.gnupg",
        f"{home}/.kube",
        f"{home}/.pi",
    ]
    all_deny_reads: list[str] = list(default_deny_reads)
    for d in deny_read_dirs:
        p = _validate_seatbelt_path(d)
        if p not in all_deny_reads:
            all_deny_reads.append(p)

    cwd = _validate_seatbelt_path(os.getcwd())
    all_writable: list[str] = [cwd]
    for d in writable_dirs:
        p = _validate_seatbelt_path(d)
        if p not in all_writable:
            all_writable.append(p)

    # Protect both denied paths and CA root parent directories from rename() escapes (fixes R3-04)
    deny_write_protected: list[str] = []
    for d in all_deny_reads:
        if d not in deny_write_protected:
            deny_write_protected.append(d)
        parent = os.path.dirname(d)
        if os.path.basename(d) == "private" and parent and parent not in ("/", "/tmp", "/private/tmp", "/var", "/private/var"):
            if parent not in deny_write_protected:
                deny_write_protected.append(parent)

    deny_read_clauses = "\n".join(f'    (subpath "{p}")' for p in all_deny_reads)
    allow_write_clauses = "\n".join(f'    (subpath "{p}")' for p in all_writable)
    deny_write_clauses = "\n".join(f'    (subpath "{p}")' for p in deny_write_protected)

    return (
        "(version 1)\n"
        "(allow default)\n"
        "; Deny ALL network operations by default (IPv4/IPv6 TCP/UDP, Unix sockets incl. mDNSResponder/SSH_AUTH_SOCK, binds)\n"
        "(deny network*)\n"
        "; Permit ONLY TCP connections to the local VeilCap proxy port\n"
        f'(allow network-outbound (remote tcp "localhost:{proxy_port}"))\n'
        "; Protect host credentials and VeilCap ephemeral CA private keys from child inspection\n"
        "(deny file-read*\n"
        f"{deny_read_clauses}\n"
        ")\n"
        "; Restrict filesystem writes strictly to workspace, explicit temp directories, and std streams\n"
        "(deny file-write*)\n"
        "(allow file-write*\n"
        f"{allow_write_clauses}\n"
        '    (literal "/dev/null")\n'
        '    (literal "/dev/stdout")\n'
        '    (literal "/dev/stderr")\n'
        '    (literal "/dev/tty")\n'
        ")\n"
        "; Final override (SBPL last-rule-wins): forbid rename/unlink/write on protected credential & CA directories\n"
        "(deny file-write*\n"
        f"{deny_write_clauses}\n"
        ")\n"
    )


def linux_sandbox_hint(proxy_port: int) -> str:
    """Return the Linux network-namespace (`unshare -n`) confinement equivalent."""
    return (
        "On Linux, enforce raw-socket confinement using a network namespace + socat/pasta:\n"
        "  unshare --user --map-root-user --net -- \\\n"
        "    sh -c 'ip link set lo up && <bridge_unix_socket_to_127.0.0.1:"
        f"{proxy_port}> & exec <command>'\n"
        "Or run under bubblewrap (`bwrap --unshare-net ...`) with a bridged proxy Unix socket."
    )


class SandboxWrapper:
    """Context manager creating & cleaning up an ephemeral OS confinement profile."""

    def __init__(
        self,
        *,
        proxy_port: int,
        writable_dirs: Iterable[str | Path] = (),
        deny_read_dirs: Iterable[str | Path] = (),
    ) -> None:
        self.proxy_port = proxy_port
        self.writable_dirs = tuple(writable_dirs)
        self.deny_read_dirs = tuple(deny_read_dirs)
        self._profile_path: Path | None = None

    def __enter__(self) -> SandboxWrapper:
        if sys.platform != "darwin":
            raise SandboxError(
                f"--sandbox OS confinement is implemented via Seatbelt on macOS (current OS: {sys.platform}).\n"
                + linux_sandbox_hint(self.proxy_port)
            )
        sb_exec = shutil.which("sandbox-exec") or "/usr/bin/sandbox-exec"
        if not os.path.isfile(sb_exec):
            raise SandboxError(f"macOS sandbox-exec binary not found at {sb_exec!r}")

        profile = build_macos_seatbelt_profile(
            proxy_port=self.proxy_port,
            writable_dirs=self.writable_dirs,
            deny_read_dirs=self.deny_read_dirs,
        )
        fd, path = tempfile.mkstemp(prefix="veilcap_sb_", suffix=".sb")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(profile)
        except Exception:
            try:
                os.unlink(path)
            except OSError:
                pass
            raise
        self._profile_path = Path(path)
        self._sandbox_exec = sb_exec
        return self

    def wrap_command(self, command: list[str]) -> list[str]:
        if self._profile_path is None:
            raise SandboxError("SandboxWrapper must be entered before wrapping a command")
        return [self._sandbox_exec, "-f", str(self._profile_path), *command]

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        if self._profile_path is not None:
            try:
                self._profile_path.unlink(missing_ok=True)
            except OSError:
                pass
            self._profile_path = None
