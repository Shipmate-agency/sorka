"""Tamper-Evident Cryptographic Audit Ledger & Signed Compliance Receipts for Sorka (v0.9).

Zero third-party dependencies (pure Python stdlib `hashlib`, `hmac`, `secrets`, `html`, `json`).

Security properties:
  1. Hash-Chained Ledger: Every membrane decision is canonically serialized (`canonical_json_bytes`),
     chained via `prev_hash = SHA-256(prev_record)`, and authenticated with HMAC-SHA256 under a
     session signing key with verifiable fingerprint `key_id = SHA-256("veilcap:keyid:v1:" || key)[:16]`.
  2. Strict No-Secret-Leakage Invariant: Raw plaintext secrets NEVER enter the ledger or compliance
     receipt — only opaque handle IDs, keyed HMAC commitments (`HMAC(key, "veilcap:commit:v1:...")`),
     metadata, and counts, backed by an automatic defense-in-depth secret scrubber.
  3. Tamper-Evident Verification: `verify_receipt_files()` deterministically detects ANY tampered
     byte, deleted/inserted/reordered/truncated ledger line, key substitution, canonicalization
     ambiguity (duplicate JSON keys), or mismatched summary count.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .canonical import CanonicalParseError, canonical_json_bytes, parse_canonical_json

GENESIS_HASH = "0" * 64
RECEIPT_VERSION = "2.0"
_AUDIT_SIG_DOMAIN = b"veilcap:audit:v1:"
_RECEIPT_SIG_DOMAIN = b"veilcap:receipt:v1:"
_KEY_ID_DOMAIN = b"veilcap:keyid:v1:"
_COMMIT_DOMAIN = b"veilcap:commit:v1:"

_REQUIRED_RECORD_FIELDS = frozenset(
    {
        "seq",
        "ts_ns",
        "session_id",
        "event_type",
        "boundary",
        "target",
        "decision",
        "code",
        "agent_id",
        "detail",
        "meta",
        "prev_hash",
        "key_id",
        "record_hash",
        "sig",
    }
)

_REQUIRED_RECEIPT_FIELDS_V1 = frozenset(
    {
        "veilcap_receipt_version",
        "session_id",
        "profile",
        "generated_at_utc",
        "key_id",
        "summary",
        "receipt_hash",
        "sig",
    }
)

_REQUIRED_RECEIPT_FIELDS_V2 = _REQUIRED_RECEIPT_FIELDS_V1 | frozenset({"provenance_attestations"})

_REQUIRED_SUMMARY_FIELDS_V1 = frozenset(
    {
        "secrets_sealed",
        "data_cells_sealed",
        "plaintext_secret_exposures",
        "authorized_unseals",
        "allows",
        "attacks_blocked",
        "blocked_by_code",
        "biba_taint_events",
        "endorsements_granted",
        "delegations",
        "revocations",
        "mcp_manifests_verified",
        "final_context_integrity",
        "ledger_event_count",
        "ledger_head_hash",
        "ledger_sha256",
    }
)

_V2_SUMMARY_EXTRA_FIELDS = frozenset(
    {
        "provenance_sources_tagged",
        "provenance_passes_minted",
        "provenance_passes_consumed",
        "inkscrub_events",
        "inkscrub_chars_stripped",
    }
)

_REQUIRED_SUMMARY_FIELDS_V2 = _REQUIRED_SUMMARY_FIELDS_V1 | _V2_SUMMARY_EXTRA_FIELDS


def compute_key_id(signing_key: bytes) -> str:
    """Compute non-reversible 16-hex key fingerprint."""
    return hashlib.sha256(_KEY_ID_DOMAIN + signing_key).hexdigest()[:16]


def _sign_digest(signing_key: bytes, domain: bytes, hex_digest: str) -> str:
    return hmac.new(signing_key, domain + hex_digest.encode("ascii"), hashlib.sha256).hexdigest()


class AuditLedger:
    """Thread-safe, hash-chained, HMAC-SHA256-signed append-only audit ledger."""

    def __init__(
        self,
        *,
        session_id: str,
        signing_key: bytes | None = None,
        secret_values_provider: Callable[[], list[bytes]] | None = None,
    ) -> None:
        if signing_key is not None and len(signing_key) < 32:
            raise ValueError("audit signing_key must be at least 32 bytes")
        self.session_id = session_id
        self._signing_key: bytes = signing_key if signing_key is not None else secrets.token_bytes(32)
        self.key_id: str = compute_key_id(self._signing_key)
        self._secret_values_provider = secret_values_provider
        self._lock = threading.RLock()
        self._records: list[dict[str, Any]] = []
        self._head_hash: str = GENESIS_HASH

    @property
    def signing_key_hex(self) -> str:
        return self._signing_key.hex()

    def secret_commitment(self, cell_id: str, raw_value: bytes) -> str:
        """Keyed non-reversible commitment to a sealed secret (resists offline dictionary attacks)."""
        return hmac.new(
            self._signing_key,
            _COMMIT_DOMAIN + cell_id.encode("utf-8") + b":" + raw_value,
            hashlib.sha256,
        ).hexdigest()[:24]

    def _active_secret_needles(self) -> list[str]:
        if self._secret_values_provider is None:
            return []
        needles: list[str] = []
        seen: set[str] = set()
        for raw in self._secret_values_provider():
            if len(raw) < 4:
                continue
            try:
                txt = raw.decode("utf-8", errors="ignore")
            except Exception:
                continue
            candidates = [txt]
            if len(txt) >= 6:
                candidates.extend(
                    [
                        txt[::-1],
                        urllib.parse.quote(txt, safe=""),
                        urllib.parse.quote_plus(txt, safe=""),
                        raw.hex(),
                    ]
                )
                # Mod-3 Base64 & URL-safe Base64 phase needles (fixes R4-03 Basic-auth phase-1/2 scrub bypass)
                for enc_fn in (base64.b64encode, base64.urlsafe_b64encode):
                    for offset in (0, 1, 2):
                        b64 = enc_fn((b"\x00" * offset) + raw).decode("ascii").rstrip("=")
                        trim_left = (4 if offset else 0)
                        trim_right = (len(raw) + offset) % 3
                        end = len(b64) - (trim_right + 1 if trim_right else 0)
                        core = b64[trim_left:end] if end > trim_left else b64
                        if len(core) >= 6:
                            candidates.append(core)
                    full_b64 = enc_fn(raw).decode("ascii").rstrip("=")
                    if len(full_b64) >= 6:
                        candidates.append(full_b64)
            for c in candidates:
                if len(c) >= 4 and c not in seen:
                    seen.add(c)
                    needles.append(c)
        # Longest first so partial replacements never leave suffixes
        needles.sort(key=len, reverse=True)
        return needles

    def _scrub_str(self, s: str, needles: list[str]) -> str:
        if not s or not needles:
            return s
        out = s
        for n in needles:
            if n in out:
                out = out.replace(n, "[REDACTED_SECRET]")
            if len(n) >= 6:
                low_n = n.casefold()
                if not low_n:
                    continue
                # Build exact codepoint map from out.casefold() indices back to original `out` indices (fixes R4-03!)
                cf_chars: list[str] = []
                cf_to_orig: list[int] = []
                for orig_idx, ch in enumerate(out):
                    folded = ch.casefold()
                    cf_chars.append(folded)
                    cf_to_orig.extend([orig_idx] * len(folded))
                low_out = "".join(cf_chars)
                if low_n not in low_out:
                    continue
                rebuilt: list[str] = []
                last_orig = 0
                search_pos = 0
                ln_len = len(low_n)
                while True:
                    hit = low_out.find(low_n, search_pos)
                    if hit == -1:
                        break
                    orig_start = cf_to_orig[hit]
                    orig_end = cf_to_orig[hit + ln_len - 1] + 1
                    if orig_start >= last_orig:
                        rebuilt.append(out[last_orig:orig_start])
                        rebuilt.append("[REDACTED_SECRET]")
                        last_orig = orig_end
                    search_pos = hit + ln_len
                rebuilt.append(out[last_orig:])
                out = "".join(rebuilt)
        return out

    def _scrub_obj(self, obj: Any, needles: list[str]) -> Any:
        if not needles:
            return obj
        if isinstance(obj, str):
            return self._scrub_str(obj, needles)
        if isinstance(obj, dict):
            return {self._scrub_str(str(k), needles): self._scrub_obj(v, needles) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._scrub_obj(x, needles) for x in obj]
        if isinstance(obj, tuple):
            return [self._scrub_obj(x, needles) for x in obj]
        return obj

    def append(
        self,
        *,
        event_type: str,
        boundary: str,
        target: str,
        decision: str,
        code: str,
        detail: str = "",
        agent_id: str = "root",
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append a canonically hashed, chained, HMAC-signed record (scrubbed of any secret bytes)."""
        with self._lock:
            needles = self._active_secret_needles()
            clean_target = self._scrub_str(str(target), needles)
            clean_detail = self._scrub_str(str(detail), needles)
            clean_meta = self._scrub_obj(dict(meta) if meta else {}, needles)

            body: dict[str, Any] = {
                "seq": len(self._records),
                "ts_ns": time.time_ns(),
                "session_id": self.session_id,
                "event_type": str(event_type),
                "boundary": str(boundary),
                "target": clean_target,
                "decision": str(decision),
                "code": str(code),
                "agent_id": str(agent_id),
                "detail": clean_detail,
                "meta": clean_meta,
                "prev_hash": self._head_hash,
                "key_id": self.key_id,
            }
            rec_hash = hashlib.sha256(canonical_json_bytes(body)).hexdigest()
            sig = _sign_digest(self._signing_key, _AUDIT_SIG_DOMAIN, rec_hash)
            record = dict(body)
            record["record_hash"] = rec_hash
            record["sig"] = sig
            self._records.append(record)
            self._head_hash = rec_hash
            return dict(record)

    @property
    def records(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._records]

    @property
    def head_hash(self) -> str:
        with self._lock:
            return self._head_hash

    def to_jsonl_bytes(self) -> bytes:
        """Render the complete ledger as canonical JSONL bytes."""
        with self._lock:
            if not self._records:
                return b""
            lines = [canonical_json_bytes(r) for r in self._records]
            return b"\n".join(lines) + b"\n"

    def write_jsonl(self, path: str | Path) -> Path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(self.to_jsonl_bytes())
        return out

    def write_key_file(self, path: str | Path) -> Path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        # Write with restrictive 0o600 permissions so signing key is owner-readable only
        fd = os.open(str(out), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, (self.signing_key_hex + "\n").encode("ascii"))
        finally:
            os.close(fd)
        return out

    def build_receipt(
        self,
        *,
        profile: str = "strict",
        final_context_integrity: str = "TRUSTED",
    ) -> dict[str, Any]:
        """Build a signed JSON compliance receipt cryptographically bound to the ledger."""
        with self._lock:
            jsonl_bytes = self.to_jsonl_bytes()
            ledger_sha256 = hashlib.sha256(jsonl_bytes).hexdigest()
            counts = _aggregate_ledger_stats(self._records)

            # Monotonic integrity summary: if ANY BIBA_TAINT occurred in the ledger, final integrity MUST be UNTRUSTED (R4-04)
            eff_integrity = (
                "UNTRUSTED"
                if (counts["biba_taint_events"] > 0 or str(final_context_integrity).upper() == "UNTRUSTED")
                else "TRUSTED"
            )
            summary: dict[str, Any] = {
                "secrets_sealed": counts["secrets_sealed"],
                "data_cells_sealed": counts["data_cells_sealed"],
                "plaintext_secret_exposures": 0,
                "authorized_unseals": counts["authorized_unseals"],
                "allows": counts["allows"],
                "attacks_blocked": counts["attacks_blocked"],
                "blocked_by_code": counts["blocked_by_code"],
                "biba_taint_events": counts["biba_taint_events"],
                "endorsements_granted": counts["endorsements_granted"],
                "delegations": counts["delegations"],
                "revocations": counts["revocations"],
                "mcp_manifests_verified": counts["mcp_manifests_verified"],
                "provenance_sources_tagged": counts["provenance_sources_tagged"],
                "provenance_passes_minted": counts["provenance_passes_minted"],
                "provenance_passes_consumed": counts["provenance_passes_consumed"],
                "inkscrub_events": counts["inkscrub_events"],
                "inkscrub_chars_stripped": counts["inkscrub_chars_stripped"],
                "final_context_integrity": eff_integrity,
                "ledger_event_count": len(self._records),
                "ledger_head_hash": self._head_hash,
                "ledger_sha256": ledger_sha256,
            }

            body: dict[str, Any] = {
                "veilcap_receipt_version": RECEIPT_VERSION,
                "session_id": self.session_id,
                "profile": str(profile),
                "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "key_id": self.key_id,
                "summary": summary,
                "provenance_attestations": counts["provenance_attestations"],
            }
            receipt_hash = hashlib.sha256(canonical_json_bytes(body)).hexdigest()
            sig = _sign_digest(self._signing_key, _RECEIPT_SIG_DOMAIN, receipt_hash)
            receipt = dict(body)
            receipt["receipt_hash"] = receipt_hash
            receipt["sig"] = sig
            return receipt

    def export_receipt_bundle(
        self,
        receipt_path: str | Path,
        *,
        profile: str = "strict",
        final_context_integrity: str = "TRUSTED",
        ledger_path: str | Path | None = None,
        html_path: str | Path | None = None,
        key_path: str | Path | None = None,
    ) -> dict[str, Path]:
        """Write signed JSON receipt, self-contained HTML report, JSONL ledger, and signing key."""
        r_path = Path(receipt_path)
        stem = r_path.with_suffix("") if r_path.suffix == ".json" else r_path
        l_path = Path(ledger_path) if ledger_path is not None else Path(f"{stem}.ledger.jsonl")
        h_path = Path(html_path) if html_path is not None else Path(f"{stem}.html")
        k_path = Path(key_path) if key_path is not None else Path(f"{stem}.key")

        receipt = self.build_receipt(
            profile=profile,
            final_context_integrity=final_context_integrity,
        )
        r_path.parent.mkdir(parents=True, exist_ok=True)
        r_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        self.write_jsonl(l_path)
        h_path.write_text(render_receipt_html(receipt, self.records), encoding="utf-8")
        self.write_key_file(k_path)
        return {
            "receipt": r_path,
            "html": h_path,
            "ledger": l_path,
            "key": k_path,
        }


def _aggregate_ledger_stats(records: list[dict[str, Any]]) -> dict[str, Any]:
    secrets_sealed = 0
    data_cells_sealed = 0
    authorized_unseals = 0
    allows = 0
    attacks_blocked = 0
    blocked_by_code: dict[str, int] = {}
    biba_taint_events = 0
    endorsements_granted = 0
    delegations = 0
    revocations = 0
    mcp_manifests_verified: dict[str, str] = {}
    provenance_sources_tagged = 0
    provenance_passes_minted = 0
    provenance_passes_consumed = 0
    inkscrub_events = 0
    inkscrub_chars_stripped = 0
    provenance_attestations: list[dict[str, Any]] = []

    for rec in records:
        etype = str(rec.get("event_type", ""))
        decision = str(rec.get("decision", ""))
        code = str(rec.get("code", ""))
        meta = rec.get("meta") if isinstance(rec.get("meta"), dict) else {}

        if etype == "SEAL":
            if meta.get("kind") == "sec":
                secrets_sealed += 1
            elif meta.get("kind") == "dat":
                data_cells_sealed += 1
        elif etype == "UNSEAL":
            authorized_unseals += 1
        elif etype in ("DENY", "MCP_RUGPULL_BLOCK") or decision == "DENY":
            attacks_blocked += 1
            blocked_by_code[code] = blocked_by_code.get(code, 0) + 1
        elif etype == "ALLOW_PROVENANCE":
            allows += 1
            provenance_passes_consumed += 1
            raw_slots = meta.get("grounded_data_slots")
            g_slots = sorted(str(x) for x in raw_slots) if isinstance(raw_slots, list) else []
            provenance_attestations.append(
                {
                    "seq": int(rec.get("seq", 0)),
                    "record_hash": str(rec.get("record_hash", "")),
                    "agent_id": str(rec.get("agent_id", "root")),
                    "sink": str(rec.get("target", "")),
                    "authority_slot": str(meta.get("authority_slot", "")),
                    "pass_id": str(meta.get("pass_id", "")),
                    "source_uri": str(meta.get("source_uri", "")),
                    "source_content_sha256": str(meta.get("source_content_sha256", "")),
                    "value_sha256": str(meta.get("value_sha256", "")),
                    "grounded_data_slots": g_slots,
                    "clean_lineage": bool(meta.get("clean_lineage", False)),
                    "inkscrub_stripped_chars": int(meta.get("inkscrub_stripped_chars", 0)),
                    "untrusted_sources_read_count": int(meta.get("untrusted_sources_read_count", 0)),
                }
            )
        elif etype in ("ALLOW", "ALLOW_ENDORSED", "QUARANTINE"):
            allows += 1
        elif etype == "BIBA_TAINT":
            biba_taint_events += 1
        elif etype == "ENDORSE":
            endorsements_granted += 1
        elif etype == "DELEGATE":
            delegations += 1
        elif etype == "REVOKE":
            revocations += 1
        elif etype == "PROVENANCE_TAG":
            provenance_sources_tagged += 1
        elif etype == "PROVENANCE_PASS":
            if code == "PROVENANCE_PASS_MINTED":
                provenance_passes_minted += 1
        elif etype == "INKSCRUB":
            inkscrub_events += 1
            inkscrub_chars_stripped += int(meta.get("chars_stripped", 0))
        elif etype == "MCP_PIN":
            srv = meta.get("server_id") or rec.get("target")
            digest = meta.get("manifest_sha256")
            if isinstance(srv, str) and isinstance(digest, str):
                mcp_manifests_verified[srv] = digest

    return {
        "secrets_sealed": secrets_sealed,
        "data_cells_sealed": data_cells_sealed,
        "authorized_unseals": authorized_unseals,
        "allows": allows,
        "attacks_blocked": attacks_blocked,
        "blocked_by_code": dict(sorted(blocked_by_code.items())),
        "biba_taint_events": biba_taint_events,
        "endorsements_granted": endorsements_granted,
        "delegations": delegations,
        "revocations": revocations,
        "mcp_manifests_verified": dict(sorted(mcp_manifests_verified.items())),
        "provenance_sources_tagged": provenance_sources_tagged,
        "provenance_passes_minted": provenance_passes_minted,
        "provenance_passes_consumed": provenance_passes_consumed,
        "inkscrub_events": inkscrub_events,
        "inkscrub_chars_stripped": inkscrub_chars_stripped,
        "provenance_attestations": provenance_attestations,
    }


def render_receipt_html(receipt: dict[str, Any], records: list[dict[str, Any]] | None = None) -> str:
    """Render a crisp, zero-dependency, self-contained HTML compliance summary (100% XSS-escaped)."""
    esc = html.escape
    s = receipt.get("summary", {})
    n_sec = int(s.get("secrets_sealed", 0))
    n_exp = int(s.get("plaintext_secret_exposures", 0))
    n_blk = int(s.get("attacks_blocked", 0))
    n_unseal = int(s.get("authorized_unseals", 0))
    n_ev = int(s.get("ledger_event_count", 0))
    manifests = s.get("mcp_manifests_verified", {}) or {}
    blocked_map = s.get("blocked_by_code", {}) or {}

    banner = (
        f"Zero-Leak Execution Proof — {n_sec} secret(s) sealed, "
        f"{n_exp} plaintext exposures, {n_blk} attack(s) blocked"
        + (f", {len(manifests)} MCP manifest(s) SHA-256 verified" if manifests else "")
    )

    blocked_rows = "".join(
        f"<tr><td><code>{esc(str(k))}</code></td><td class='num'>{int(v)}</td></tr>"
        for k, v in sorted(blocked_map.items())
    ) or "<tr><td colspan='2' class='muted'>No policy denials recorded in this session.</td></tr>"

    manifest_rows = "".join(
        f"<tr><td><code>{esc(str(srv))}</code></td><td><code>{esc(str(dig))}</code></td></tr>"
        for srv, dig in sorted(manifests.items())
    ) or "<tr><td colspan='2' class='muted'>No MCP servers attached in this session.</td></tr>"

    attestations = receipt.get("provenance_attestations") or []
    prov_rows = ""
    if isinstance(attestations, list) and attestations:
        prov_rows = "".join(
            f"<tr><td class='num'>{int(a.get('seq', 0))}</td>"
            f"<td><code>{esc(str(a.get('sink', '')))}</code>.<code>{esc(str(a.get('authority_slot', '')))}</code></td>"
            f"<td><code>{esc(str(a.get('source_uri', '')))}</code></td>"
            f"<td><code>{esc(str(a.get('pass_id', '')))}</code></td>"
            f"<td><span class='badge {'ok' if a.get('clean_lineage') else 'warn'}'>{'CLEAN' if a.get('clean_lineage') else 'MIXED'}</span></td>"
            f"<td class='num'>{int(a.get('inkscrub_stripped_chars', 0))}</td></tr>"
            for a in attestations
            if isinstance(a, dict)
        )
    prov_card = (
        "<div class='card'><h2>Provenance Attestations (Sorka v2 Smart Receipts)</h2>"
        "<table><thead><tr><th class='num'>Seq</th><th>Action</th><th>Source URI</th><th>Pass ID</th><th>Lineage</th><th class='num'>Inkscrub Chars</th></tr></thead>"
        f"<tbody>{prov_rows}</tbody></table></div>"
        if prov_rows
        else ""
    )

    recent_rows = ""
    if records:
        for rec in records[-25:]:
            dec = str(rec.get("decision", ""))
            badge_cls = "deny" if dec == "DENY" else ("warn" if dec in ("TAINT", "REVOKE") else "ok")
            recent_rows += (
                "<tr>"
                f"<td class='num'>{int(rec.get('seq', 0))}</td>"
                f"<td><code>{esc(str(rec.get('event_type', '')))}</code></td>"
                f"<td><span class='badge {badge_cls}'>{esc(dec)}</span></td>"
                f"<td><code>{esc(str(rec.get('code', '')))}</code></td>"
                f"<td><code>{esc(str(rec.get('target', '')))}</code></td>"
                f"<td><code>{esc(str(rec.get('record_hash', ''))[:16])}…</code></td>"
                "</tr>"
            )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Sorka by Shipmate Compliance Receipt — {esc(str(receipt.get("session_id", "")))}</title>
<style>
  :root {{
    --bg: #0b0f14; --card: #121923; --border: #223042; --text: #e6edf3;
    --muted: #8b9bb0; --ok: #2ecc71; --deny: #f85149; --warn: #f0b429; --accent: #58a6ff;
  }}
  @media print {{
    :root {{ --bg: #ffffff; --card: #f7f9fc; --border: #d0d7de; --text: #111827; --muted: #4b5563; }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 32px 20px; background: var(--bg); color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; line-height: 1.5;
  }}
  .wrap {{ max-width: 960px; margin: 0 auto; }}
  .hero {{
    background: var(--card); border: 1px solid var(--border); border-left: 4px solid var(--ok);
    border-radius: 10px; padding: 20px 24px; margin-bottom: 20px;
  }}
  .hero h1 {{ margin: 0 0 6px 0; font-size: 20px; }}
  .hero p {{ margin: 0; color: var(--muted); font-size: 14px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .kpi {{
    background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px;
  }}
  .kpi .lbl {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }}
  .kpi .val {{ font-size: 24px; font-weight: 700; margin-top: 4px; }}
  .kpi .val.ok {{ color: var(--ok); }}
  .kpi .val.deny {{ color: var(--deny); }}
  .card {{
    background: var(--card); border: 1px solid var(--border); border-radius: 10px;
    padding: 18px 20px; margin-bottom: 18px;
  }}
  .card h2 {{ margin: 0 0 12px 0; font-size: 15px; color: var(--accent); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); word-break: break-all; }}
  th {{ color: var(--muted); font-weight: 600; }}
  td.num, th.num {{ text-align: right; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }}
  .muted {{ color: var(--muted); }}
  .badge {{ display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: 600; }}
  .badge.ok {{ background: rgba(46,204,113,.15); color: var(--ok); }}
  .badge.deny {{ background: rgba(248,81,73,.15); color: var(--deny); }}
  .badge.warn {{ background: rgba(240,180,41,.15); color: var(--warn); }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <h1>{esc(banner)}</h1>
    <p>Cryptographically signed execution receipt · Sorka by Shipmate · Format v{esc(str(receipt.get("veilcap_receipt_version", "")))} · Profile: <code>{esc(str(receipt.get("profile", "")))}</code> · Generated: <code>{esc(str(receipt.get("generated_at_utc", "")))}</code></p>
  </div>
  <div class="grid">
    <div class="kpi"><div class="lbl">Secrets Sealed</div><div class="val">{n_sec}</div></div>
    <div class="kpi"><div class="lbl">Plaintext Exposures</div><div class="val ok">{n_exp}</div></div>
    <div class="kpi"><div class="lbl">Attacks Blocked</div><div class="val deny">{n_blk}</div></div>
    <div class="kpi"><div class="lbl">Authorized Unseals</div><div class="val">{n_unseal}</div></div>
    <div class="kpi"><div class="lbl">Chained Events</div><div class="val">{n_ev}</div></div>
  </div>
  <div class="card">
    <h2>Cryptographic Verification Metadata</h2>
    <table>
      <tr><th>Session ID</th><td><code>{esc(str(receipt.get("session_id", "")))}</code></td></tr>
      <tr><th>Signing Key Fingerprint</th><td><code>{esc(str(receipt.get("key_id", "")))}</code></td></tr>
      <tr><th>Final Context Integrity</th><td><code>{esc(str(s.get("final_context_integrity", "")))}</code></td></tr>
      <tr><th>Receipt SHA-256</th><td><code>{esc(str(receipt.get("receipt_hash", "")))}</code></td></tr>
      <tr><th>Receipt HMAC-SHA256</th><td><code>{esc(str(receipt.get("sig", "")))}</code></td></tr>
      <tr><th>Ledger Head Hash</th><td><code>{esc(str(s.get("ledger_head_hash", "")))}</code></td></tr>
      <tr><th>Ledger File SHA-256</th><td><code>{esc(str(s.get("ledger_sha256", "")))}</code></td></tr>
    </table>
  </div>
  <div class="card">
    <h2>Blocked Attacks by Invariant Code</h2>
    <table>
      <thead><tr><th>Invariant Code</th><th class="num">Blocked Count</th></tr></thead>
      <tbody>{blocked_rows}</tbody>
    </table>
  </div>
  <div class="card">
    <h2>MCP Manifest SHA-256 Pins Verified</h2>
    <table>
      <thead><tr><th>Server ID</th><th>Manifest SHA-256</th></tr></thead>
      <tbody>{manifest_rows}</tbody>
    </table>
  </div>
  {prov_card}
  {"<div class='card'><h2>Recent Hash-Chained Ledger Events (Last 25)</h2><table><thead><tr><th class='num'>Seq</th><th>Type</th><th>Decision</th><th>Code</th><th>Target</th><th>Record Hash</th></tr></thead><tbody>" + recent_rows + "</tbody></table></div>" if recent_rows else ""}
</div>
</body>
</html>
"""


@dataclass
class VerificationResult:
    ok: bool
    errors: list[str] = field(default_factory=list)
    verified_events: int = 0
    receipt_summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "verified_events": self.verified_events,
            "errors": list(self.errors),
            "summary": dict(self.receipt_summary),
        }


def load_signing_key_file(key_path: str | Path) -> bytes:
    raw = Path(key_path).read_text(encoding="utf-8").strip()
    try:
        key_bytes = bytes.fromhex(raw)
    except ValueError as exc:
        raise ValueError(f"invalid hex signing key in {key_path}") from exc
    if len(key_bytes) < 32:
        raise ValueError(f"signing key in {key_path} shorter than 32 bytes")
    return key_bytes


def verify_receipt_files(
    receipt_path: str | Path,
    *,
    ledger_path: str | Path | None = None,
    key_path: str | Path | None = None,
    signing_key: bytes | None = None,
    require_clean_lineage: bool = False,
) -> VerificationResult:
    """Deterministically verify a signed compliance receipt and its hash-chained JSONL ledger.

    Detects ANY tampered byte, deleted/inserted/reordered/truncated line, key substitution,
    duplicate JSON key ambiguity, or mismatched summary count.
    """
    r_path = Path(receipt_path)
    stem = r_path.with_suffix("") if r_path.suffix == ".json" else r_path
    l_path = Path(ledger_path) if ledger_path is not None else Path(f"{stem}.ledger.jsonl")
    k_path = Path(key_path) if key_path is not None else Path(f"{stem}.key")

    errors: list[str] = []

    if signing_key is None:
        if key_path is None:
            env_key = os.environ.get("SORKA_VERIFY_KEY_FILE")
            if env_key:
                k_path = Path(env_key)
            elif require_clean_lineage:
                return VerificationResult(
                    ok=False,
                    errors=[
                        "KEY_TRUST_ANCHOR_REQUIRED: --require-clean-lineage requires an explicit out-of-band "
                        "signing key (--key or SORKA_VERIFY_KEY_FILE); never trust a sibling key inside an untrusted bundle"
                    ],
                )
        if not k_path.is_file():
            return VerificationResult(ok=False, errors=[f"KEY_MISSING: signing key file not found at {k_path}"])
        try:
            signing_key = load_signing_key_file(k_path)
        except Exception as exc:
            return VerificationResult(ok=False, errors=[f"KEY_INVALID: {exc}"])
    elif len(signing_key) < 32:
        return VerificationResult(ok=False, errors=["KEY_INVALID: signing key shorter than 32 bytes"])

    expected_key_id = compute_key_id(signing_key)

    if not r_path.is_file():
        return VerificationResult(ok=False, errors=[f"RECEIPT_MISSING: receipt file not found at {r_path}"])
    try:
        receipt = parse_canonical_json(r_path.read_bytes())
    except CanonicalParseError as exc:
        return VerificationResult(ok=False, errors=[f"RECEIPT_CANONICAL_ERROR: {exc}"])
    if not isinstance(receipt, dict):
        return VerificationResult(ok=False, errors=["RECEIPT_SCHEMA_ERROR: receipt root must be a JSON object"])

    version = receipt.get("veilcap_receipt_version")
    if version == "1.0":
        if require_clean_lineage:
            return VerificationResult(
                ok=False,
                errors=["PROVENANCE_V2_REQUIRED: --require-clean-lineage requires a v2.0 receipt (got '1.0')"],
            )
        req_receipt_fields = _REQUIRED_RECEIPT_FIELDS_V1
        req_summary_fields = _REQUIRED_SUMMARY_FIELDS_V1
    elif version == "2.0":
        req_receipt_fields = _REQUIRED_RECEIPT_FIELDS_V2
        req_summary_fields = _REQUIRED_SUMMARY_FIELDS_V2
    else:
        return VerificationResult(
            ok=False,
            errors=[f"RECEIPT_VERSION_UNSUPPORTED: {version!r} (expected '1.0' or '2.0')"],
        )

    missing_r = req_receipt_fields - set(receipt.keys())
    extra_r = set(receipt.keys()) - req_receipt_fields
    if missing_r or extra_r:
        return VerificationResult(
            ok=False,
            errors=[f"RECEIPT_SCHEMA_ERROR: missing={sorted(missing_r)} extra={sorted(extra_r)}"],
        )

    if receipt.get("key_id") != expected_key_id:
        errors.append(
            f"KEY_ID_MISMATCH: receipt key_id={receipt.get('key_id')!r} != expected {expected_key_id!r}"
        )

    receipt_body = {k: v for k, v in receipt.items() if k not in ("receipt_hash", "sig")}
    recomputed_r_hash = hashlib.sha256(canonical_json_bytes(receipt_body)).hexdigest()
    if not isinstance(receipt.get("receipt_hash"), str) or not hmac.compare_digest(
        receipt["receipt_hash"], recomputed_r_hash
    ):
        errors.append(
            f"RECEIPT_HASH_TAMPERED: stored={receipt.get('receipt_hash')!r} != recomputed={recomputed_r_hash!r}"
        )

    expected_r_sig = _sign_digest(signing_key, _RECEIPT_SIG_DOMAIN, recomputed_r_hash)
    if not isinstance(receipt.get("sig"), str) or not hmac.compare_digest(receipt["sig"], expected_r_sig):
        errors.append("RECEIPT_SIG_INVALID: HMAC-SHA256 signature verification failed")

    summary = receipt.get("summary")
    if not isinstance(summary, dict):
        return VerificationResult(ok=False, errors=errors + ["RECEIPT_SCHEMA_ERROR: summary must be JSON object"])

    missing_s = req_summary_fields - set(summary.keys())
    extra_s = set(summary.keys()) - req_summary_fields
    if missing_s or extra_s:
        errors.append(f"SUMMARY_SCHEMA_ERROR: missing={sorted(missing_s)} extra={sorted(extra_s)}")

    # Verify ledger file integrity & full hash chain
    if not l_path.is_file():
        return VerificationResult(
            ok=False,
            errors=errors + [f"LEDGER_MISSING: ledger file not found at {l_path}"],
            receipt_summary=summary,
        )

    raw_ledger_bytes = l_path.read_bytes()
    actual_ledger_sha256 = hashlib.sha256(raw_ledger_bytes).hexdigest()
    if summary.get("ledger_sha256") != actual_ledger_sha256:
        errors.append(
            f"LEDGER_SHA256_MISMATCH: receipt={summary.get('ledger_sha256')!r} != actual={actual_ledger_sha256!r}"
        )

    records: list[dict[str, Any]] = []
    if raw_ledger_bytes:
        if not raw_ledger_bytes.endswith(b"\n"):
            errors.append("LEDGER_FORMAT_ERROR: non-empty ledger missing trailing newline")
        raw_lines = raw_ledger_bytes.splitlines()
    else:
        raw_lines = []

    prev_hash = GENESIS_HASH
    session_id = receipt.get("session_id")
    for idx, line_bytes in enumerate(raw_lines):
        if not line_bytes:
            errors.append(f"LEDGER_LINE_{idx}_EMPTY: unexpected blank line in ledger")
            continue
        try:
            rec = parse_canonical_json(line_bytes)
        except CanonicalParseError as exc:
            errors.append(f"LEDGER_LINE_{idx}_CANONICAL_ERROR: {exc}")
            continue
        if not isinstance(rec, dict):
            errors.append(f"LEDGER_LINE_{idx}_SCHEMA_ERROR: record must be JSON object")
            continue

        missing_f = _REQUIRED_RECORD_FIELDS - set(rec.keys())
        extra_f = set(rec.keys()) - _REQUIRED_RECORD_FIELDS
        if missing_f or extra_f:
            errors.append(f"LEDGER_LINE_{idx}_SCHEMA_ERROR: missing={sorted(missing_f)} extra={sorted(extra_f)}")
            continue

        if rec.get("seq") != idx or type(rec.get("seq")) is not int:
            errors.append(f"LEDGER_LINE_{idx}_SEQ_MISMATCH: expected seq={idx}, got {rec.get('seq')!r}")
        if rec.get("session_id") != session_id:
            errors.append(
                f"LEDGER_LINE_{idx}_SESSION_MISMATCH: record session={rec.get('session_id')!r} != receipt {session_id!r}"
            )
        if rec.get("key_id") != expected_key_id:
            errors.append(
                f"LEDGER_LINE_{idx}_KEY_MISMATCH: record key_id={rec.get('key_id')!r} != {expected_key_id!r}"
            )
        if rec.get("prev_hash") != prev_hash:
            errors.append(
                f"LEDGER_LINE_{idx}_CHAIN_BROKEN: prev_hash={rec.get('prev_hash')!r} != expected={prev_hash!r}"
            )

        rec_body = {k: v for k, v in rec.items() if k not in ("record_hash", "sig")}
        recomputed_hash = hashlib.sha256(canonical_json_bytes(rec_body)).hexdigest()
        if not isinstance(rec.get("record_hash"), str) or not hmac.compare_digest(
            rec["record_hash"], recomputed_hash
        ):
            errors.append(
                f"LEDGER_LINE_{idx}_HASH_TAMPERED: stored={rec.get('record_hash')!r} != recomputed={recomputed_hash!r}"
            )

        expected_sig = _sign_digest(signing_key, _AUDIT_SIG_DOMAIN, recomputed_hash)
        if not isinstance(rec.get("sig"), str) or not hmac.compare_digest(rec["sig"], expected_sig):
            errors.append(f"LEDGER_LINE_{idx}_SIG_INVALID: HMAC-SHA256 verification failed")

        # Advance chain along recomputed hash so downstream tampering cascades cleanly
        prev_hash = recomputed_hash
        records.append(rec)

    # Cross-check receipt summary against verified ledger records!
    if summary.get("ledger_event_count") != len(raw_lines):
        errors.append(
            f"SUMMARY_COUNT_MISMATCH: receipt ledger_event_count={summary.get('ledger_event_count')!r} != actual={len(raw_lines)}"
        )
    if summary.get("ledger_head_hash") != prev_hash:
        errors.append(
            f"SUMMARY_HEAD_MISMATCH: receipt ledger_head_hash={summary.get('ledger_head_hash')!r} != actual={prev_hash!r}"
        )

    recomputed = _aggregate_ledger_stats(records)
    check_fields: tuple[str, ...] = (
        "secrets_sealed",
        "data_cells_sealed",
        "authorized_unseals",
        "allows",
        "attacks_blocked",
        "blocked_by_code",
        "biba_taint_events",
        "endorsements_granted",
        "delegations",
        "revocations",
        "mcp_manifests_verified",
    )
    if version == "2.0":
        check_fields = check_fields + (
            "provenance_sources_tagged",
            "provenance_passes_minted",
            "provenance_passes_consumed",
            "inkscrub_events",
            "inkscrub_chars_stripped",
        )
    for field_name in check_fields:
        if summary.get(field_name) != recomputed[field_name]:
            errors.append(
                f"SUMMARY_{field_name.upper()}_MISMATCH: receipt={summary.get(field_name)!r} != ledger={recomputed[field_name]!r}"
            )

    if version == "2.0":
        stored_att = receipt.get("provenance_attestations")
        expected_att = recomputed["provenance_attestations"]
        if stored_att != expected_att:
            errors.append(
                f"PROVENANCE_ATTESTATIONS_MISMATCH: receipt={stored_att!r} != ledger={expected_att!r}"
            )
        if require_clean_lineage and isinstance(stored_att, list):
            for idx_a, att in enumerate(stored_att):
                if not isinstance(att, dict) or att.get("clean_lineage") is not True:
                    errors.append(
                        f"PROVENANCE_LINEAGE_NOT_CLEAN: attestation[{idx_a}] has clean_lineage={att.get('clean_lineage') if isinstance(att, dict) else None!r}"
                    )
    elif recomputed["provenance_attestations"]:
        errors.append("RECEIPT_SCHEMA_ERROR: legacy v1.0 receipt cannot attest provenance events")

    # Cross-check monotonic final_context_integrity & plaintext_secret_exposures (R4-04)
    if summary.get("plaintext_secret_exposures") != 0 or type(summary.get("plaintext_secret_exposures")) is not int:
        errors.append(
            f"SUMMARY_PLAINTEXT_EXPOSURES_INVALID: expected int 0, got {summary.get('plaintext_secret_exposures')!r}"
        )
    fci = summary.get("final_context_integrity")
    if fci not in ("TRUSTED", "UNTRUSTED"):
        errors.append(f"SUMMARY_INTEGRITY_INVALID: {fci!r}")
    elif recomputed["biba_taint_events"] > 0 and fci != "UNTRUSTED":
        errors.append(
            f"SUMMARY_INTEGRITY_MISMATCH: ledger recorded {recomputed['biba_taint_events']} BIBA_TAINT event(s) "
            f"but receipt claims final_context_integrity={fci!r}"
        )

    return VerificationResult(
        ok=len(errors) == 0,
        errors=errors,
        verified_events=len(records),
        receipt_summary=summary,
    )
