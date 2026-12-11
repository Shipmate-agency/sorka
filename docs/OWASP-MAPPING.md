# Sorka Mapping to OWASP MCP & Agentic Security Taxonomies

This document maps Sorka's deterministic runtime controls and read-only audit CLI against the **OWASP MCP Top 10** and **OWASP Top 10 for Agentic Applications**. Claims below correspond strictly to implemented mechanisms verified by `verify_all.py`, `cargo test --release --locked`, and [evals/BENCHMARKS.md](../evals/BENCHMARKS.md).

## OWASP MCP Top 10

| Risk | Sorka Control | Coverage | Notes & Limits |
|---|---|---|---|
| **MCP01: Token Mismanagement & Secret Exposure** | Sealing (`.env` / env → opaque `veil_sec_` handles); sink-only release; `sorka scrub`; `sorka doctor` plaintext scan | **Primary** | Agent and wrapped process never receive raw secrets. Handle verification ~1.0 µs. |
| **MCP02: Privilege Escalation via Scope Creep** | Declarative `policy.json` capability allowlists per MCP/HTTP sink; fail-closed unscoped secrets | **Primary** | Unallowed destinations/tools fail closed at mediation boundary. |
| **MCP03: Tool Poisoning** | SHA-256 MCP tool manifest pinning (`sorka init` + `sorka proxy`) | **Primary** | Blocks mid-session rug-pulls and poisoned manifests pre-inference (MCPTox: 1,348/1,348 blocked, 0/45 clean flagged). Requires clean initial pin. |
| **MCP04: Supply Chain & Dependency Tampering** | Manifest pinning + CI receipt verification (`Shipmate-agency/sorka@v1`) | **Partial** | Pins tool schemas and verifies signed CI receipts; does not replace OS/package SBOM scanning. |
| **MCP05: Command Injection & Execution** | Sink argument validation & policy allowlists on mediated calls | **Partial** | Constrains mediated MCP/HTTP/SQL sinks; does not sandbox arbitrary local shell execution outside wrapped calls. |
| **MCP06: Prompt Injection via Contextual Payloads** | Authority-slot check (`I3_AUTHORITY_VIOLATION`), Inkscrub hidden-text stripping, one-time value-level provenance passes | **Primary** | AgentDojo v1.2 `gpt-4o`: 0/60 live ASR (vs 26.7% unprotected) at 0.97× input tokens. Visibly forged values inside an explicitly authorized plaintext source remain out of scope without step-up approval. |
| **MCP07: Insufficient AuthN / AuthZ** | Per-sink capability mediation and single-use HMAC provenance passes (`max_uses=1`, non-transferable across agents) | **Partial** | Enforces local broker authorization and prevents pass replay; upstream OAuth/OIDC remains server-side. |
| **MCP08: Lack of Audit & Telemetry** | Hash-chained HMAC ledger + signed v2 Smart Receipts + offline `sorka verify-receipt --require-clean-lineage` | **Primary** | Requires out-of-band `--key` (or `SORKA_VERIFY_KEY_FILE`); refuses sibling keys bundled with untrusted receipts. |
| **MCP09: Shadow MCP Servers** | `sorka doctor --dry-run .` & `sorka discover` (Claude Desktop, Claude Code, Cursor, Windsurf, `.env`) | **Primary** | Read-only inventory and CI grade gate (`A`–`F`, sticky PR report). |
| **MCP10: Context Injection & Over-Sharing** | `sorka scrub` + Inkscrub stripping before model context | **Partial** | Strips credentials and hidden markup/Unicode smuggling; does not enforce document-level DLP classification. |

## OWASP Top 10 for Agentic Applications (Key Alignments)

- **ASI01 (Agent Goal Hijack) & ASI02 (Tool Misuse):** Untrusted reads taint execution context (`I_ctx`); unauthorized authority-slot destinations fail closed unless backed by a single-use provenance pass from an explicitly prompt-grounded source with zero contamination from other untrusted reads.
- **ASI03 (Identity & Privilege Abuse):** Secrets stay behind opaque `veil_sec_` handles and never enter model context; passes cannot transfer between agents or grant secret clearance.
- **ASI04 (Agentic Supply Chain):** SHA-256 manifest pinning catches silent MCP tool description changes before inference.
- **ASI07 (Insecure Inter-Agent Communication):** Cryptographic receipts (`v2`) and non-transferable passes enforce verifiable boundaries across multi-agent steps.

## Quick Verification

```bash
# Audit an existing workspace (read-only)
sorka doctor --dry-run .

# Run the offline provenance + Smart Receipt demo
sorka demo --provenance
```

See [PAPER.md](PAPER.md) (SSRN [#7813358](https://papers.ssrn.com/sol3/papers.cfm?abstract_id=7813358)) and [evals/BENCHMARKS.md](../evals/BENCHMARKS.md) for formal invariants (I1–I7), benchmark traces, and explicit scope limits.
