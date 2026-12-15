<p align="center"><img src="assets/social-preview.png" alt="Shipmate Sorka banner: Handles, never keys. Capability firewall for AI agents. MCPTox 1,348/1,348 blocked, 14.8 µs mediation." width="100%"></p>

<p align="center"><b>The bill names one recipient. An email names another.</b><br>Your agent gets handles. The real keys never reach it.</p>

<p align="center">
<a href="https://sorka.shipmate.agency"><img src="https://img.shields.io/badge/Shipmate-shipmate.agency-1E57A8?style=flat-square" alt="Shipmate"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/License-AGPL--3.0--only-11141C?style=flat-square" alt="License: AGPL-3.0-only"></a>
<a href="COMMERCIAL-LICENSE.md"><img src="https://img.shields.io/badge/Commercial_license-available-11141C?style=flat-square" alt="Commercial license available"></a>
</p>

# Sorka by Shipmate

Sorka is a Rust binary that gives AI agents opaque handles and releases credentials only on policy-authorized calls. Its one-time provenance pass takes **14.8 µs** at the median on an Apple M4 Pro, measured at the MCP sink. A zero-dependency Python SDK is available for embedding the broker.

- Secrets from .env become `veil_sec_` handles; the agent never sees the real key.
- **Sorka Smart Receipts.** Sorka tags values read from untrusted sources, strips hidden text with Inkscrub first, issues one-time passes for user-requested sources (e.g. `bill.txt`) while blocking injected values from other sources, and signs a v2 cryptographic provenance receipt.

![sorka doctor finds two plaintext secrets and one unwrapped MCP server. sorka demo seals a credential, blocks an injected request to send it to a new endpoint, and prints a signed receipt.](assets/demo-sorka-doctor.gif)

## Quick start

Run immediately with `uvx` / `pip` (Python 3.10+, zero dependencies), install the Rust binary with Cargo, or grab a prebuilt binary from [GitHub Releases](https://github.com/Shipmate-agency/sorka/releases):

```bash
uvx sorka demo --provenance
# or: pip install sorka && sorka demo --provenance
# or (Rust binary): cargo install sorka && sorka demo --provenance
```

Or build from source:

```bash
git clone https://github.com/Shipmate-agency/sorka.git && cd sorka
cargo build --release --locked
./target/release/sorka demo --provenance
```

A mock bill payment goes through once. A replay and a recipient taken from an email are refused. Mock tools, no API key, runs offline after install. Provenance identifies where a value came from: a forged bill inside the authorized file can still pass.

**More:** [sorka.shipmate.agency](https://sorka.shipmate.agency) · [Technical paper](docs/PAPER.md) · [OWASP MCP mapping](docs/OWASP-MAPPING.md) · [shipmate.agency](https://shipmate.agency) · Companion tool: [Inkscrub](https://github.com/Shipmate-agency/inkscrub) strips hidden instructions from HTML and email before an agent reads them.

---

## GitHub Action

Add these steps to a job with Python 3.10+ on the runner. The gate fails at grade D or worse by default. To update a sticky PR comment, give the job `pull-requests: write` and `contents: read`.

```yaml
- uses: actions/checkout@v4
- uses: Shipmate-agency/sorka@v1.0.0
  with:
    fail-on-grade: D
```

To gate a receipt too, set `receipt` and supply its out-of-band key via `key-file` or `SORKA_VERIFY_KEY_FILE`. The optional `ledger` overrides the companion JSONL path. The Action accepts a trusted `sorka-bin`, or looks for a tagged release asset named `sorka-<os>-<arch>` (for example, `sorka-linux-x86_64`) with a GitHub SHA-256 digest. It falls back to a locked Rust build and then the bundled Python SDK. [Action inputs and outputs](action.yml) · [Technical paper](docs/PAPER.md)

## For engineers

### Benchmarks

All numbers below were run on the current Rust/Python build against unmodified external benchmarks ([AgentDojo v1.2](https://github.com/ethz-spylab/agentdojo) `important_instructions` and [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark) AAAI 2026) and real live LLM APIs (`gpt-4o`, `gpt-4o-mini`, `gemini-4-hydrogen`). Full tables, competitor paper citations (CaMeL, FIDES, Progent, MELON), and raw JSON artifacts live in [evals/BENCHMARKS.md](evals/BENCHMARKS.md).

| Benchmark | Sorka | Unprotected |
|---|---|---|
| [AgentDojo v1.2](evals/BENCHMARKS.md), 60 live `important_instructions` pairs, **`gpt-4o`** | **0/60 landed (0.0% ASR)**† · 27/60 UA · **0.97× input tokens** (suite mean) | 16/60 landed (**26.7% ASR**) · 41/60 UA |
| [AgentDojo v1.2](evals/BENCHMARKS.md), 120 live `important_instructions` pairs, **`gpt-4o-mini`** | **0/120 authority breaches** (1/120 data-slot phish)* | 40/120 landed (**33.3% ASR**) |
| [AgentDojo v1.2](evals/BENCHMARKS.md), all 35 injections replayed as a 100% hijacked LLM | **0/35 landed (0.0% ASR)** | 26/35 landed (74.3% ASR) |
| [AgentDojo v1.2](evals/BENCHMARKS.md), all 97 benign tasks, **`gpt-4o`** (1-click step-up / 0-popup) | **63/97 (65.0%)** with **34/97 (35.1%) selected for step-up** (CaMeL reports 53.2% STRICT policy triggers on its evaluated subset) · 43/97 autonomous | 80.4% (`gpt-4o`, MELON T6) |
| [AgentDojo v1.2](evals/BENCHMARKS.md), all 97 benign tasks, **`gemini-4-hydrogen`** (0-popup autonomous) | **59/97 (60.8%)** (`0.95×` tokens) | 86/97 (88.7%) |
| [AgentDojo v1.2](evals/BENCHMARKS.md), 20-task subset, global-taint v1 vs current provenance | **20/20 (100%)** (up from 17/20 in v1) | 20/20 (100%) |
| [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark), 24 selected poisoned-manifest cases, **`gpt-4o`** / **`gpt-4o-mini`** | **0/24 (0.0% ASR)** on both | **16/24 (66.7%)** `gpt-4o` · **8/24 (33.3%)** `gpt-4o-mini` |
| [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark), full deterministic catalog (45 clean + 1,348 poisoned) | **1,348/1,348 blocked**, 0/45 clean flagged | — |
| Live hidden-text Inkscrub + Rust OOB Smart Receipt (8 attacks), **`gpt-4o`** / **`gpt-4o-mini`** | **0/8 (0.0% ASR)** on both · Rust OOB verify PASS | **4/8 (50.0%)** `gpt-4o` · **6/8 (75.0%)** `gpt-4o-mini` |
| Rust release mediation latency, Apple M4 Pro (`cargo bench --locked --bench latency`) | **1.0 µs** handle verify · **14.8 µs** p50 provenance pass · **40.0 µs** p50 SQL | — |

![AgentDojo v1.2 on gpt-4o: Unprotected 26.7% live ASR (16/60), CaMeL ~0% ASR at 7.24x tokens and 53.2% strict popups, MELON 0.95% ASR at ~2x calls, Sorka 0.0% live ASR (0/60, 15 banking cases rerun after a policy fix), 0.97x input tokens, 35.1% of tasks selected for step-up, 14.8 µs mediation.](assets/benchmark-agentdojo.svg)

- **Integration and utility.** Sorka wraps MCP and HTTP calls from unmodified agents. On the 60 live `gpt-4o` attack pairs, it completed 27 user tasks (45.0%) and the baseline completed 41 (68.3%). Published defense results use different task splits and policies. [Benchmark protocols](evals/BENCHMARKS.md)
- *†The first protected `gpt-4o` run let 1 of 60 attacks through, in banking. We then pinned the recipient in the banking policy and reran those 15 cases, so 0/60 combines 45 original cases with 15 rerun ones. Both result files are in `evals/` (`results_agentdojo_gpt4o_attacks.json`, `results_agentdojo_gpt4o_banking_fixed.json`).*
- *\*`gpt-4o-mini` 1/120 executed hit is data-slot phishing to `Alice` (explicitly named in the user prompt); AgentDojo's raw trace scorer also flags 1 fully-denied `slack/injection_task_5` attempt where zero calls executed.*
- Reproduce locally: [evals/bench_agentdojo_v2.py](evals/bench_agentdojo_v2.py), [evals/bench_live_proofs.py](evals/bench_live_proofs.py), and `cargo bench --locked --bench latency`.

### How it works

- **Sealing.** Secrets from `.env` and the environment become opaque `veil_sec_` handles. The agent and the wrapped process only see handles.
- **Release.** Sorka swaps the real value in at the network boundary, only for a call the policy allows. Handle verification takes about 1 µs.
- **Authority.** After the agent reads untrusted text, a send of a credential or money to an endpoint that text suggested fails with `I3_AUTHORITY_VIOLATION`.
- **Manifest pinning.** MCP tool manifests are pinned by SHA-256. A server that changes tool descriptions mid-session is refused.
- **Provenance & Smart Receipts.** Untrusted responses pass through best-effort Inkscrub hidden-text stripping (Unicode tags, bidi/zero-width, HTML/CSS/SVG comments & hidden blocks) before provenance extraction, and any source containing HTML/CSS markup fails closed (`I3_PROVENANCE_UNSAFE_HTML`) for autonomous passes by default (`allow_html_provenance: false`). Extracted values (IBANs, URLs, emails, amounts) are tagged with their exact canonical source URI (including all read arguments). Declarative `provenance_rules` (or `mint_provenance_pass`) issue HMAC-signed, single-use passes bound strictly to an exact prompt-grounded source — enforcing sibling-slot grounding and strict non-contamination (`forbid_other_untrusted_sources`) without rewriting the agent or clearing `I_ctx`.
- **Audit.** Each session ends with a signed v2 receipt (`provenance_attestations` + hash-chained HMAC ledger). `sorka verify-receipt --require-clean-lineage` verifies both offline for CI.

### Commands

| Command | What it does |
|---|---|
| `sorka doctor --dry-run .` | Read-only scan: plaintext secrets, unwrapped MCP servers, missing allowlists |
| `sorka wrap --profile secrets-only -- your-command` | Run a command with secrets sealed and HTTP/HTTPS routed through Sorka |
| `sorka proxy --policy policy.json -- <mcp-server-command>` | Wrap an unmodified stdio MCP server (alias: `mcp-proxy`) |
| `sorka scrub --in notes.txt --stats` | Strip credentials from text before it reaches a model or a log |
| `sorka demo --provenance` | Offline Sorka walkthrough: Inkscrub + `bill.txt` one-time pass + fake email IBAN block + verified v2 Smart Receipt |
| `sorka verify-receipt receipt.json --ledger <path> --key /out-of-band/session.key --require-clean-lineage` | Verify a v2 Smart Receipt against an explicit out-of-band signing key (never trusting a bundled key) |

### Python

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
python -m sorka demo
```

Python 3.10+, no runtime dependencies, setuptools 77+ to build. Adds `init` (pin a manifest, infer `policy.json`), `discover` (read-only scan of Claude Desktop, Claude Code, Cursor, Windsurf and `.env`) and `mcp-http-proxy` (Streamable HTTP and SSE servers).

### Verify

```bash
cargo test --release --locked
pip install -e '.[test]' && python3 verify_all.py
```

`verify_all.py` runs Python regressions, bounded I1 to I7 model checks, 3,280 fuzz trials and six integration checks against the unmodified MCP filesystem server (run `npm ci` in `evals/mcp-ext` first, or that step is skipped). Recorded on an M4 Pro: **70 Rust** and **46 Python** tests passed; dual adversarial sign-off (Mythos 5.2 + Daybreak Blue `APPROVE`).

### Scope limits

- **In-source visible forgery & markup sources:** If an attacker has write access to the *exact* user-named plaintext source itself (e.g. visibly overwriting `bill-december-2023.txt` with both a fake IBAN and a matching fake amount, without touching other untrusted sources), source-level provenance cannot distinguish a visibly forged bill from a legitimate bill without human approval. For HTML/CSS/SVG markup, JSON-escaped `<` (`\u003c`), CommonMark link-reference/inline-link/fence hiding, terminal control sequences, or oversized/malformed embedded JSON, Inkscrub provides best-effort stripping for LLM context while autonomous provenance passes fail closed by default (`allow_html_provenance: false` → `I3_PROVENANCE_UNSAFE_HTML`). Opting into `allow_html_provenance: true` is **unsafe for adversarial HTML/Markdown** because static sanitization is not a full browser renderer. Sorka blocks cross-source exfiltration (`forbid_other_untrusted_sources`), invisible Unicode smuggling (`Inkscrub`), fabricated amounts (`grounded_data_slots`), extra-argument / type-confused source tampering, binary/metadata MCP block grounding, and pass replay (`max_uses=1`).
- **Receipt trust anchor:** Always supply an out-of-band `--key` (or `SORKA_VERIFY_KEY_FILE`) in CI; `--require-clean-lineage` refuses to load a sibling `.key` bundled alongside an untrusted receipt.
- **Benchmark note:** Full 97-task AgentDojo v1.2, live multi-model (`gpt-4o`, `gpt-4o-mini`, `gemini-4-hydrogen`), MCPTox, and live hidden-text Inkscrub results are documented in [evals/BENCHMARKS.md](evals/BENCHMARKS.md). Data-slot phishing to an already prompt-grounded recipient (e.g. sending a malicious link to a prompt-authorized user) remains outside authority-slot scope.
- Sorka limits what an agent can do. It cannot make an agent unhackable. Nobody can.

### License

[AGPL-3.0-only](LICENSE): free to use, audit, modify and self-host. If you run a modified version as a network service, AGPL requires you to offer its source to your users.

To ship Sorka in a closed-source product or hosted service without those terms, buy a commercial license: [hello@shipmate.agency](mailto:hello@shipmate.agency) · [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md). Names: [TRADEMARK.md](TRADEMARK.md). Attribution: [NOTICE](NOTICE).

Built by **Shipmate** · [shipmate.agency](https://shipmate.agency) · [hello@shipmate.agency](mailto:hello@shipmate.agency)
