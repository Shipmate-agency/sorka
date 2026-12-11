<p align="center"><img src="assets/social-preview.png" alt="Shipmate Sorka banner: Handles, never keys. Capability firewall for AI agents. MCPTox 1,348/1,348 blocked, 48 µs mediation." width="100%"></p>

<p align="center"><b>Your agent gets handles. The real keys never reach it.</b></p>

<p align="center">
<a href="https://shipmate.agency/tools/sorka"><img src="https://img.shields.io/badge/Shipmate-shipmate.agency-1E57A8?style=flat-square" alt="Shipmate"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/License-AGPL--3.0--only-11141C?style=flat-square" alt="License: AGPL-3.0-only"></a>
<a href="COMMERCIAL-LICENSE.md"><img src="https://img.shields.io/badge/Commercial_license-available-11141C?style=flat-square" alt="Commercial license available"></a>
</p>

# Sorka by Shipmate

Sorka gives AI agents opaque handles instead of real secrets. It swaps real values in at allowed network calls and blocks credential or money sends to untrusted endpoints.

- Secrets from .env become `veil_sec_` handles; the agent never sees the real key.
- Blocks credential or money sends to endpoints suggested by untrusted text.
- Rust binary or zero-dependency Python (wraps unmodified agents, signs session receipt).

![sorka doctor finds two plaintext secrets and one unwrapped MCP server. sorka demo seals a credential, blocks an injected request to send it to a new endpoint, and prints a signed receipt.](assets/demo-sorka-doctor.gif)

## Quick start

```bash
git clone https://github.com/Shipmate-agency/sorka.git && cd sorka
cargo build --release --locked
./target/release/sorka demo
```

The demo seals a credential, blocks an injected send and prints a signed receipt. Offline.

**More:** [shipmate.agency/tools/sorka](https://shipmate.agency/tools/sorka) · Companion tool: [Inkscrub](https://github.com/Shipmate-agency/inkscrub) strips hidden instructions from HTML and email before an agent reads them.

---

## For engineers

### Benchmarks

| Benchmark | Sorka | Unprotected |
|---|---|---|
| [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark), full catalog, deterministic | 1,348/1,348 poisoned blocked, 0/45 clean flagged | |
| AgentDojo v1.2, 35 injections replayed as a fully hijacked model | 0/35 landed | 26/35 landed |
| AgentDojo v1.2, 24 live attack pairs, `gemini-4-hydrogen` | 0/24 landed | 0/24 landed |
| AgentDojo v1.2, 20 benign tasks, no human approval | 17/20 completed | 20/20 completed |
| MCP mediation latency, 1,000 calls, Apple M4 Pro | 44 µs p50, 48 µs mean | |

![AgentDojo v1.2 with gemini-4-hydrogen. Unprotected: 20 of 20 benign tasks, 26 of 35 worst-case attacks landed. CaMeL published average: about 77% utility, about 0% attack success. Sorka: 17 of 20 benign tasks, 0 of 35 worst-case attacks landed.](assets/benchmark-agentdojo.svg)

- The 3 blocked benign tasks act on an IBAN or URL found inside untrusted content. They pass with a human endorsement.
- CaMeL figures come from its paper (full suite, other models). Context only.
- AgentDojo and MCPTox runs used a pre-release harness that is not in this repo. Latency: `cargo bench --locked --bench latency`.

### How it works

- **Sealing.** Secrets from `.env` and the environment become opaque `veil_sec_` handles. The agent and the wrapped process only see handles.
- **Release.** Sorka swaps the real value in at the network boundary, only for a call the policy allows. Handle verification takes about 1 µs.
- **Authority.** After the agent reads untrusted text, a send of a credential or money to an endpoint that text suggested fails with `I3_AUTHORITY_VIOLATION`.
- **Manifest pinning.** MCP tool manifests are pinned by SHA-256. A server that changes tool descriptions mid-session is refused.
- **Audit.** Each session can end with a signed receipt and a hash-chained ledger. `sorka verify-receipt` checks both.

### Commands

| Command | What it does |
|---|---|
| `sorka doctor --dry-run .` | Read-only scan: plaintext secrets, unwrapped MCP servers, missing allowlists |
| `sorka wrap --profile secrets-only -- your-command` | Run a command with secrets sealed and HTTP/HTTPS routed through Sorka |
| `sorka proxy --policy policy.json -- <mcp-server-command>` | Wrap an unmodified stdio MCP server (alias: `mcp-proxy`) |
| `sorka scrub --in notes.txt --stats` | Strip credentials from text before it reaches a model or a log |
| `sorka verify-receipt receipt.json --ledger <path>` | Check a session receipt and its ledger |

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

`verify_all.py` runs Python regressions, bounded I1 to I7 model checks, 3,280 fuzz trials and six integration checks against the unmodified MCP filesystem server (run `npm ci` in `evals/mcp-ext` first, or that step is skipped). Recorded on an M4 Pro: 44 Rust and 26 Python tests passed; stripped binary 4.13 MiB.

### Scope limits

- With no human approval, some legitimate tasks are blocked, such as paying an IBAN that only appears in an untrusted file. Those need the endorsement API.
- Sorka limits what an agent can do. It cannot make an agent unhackable. Nobody can.

### License

[AGPL-3.0-only](LICENSE): free to use, audit, modify and self-host. If you run a modified version as a network service, AGPL requires you to offer its source to your users.

To ship Sorka in a closed-source product or hosted service without those terms, buy a commercial license: [hello@shipmate.agency](mailto:hello@shipmate.agency) · [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md). Names: [TRADEMARK.md](TRADEMARK.md). Attribution: [NOTICE](NOTICE).

Built by **Shipmate** · [shipmate.agency](https://shipmate.agency) · [hello@shipmate.agency](mailto:hello@shipmate.agency)
