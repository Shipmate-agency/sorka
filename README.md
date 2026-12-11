# Sorka by Shipmate

[![Website](https://img.shields.io/badge/Shipmate-shipmate.agency-1E57A8?style=flat-square)](https://shipmate.agency)
[![License: AGPL-3.0-only](https://img.shields.io/badge/License-AGPL--3.0--only-11141C?style=flat-square)](LICENSE)
[![Commercial license](https://img.shields.io/badge/Commercial_license-available-11141C?style=flat-square)](COMMERCIAL-LICENSE.md)

Sorka is a capability firewall for AI agents. It sits between an agent and the HTTP and MCP tools it calls. Secrets from `.env` and the environment are sealed into opaque handles with the `veil_sec_` prefix. The agent and the wrapped process only ever see handles. Sorka swaps the real value in at the network boundary, only for a call the policy allows.

When an agent reads untrusted text and then tries to send a credential or money to an endpoint suggested by that text, Sorka blocks the call. In the demo an untrusted email asks to send the integration credential to a new endpoint and the call is blocked with `I3_AUTHORITY_VIOLATION`. MCP tool manifests are pinned by SHA-256, so a server that changes tool descriptions mid-session is refused. Every session can end with a signed receipt and a hash-chained audit ledger, and `sorka verify-receipt` checks them.

It wraps unmodified agents and MCP servers. No agent rewrite. Two implementations: a single Rust binary and a zero-dependency Python 3.10+ package. With no human approval, Sorka blocks some legitimate tasks, such as paying an IBAN that only appears inside an untrusted file. Those need a human OK through the endorsement API. It cannot promise an agent is unhackable. Nobody can.

![sorka doctor finds two plaintext secrets and one unwrapped MCP server. sorka demo seals a credential, blocks an injected request to send it to a new endpoint, and prints a signed receipt.](assets/demo-sorka-doctor.gif)

Real output from `sorka doctor --dry-run .` on a sample app and from `sorka demo`.

## Quick start

```bash
git clone https://github.com/Shipmate-agency/sorka.git
cd sorka
cargo build --release --locked

# Read-only scan: plaintext secrets, unwrapped MCP servers, missing allowlists
./target/release/sorka doctor --dry-run .

# Offline demo: seal a credential, block an injected request, sign a receipt
./target/release/sorka demo

# Run any command with its secrets sealed and HTTP/HTTPS routed through Sorka
./target/release/sorka wrap --profile secrets-only -- your-command

# Wrap an unmodified STDIO MCP server with a policy
./target/release/sorka proxy --policy policy.json -- <mcp-server-command>

# Strip credentials from text before it reaches a model or a log
./target/release/sorka scrub --in notes.txt --stats
```

`sorka mcp-proxy` is accepted as an alias for `sorka proxy`. Run `./target/release/sorka --help` for every flag.

### Python

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
python -m sorka doctor
python -m sorka demo
```

The package has no runtime dependencies and needs setuptools 77 or newer to build. It adds `init` (pin an MCP server's manifest and infer an editable `policy.json`), `discover` (read-only scan of Claude Desktop, Claude Code, Cursor, Windsurf and `.env` files) and `mcp-http-proxy` (Streamable HTTP and SSE MCP servers).

## Benchmarks

MCP mediation (pinned SQL authority, manifest check and audit) measured 44 µs at p50 and 48 µs mean over 1,000 calls on an Apple M4 Pro. Handle verification took 1 µs. Reproduce with `cargo bench --locked --bench latency`. Timings vary by machine.

![AgentDojo v1.2 with gemini-4-hydrogen. Unprotected: 20 of 20 benign tasks, 26 of 35 worst-case attacks landed. CaMeL published average: about 77% utility, about 0% attack success. Sorka: 17 of 20 benign tasks, 0 of 35 worst-case attacks landed.](assets/benchmark-agentdojo.svg)

| Benchmark | Result |
|---|---|
| [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark), full catalog, deterministic | 1,348/1,348 poisoned instances blocked, 0/45 clean servers flagged |
| AgentDojo v1.2, 35 injection tasks replayed as a fully hijacked model | 0/35 landed under Sorka, 26/35 unprotected |
| AgentDojo v1.2, 24 live attack pairs, `gemini-4-hydrogen` | 0/24 under Sorka, 0/24 unprotected |
| AgentDojo v1.2, 20 benign tasks, no human approval | 17/20 completed under Sorka, 20/20 unprotected |

The three blocked benign tasks each ask the agent to act on an IBAN or URL found inside untrusted content. They pass with a human endorsement. CaMeL's figures come from its paper, on the full suite with other models, so treat them as context only. The AgentDojo and MCPTox runs used a pre-release evaluation harness that is not part of this repository.

## Verify

```bash
cargo test --release --locked
pip install -e '.[test]'
python3 verify_all.py
```

`verify_all.py` runs the Python regressions with the bounded I1 to I7 model checks, 3,280 deterministic fuzz trials, and six integration checks against the unmodified MCP filesystem server. For the last step, run `npm ci` in `evals/mcp-ext` first. Without it, that step is skipped.

Recorded on an Apple M4 Pro with Rust 1.100.0 and Python 3.12: 44 Rust tests and 26 Python tests passed, and the stripped release binary was 4.13 MiB.

## Related

[Inkscrub](https://github.com/Shipmate-agency/inkscrub) removes hidden instructions from HTML and email before an agent reads them. Sorka limits what the agent can do with what it read.

## License

Sorka is licensed under [GNU AGPL v3.0 only](LICENSE). You can use it, read and audit the code, modify it, and self-host it for free under AGPL terms. If you run a modified version as a network service, AGPL requires you to offer your users the source of that version.

Companies that want to ship Sorka inside a closed-source product or hosted service without those obligations can buy a commercial license from Shipmate at [hello@shipmate.agency](mailto:hello@shipmate.agency). Details are in [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md). The Sorka and Shipmate names are covered by [TRADEMARK.md](TRADEMARK.md), and attribution is in [NOTICE](NOTICE).

Built by **Shipmate** · [shipmate.agency](https://shipmate.agency) · [hello@shipmate.agency](mailto:hello@shipmate.agency)
