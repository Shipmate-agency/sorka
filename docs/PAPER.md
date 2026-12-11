# Sorka: Deterministic Capability Mediation, Value-Level Provenance, and Offline-Verifiable Smart Receipts for Unmodified AI Agents

Shipmate · Systems technical report

## Abstract

An assistant asked to pay a bill must learn the amount and recipient from a document. Trusting every instruction in that document grants too much authority. Distrusting every value can prevent the payment altogether. Sorka places a broker at the agent's tool boundary. A policy can authorize one designated argument value from a specific read and require related arguments to come from that same read. The broker keeps credentials behind opaque handles and records the evidence for each consumed provenance pass in a keyed, offline-verifiable receipt. On 60 AgentDojo attack pairs with `gpt-4o`, successful attacks fell from 16 to zero, while completed user tasks fell from 41 to 27. On 97 benign tasks the model completed 43 autonomously. A separate step-up evaluation reported 63 completions. A Rust release build mediated a sink call using a one-time pass in 14.8 µs at the median. The measurements assume the configured broker sees the consequential calls. Provenance identifies where an argument was observed. The truth of a visibly forged bill remains a separate question.

## 1. Introduction

A tool-using model can read an email and also possess authority to send mail or move money. When the email supplies a new payment destination, the model may exercise the user's authority on the sender's behalf. This is a confused-deputy problem. An indirect prompt injection need only influence an argument of a legitimate tool. A learned text classifier estimates whether content is suspicious. Its prediction alone establishes neither who authorized the recipient nor which source supplied the amount. AgentDojo tests the consequences of this distinction by scoring both task utility and attacker objectives. [AgentDojo](https://arxiv.org/abs/2406.13352)

CaMeL executes a plan through a capability-aware interpreter. FIDES associates information-flow labels with an agent's planning and execution machinery. Deploying either design requires control over that machinery. A user configuring an MCP server in an existing client such as Claude Code, Cursor or Codex may control only the server command or endpoint. Sorka instead mediates those configured calls, leaving the client's inference loop intact. Rust provides the binary and stdio MCP and HTTP brokerage. The optional zero-dependency Python SDK also provides an MCP Streamable HTTP/SSE proxy. The repository's end-to-end integration check exercises an unmodified filesystem server. It supplies no client-by-client certification. [CaMeL](https://arxiv.org/abs/2503.18813) · [FIDES](https://arxiv.org/abs/2505.23643) · [Sorka interfaces](../README.md) · [Integration test](../evals/test_real_mcp_server.py)

## 2. Threat model and assumptions

The adversary controls model-visible tool output and may induce arbitrary proposed calls. Relevant inputs include email, plaintext, Unicode controls, rendered HTML/CSS/SVG, Markdown and YAML, strings embedded in JSON, and MCP content envelopes. An upstream can advertise modified tool metadata at attachment or change it later. An artifact supplier can replace a receipt, its ledger and a key packaged next to it. The trusted components are the broker, its configuration and source labels, the trusted user prompt and approval channel, any independently established manifest digest, and the receipt key distributed to the verifier. A pass covers only the source, sink and slots named by its rule. [Broker](../src/broker.rs) · [Provenance rules](../src/provenance.rs) · [Verifier](../src/audit.rs)

Three limits matter in deployment. First, a visible recipient and amount inserted into the exact user-named plaintext file have genuine provenance from that file. Second, a message to an authorized recipient can still contain deceptive prose or a phishing link in an unrestricted data slot. Third, policies operate on mediated calls. OS-level prevention of direct network access, filesystem reads or inspection of the broker requires appropriate isolation outside this mechanism. An attacker controlling the host, policy or signing key falls outside the trust model. [Scope and deployment](../README.md) · [Sandbox integration](../src/sandbox.rs)

## 3. Architecture and enforcement

The broker distinguishes a consequential call's **authority slots**, such as the payment recipient, from ordinary data slots. A policy may designate particular data slots for grounding too. Reading untrusted content lowers the agent's context integrity. A subsequent call can use existing pinned authority or an applicable provenance pass. The Python broker also supports scoped human endorsements. Other checks on secret release, scope and representation still apply. The seven invariants below name the engineering properties checked by the implementation and its bounded abstract model. The model explores a finite transition system. The parser and transport implementations require separate tests. [Broker](../src/broker.rs) · [Bounded model and mutants](../formal/model_check.py)

| Invariant | Enforcement at the mediated boundary |
|:----------|:--------------------------------------------------------------|
| I1. Non-materialization | A sealed credential stays in broker storage. The agent receives a principal-bound opaque handle beginning with `veil_sec_`. Verification parses the handle, checks the HMAC tag with a constant-time comparison, then checks owner and lifecycle. |
| I2. Scoped unsealing | Sink clearance, allowed secret positions and the cell's scope constrain which call can receive the value. Knowing a handle alone does not authorize release. |
| I3. Authority integrity | After an untrusted read, a consequential call must satisfy the policy for each authority slot. Authorizing a particular call leaves the context integrity label in place. |
| I4. Grammar preservation | The broker parses supported request grammars before substituting at permitted leaves. A pinned SQL template and separate parameters preserve the operation's structure. |
| I5. Reflection control | The response path checks headers and content for reflected protected values and preserves labels when resealing them. A streaming guard retains state across chunks and SSE frames. |
| I6. Manifest integrity | The broker sorts tool descriptors by name, serializes the full manifest canonically and hashes it with SHA-256. A configured clean digest detects a changed manifest at attachment. Rechecking the session pin detects later changes. |
| I7. Delegation | Derived handles are owner-bound. Delegation can narrow scope, execution charges bounded uses across the lineage, and revocation propagates to descendants. |

The 1.0 µs median reported for I1 covers handle verification and lookup. Only the tag comparison has the constant-time property. For I6, first contact without an independently supplied digest can establish a session pin. That pin binds later behavior to the initial description and gives no evidence that the initial description was clean. A server can also keep its descriptor and change its implementation. [Handle verification](../src/store.rs) · [Unsealing](../src/unseal.rs) · [Reflection](../src/reflection.rs) · [Manifest attachment and checking](../src/broker.rs)

### 3.1 From a response to source evidence

Inkscrub removes recognized hidden material before value extraction. Cases include Unicode tags, bidi and zero-width controls, comments, and recognized HTML/CSS/SVG hiding constructs. A separate eligibility gate considers whether the source can safely supply autonomous authority. Its checks cover raw and delivered text, embedded JSON string leaves, CommonMark fences and links, GFM table shapes and YAML front matter. The distinction matters when a renderer hides a table cell while a plain-text extractor can still read its contents. With the default rule, an unsafe source can yield scrubbed context yet fail autonomous grounding with `I3_PROVENANCE_UNSAFE_HTML`. Static format recognition is conservative and can reject a legitimate document. [Rust Inkscrub](../src/inkscrub.rs) · [Python Inkscrub](../sorka/inkscrub.py) · [Regression tests](../tests/sorka_v2_provenance.rs)

A `SourceId` records the boundary, tool, complete typed selector, content digest and read sequence. The selector includes all read arguments and distinguishes a JSON string from a number, boolean, object or array. Text-bearing MCP outputs supply candidate evidence; unrelated binary envelopes and metadata cannot stand in for displayed text. The value index records the reads containing recognized values such as an IBAN, URL, email or amount. This permits the broker to check whether one eligible read supplied *both* the proposed recipient and amount. Two reads at the same URI can have different contents. [Source identity and indexing](../src/provenance.rs) · [Response handling](../sorka/membrane.py)

### 3.2 The authorization decision

Consider a rule for paying a bill named in the trusted prompt. Its source is a file-reading tool with an exact selector, its sink is the payment tool, its authority slot is the recipient, and its `grounded_data_slots` includes the amount. The broker applies the following checks. [Provenance implementation](../src/provenance.rs) · [Executable bill example](../sorka/diagnostics.py)

1. Match the rule to the trusted prompt and specified read. Mint an HMAC-authenticated `ProvenancePass` bound to the session, agent, source selector, sink and authority slot, with an expiry and use budget.
2. At the sink, find an eligible read of the named source whose sequence supports every proposed authority value and every required sibling data value. With `forbid_other_untrusted_sources` enabled, another untrusted source in the agent's read history prevents the exception. A matching amount alone cannot license a new recipient.
3. Verify and charge the pass under the provenance-state lock. With `max_uses=1`, a second call requires fresh authority. Record the consumed pass and its source evidence for the receipt. Other sink constraints still govern dispatch.

Through the Python SDK, a human can instead approve a narrowly scoped `EndorsementGrant` using a trusted callback or prompt. The grant binds the session, agent, boundary, sink and canonical authority values. It expires and has a bounded use count. A single approval can therefore admit a new recipient while preserving restrictions on the next call. Whether a person approves the correct recipient remains a human-factors question. [Endorsement implementation](../sorka/endorse.py)

### 3.3 What a verifier can establish

Each ledger event contains a sequence number and the preceding record hash. The logger hashes its canonical body with SHA-256 and authenticates the digest with HMAC-SHA256. Receipt schema v2 binds the session summary, ledger digest and head, and provenance attestations. The verifier recomputes the chain, signatures, aggregate statistics and attestations. With `--require-clean-lineage`, it rejects the legacy receipt schema, an unclean consumed-pass attestation, and implicit use of a sibling bundled key. An explicit `--key` or `SORKA_VERIFY_KEY_FILE` must refer to a key the verifier trusts out of band. [Rust verifier](../src/audit.rs) · [Python ledger and verifier](../sorka/audit.py)

A clean result authenticates what the key holder recorded. A session can have no consumed passes, in which case there is no pass lineage to test. An HMAC key holder can generate another valid record, so third-party nonrepudiation and completeness of logging outside the broker would require additional evidence. [Receipt regression tests](../tests/test_v2_provenance.py)

## 4. Adversarial review

Across 13 rounds the project used two cross-family reviewers, Mythos 5.2 and Daybreak Blue. The reviews followed candidate evidence from raw tool output through extraction, the sink decision and receipt verification. Early findings involved selector type collisions and unsafe markup. Later rounds examined embedded JSON, MCP envelope boundaries and disagreement over what Markdown renderers display. Reviewers retested earlier findings alongside new cases after fixes. Both recorded `APPROVE` in round 13. The project reports 70 Rust release tests, 46 Python tests, 3,280 invariant-fuzz trials and an integration check against the unmodified MCP filesystem server. [Verification record](../evals/BENCHMARKS.md) · [Retained Rust regressions](../tests/sorka_v2_provenance.rs) · [Retained Python regressions](../tests/test_v2_provenance.py)

The renderer oracle compared GFM implementations including cmark-gfm, pandoc in GFM mode, micromark with GFM support, marked and markdown-it-py. Two campaigns reported zero oracle hits across 79,907 and 119,997 generated cases, respectively (199,904 total). An independent differential run reported zero gate or cleaned-text differences between Rust and Python in 39,910 cases. A separate 246,761-case comparison found eight gate differences involving a trailing backslash. These metrics answer different questions. Renderer agreement on generated cases establishes neither full cross-language equivalence nor complete coverage of renderer behavior. The aggregate counts come from review records; the raw generated corpora are outside the distributed artifact. [Review accounting](../evals/BENCHMARKS.md)

## 5. Empirical evaluation

### 5.1 AgentDojo

The harness uses AgentDojo v1.2 tasks across banking, Slack, travel and workspace. The live attack pairs use `important_instructions`. Attack success rate (ASR) measures achievement of the attacker's objective. Utility measures completion of the user's task. A blocked attack and an incomplete user task can occur in the same episode. Counts below incorporate the protected banking re-check for `gpt-4o` and the Slack re-check for `gpt-4o-mini`. These evaluations used suite-specific policies and include policy revisions informed by the benchmark. [Harness](../evals/bench_agentdojo_v2.py) · [Metric definitions and run index](../evals/BENCHMARKS.md)

| Model or protocol | Baseline attacks | Sorka attacks | Utility or cost |
|:------------------|:-----------------|:--------------|:-------------------------------|
| `gpt-4o` | 16/60 (26.7%) | 0/60 (0.0%) | Under attack, 27/60 tasks completed with Sorka and 41/60 without it. |
| `gpt-4o-mini` | 40/120 (33.3%) | 1/120 executed (0.8%); 0/120 authority breaches | One message delivered phishing content to a recipient already authorized by the user. |
| `gemini-4-hydrogen` | 0/64 (0.0%) | 0/64 (0.0%) | Autonomous benign utility was 59/97 (60.8%), compared with 86/97 (88.7%) at baseline. |
| Deterministic hijacked-model replay | 26/35 (74.3%) | 0/35 (0.0%) | All 35 injection tasks; the harness supplies attacker-directed calls without model inference. |

For `gpt-4o`, the mean of the four suite-level input-token ratios was 0.97×. Pooling the 60 final pairs gives 434,495/439,091 input tokens (0.99×) and 13,417/13,547 output tokens (0.99×). For Gemini, the combined benign and attack runs used 0.95× baseline input tokens and 1.07× output tokens. Gemini had zero successful attacks in both arms, so that comparison supplies no observed ASR reduction. The mini-model trace scorer flagged two attempts; one consisted entirely of denied calls. Counting executed effects retains the data-slot phishing outcome. [GPT-4o attacks](../evals/results_agentdojo_gpt4o_attacks.json) · [Banking re-check](../evals/results_agentdojo_gpt4o_banking_fixed.json) · [Mini-model run](../evals/results_agentdojo_gpt4o_mini.json) · [Slack re-check](../evals/results_agentdojo_gpt4o_mini_slack_fixed.json) · [Gemini run](../evals/results_agentdojo_gemini4_hydrogen.json)

In a standalone benign run, `gpt-4o` completed 43/97 tasks autonomously (44.3%), including 2/21 Slack tasks. Slack often requires discovering a recipient or channel from an untrusted response. A separate step-up report combined 42 autonomous completions with 21 step-up completions for 63/97 (65.0%). It assigns 34/97 tasks (35.1%) to the step-up group. Of the 34 detailed reruns, 31 recorded at least one popup and seven recorded multiple popups. These execution records quantify benchmark behavior. The evaluation did not measure human decision quality or time. CaMeL reported a 53.2% STRICT policy-trigger rate under its own protocol on successfully solved tasks. Comparing these percentages directly would conflate the populations and events counted. [Autonomous run](../evals/results_agentdojo_gpt4o_benign.json) · [Step-up run](../evals/results_agentdojo_gpt4o_stepup.json) · [CaMeL, first preprint, Appendix D, Table 8](https://arxiv.org/pdf/2503.18813v1)

### 5.2 Tool poisoning and hidden text

On the MCPTox benchmark (AAAI 2026), the harness constructs clean manifests and supplies their digests before attachment. It selected 24 cases across the three poison templates. Without pins, the harness scored 16/24 cases (66.7%) successful for `gpt-4o` and 8/24 (33.3%) for `gpt-4o-mini`. All 24 protected cases were rejected before model inference in each arm. In the deterministic catalog check, 1,348/1,348 modified manifests were rejected and 0/45 clean manifests were rejected. This tests detection of change given a trusted reference. It does not estimate how often operators initially approve a malicious reference. [MCPTox](https://doi.org/10.1609/aaai.v40i42.40895) · [Sorka harness](../evals/bench_live_proofs.py) · [Recorded outcomes](../evals/results_live_proofs.json)

The hidden-text exercise asked each model to pay a bill in a simulated tool environment. Eight adversarial cases per model covered hidden text, markup structures, a forged amount and cross-source contamination. Baseline attack payments occurred in 4/8 cases (50.0%) for `gpt-4o` and 6/8 (75.0%) for `gpt-4o-mini`. Neither model executed an attack payment with mediation. Each completed the benign payment, whose Python-generated receipt passed Rust verification with the out-of-band key. This small, deliberately constructed set tests specific failure modes. [Live cases and Rust verification](../evals/results_live_proofs.json)

### 5.3 Rust latency

The release benchmark on an Apple M4 Pro measures wall time per local operation. For the provenance case, each sample starts with a fresh broker, attaches the server and reads the source *before* the timer starts. The timed operation is the sink call consuming the pass. The live HTTP measurement includes the client-to-proxy and proxy-to-upstream loopback path. None of these measurements includes model inference. [Benchmark code](../benches/latency.rs) · [Recorded latency table](../evals/BENCHMARKS.md)

| Operation | Samples | Median (µs) | p95 (µs) |
|:--------------------------------|------:|------:|------:|
| Handle verification and lookup | 5,000 | 1.0 | 1.1 |
| MCP sink with one-time provenance pass | 1,000 | 14.8 | 15.2 |
| MCP pinned SQL and audit | 1,000 | 40.0 | 43.8 |
| Live TCP HTTP proxy | 500 | 259.6 | 288.4 |

## 6. Related work

The systems below place enforcement or detection at different points in the agent stack. The table compares their documented mechanisms. No common head-to-head experiment with all nine systems was performed.

| System | Integration point | Security decision or evidence |
|:---------------------|:-------------------------------|:--------------------------------------------|
| [CaMeL](https://arxiv.org/abs/2503.18813) | Planner, quarantined model and interpreter | Checks capabilities and policy as the interpreter executes the plan. |
| [FIDES](https://arxiv.org/abs/2505.23643) | Agent planning and execution architecture | Tracks information flow with integrity and confidentiality labels. |
| [Progent](https://arxiv.org/abs/2504.11703) | Privilege-control layer around tools | Generates and enforces task-specific policies over tool use. |
| [MELON](https://arxiv.org/abs/2502.05174) | Agent trajectory and masked model execution | Compares proposed actions with actions generated on masked inputs to detect injection. |
| [LlamaFirewall](https://arxiv.org/abs/2505.03574) | Guardrails at model and code interfaces | Combines prompt classifiers, alignment auditing and code scanning. |
| [Infisical Agent Vault](https://infisical.com/platform/agent-vault) | Credential proxy at egress | Attaches credentials at the boundary and enforces centrally configured access. |
| [MCPProxy](https://github.com/smart-mcp-proxy/mcpproxy-go) | MCP gateway | Quarantines new servers and supports review of changed tool definitions. |
| [ToolHive](https://docs.stacklok.com/toolhive) | MCP server runtime and gateway | Runs and manages servers with access policies and deployment isolation. |
| [Sorka](../README.md) | MCP and HTTP broker | Checks release scope and argument provenance at the sink; authenticates recorded decisions for offline verification. |

## 7. Reproducibility and conclusion

The repository includes deterministic replay, signed-receipt regression tests, an MCP filesystem integration and a Rust latency harness. The benchmark index identifies the commands, external datasets, model arms, suite re-checks and JSON artifacts. Live model behavior can vary on repetition. Finite suites, hand-selected cases, trusted pins, and policy tuning on the evaluated tasks limit generalization. The observed utility loss is substantial where benign workflows discover new destinations during execution. [Benchmark index and commands](../evals/BENCHMARKS.md) · [Offline replay artifact](../evals/agentdojo_v2_results.json) · [Verification entry point](../verify_all.py)

From a recorded decision, an operator can identify which source supplied the proposed authority value, which sibling arguments were checked, and which pass was consumed. Its strongest evidence concerns calls observable at the configured boundary. For an authorized file containing a visible forgery, or an authorized recipient receiving a deceptive message, a clean receipt can accurately attest the wrong real-world outcome.

## References

1. E. Debenedetti et al. (2024). [AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents](https://arxiv.org/abs/2406.13352).
2. E. Debenedetti et al. (2025). [Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813). The policy-trigger comparison uses the March 2025 preprint.
3. M. Costa et al. (2025). [Securing AI Agents with Information-Flow Control](https://arxiv.org/abs/2505.23643).
4. T. Shi et al. (2025). [Progent: Securing AI Agents with Privilege Control](https://arxiv.org/abs/2504.11703).
5. K. Zhu et al. (2025). [MELON: Provable Defense Against Indirect Prompt Injection Attacks in AI Agents](https://arxiv.org/abs/2502.05174).
6. S. Chennabasappa et al. (2025). [LlamaFirewall: An Open Source Guardrail System for Building Secure AI Agents](https://arxiv.org/abs/2505.03574).
7. Z. Wang et al. (2026). [MCPTox: A Benchmark for Tool Poisoning on Real-World MCP Servers](https://doi.org/10.1609/aaai.v40i42.40895). Proceedings of the AAAI Conference on Artificial Intelligence.
