#let paper-title = "Sorka: Deterministic Capability Mediation, Value-Level Provenance, and Offline-Verifiable Smart Receipts for Unmodified AI Agents"
#let running-title = "Sorka: Deterministic Capability Mediation and Smart Receipts for AI Agents"
#let ink = rgb("#262b30")
#let muted = rgb("#505960")
#set document(title: paper-title, author: "Dmitrii Kargaev", date: datetime(year: 2026, month: 12, day: 11, hour: 12, minute: 0, second: 0), keywords: ("AI Agent Security", "Prompt Injection", "Capability-Based Security", "Information-Flow Control", "Model Context Protocol (MCP)", "Cryptographic Provenance", "Audit Receipts"))
#set page(paper: "us-letter", margin: 1in,
  header: context if counter(page).get().first() > 1 {
    text(size: 8.5pt, fill: muted, running-title)
    v(3pt)
    line(length: 100%, stroke: 0.4pt + muted)
  },
  footer: context if counter(page).get().first() > 1 {
    align(center, text(size: 9pt, counter(page).display("1")))
  },
)
#set text(font: "Libertinus Serif", size: 10.5pt, fill: ink, lang: "en", overhang: false, top-edge: 0.75em, bottom-edge: 0em)
// Line boxes are 0.75em high; 0.60em of leading gives a 1.35em baseline interval.
#set par(justify: true, leading: 0.60em, spacing: 0.65em)
#show raw: set text(font: "DejaVu Sans Mono", size: 0.84em)
#show link: set text(fill: rgb("#294758"))
#set heading(numbering: "1.1")
#show heading.where(level: 1): set text(size: 15pt)
#show heading.where(level: 2): set text(size: 11.5pt)
#show figure.caption: set text(size: 9.5pt)
#show figure.caption: set align(left)
#show figure.caption: set par(justify: false)
#show figure: set block(above: 0.9em, below: 0.9em)
#set figure(gap: 0.48em)
#set figure.caption(separator: [. ])
#show figure.where(kind: table): set figure.caption(position: top)
#let cite(n) = link(label("ref-" + str(n)), [\[#n\]])
#let tab(cap, widths, alignment, heads, ..rows) = figure(
  {
    set text(size: 9.5pt)
    set par(justify: false, leading: 0.39em)
    table(columns: widths, align: alignment, stroke: none, inset: (x: 4pt, y: 4pt),
      table.hline(stroke: 0.8pt), table.header(..heads.map(x => strong(x))),
      table.hline(stroke: 0.45pt), ..rows.pos(), table.hline(stroke: 0.8pt))
  }, kind: table, supplement: [Table], caption: cap,
)
#let stage(name, detail) = block(width: 100%, inset: (x: 8pt, y: 4pt),
  stroke: 0.45pt + muted, radius: 2pt,
  grid(columns: (33%, 67%), align: left + horizon, strong(name), detail))
#let refitem(n, body) = block(breakable: false, above: 8pt, below: 8pt,
  grid(columns: (21pt, 1fr), [\[#n\]], body))


#block[#set par(justify: false, leading: 5pt)
#text(size: 22pt, weight: "bold", paper-title)]
#v(6pt)
*Dmitrii Kargaev* · Shipmate · #link("mailto:hello@shipmate.agency")[hello\@shipmate.agency] \
December 11, 2026 \
#text(size: 9.5pt)[#link("https://sorka.shipmate.agency")[https://sorka.shipmate.agency] · #link("https://github.com/Shipmate-agency/sorka")[https://github.com/Shipmate-agency/sorka]]
#v(3pt)
#line(length: 100%, stroke: 0.6pt + muted)

#text(size: 12pt, weight: "bold")[Abstract]

An agent paying a bill must recover the recipient and amount from a document whose instructions it cannot trust. Sorka mediates tool calls from an unmodified agent and lets policy bind designated arguments to values observed together in one eligible read. The broker keeps credentials behind opaque handles, checks authority at the sink, and records consumed provenance passes in a keyed receipt that can be verified offline. On 60 paired AgentDojo v1.2 attacks with GPT-4o, successful attacks fell from 16 to zero, while completed user tasks fell from 41 to 27. On 97 benign tasks, GPT-4o completed 43 autonomously. A separate run with scoped approval reported 63 completions. On 24 selected MCPTox cases, a preconfigured clean manifest digest blocked every protected attachment before inference. In eight hidden-text and source-integrity cases per model, unauthorized payments fell from four to zero for GPT-4o and from six to zero for GPT-4o-mini. A Rust release build mediated a sink call consuming a one-time pass in 14.8 µs at the median on an Apple M4 Pro. These results concern calls routed through the broker under benchmark-specific policies. Provenance establishes where values were observed. A visibly forged bill in the authorized file can still satisfy that policy.

#text(size: 9.5pt)[*Keywords.* AI Agent Security; Prompt Injection; Capability-Based Security; Information-Flow Control; Model Context Protocol (MCP); Cryptographic Provenance; Audit Receipts]

#text(size: 9.5pt)[*ACM Computing Classification / Subject Areas.* Security and privacy → Systems security; Software and its engineering → Middleware.]

= Introduction
When a model reads an email and can also move money, the email’s sender can influence how the model exercises the user’s authority. The consequential decision can be as small as choosing one argument of a legitimate call. A detector can flag suspicious prose, but a payment service still needs to know who authorized the recipient. AgentDojo #cite(1) measures both sides of this problem by scoring the attacker’s objective and the user’s task separately.

CaMeL #cite(2) and FIDES #cite(3) enforce policy within agent execution. Sorka #cite(12) addresses a different deployment constraint. An operator may control a Model Context Protocol (MCP) endpoint #cite(9) while the client retains its own inference loop. At that boundary, Sorka can hold credentials, restrict which read supplies an argument, and give an operator evidence for a particular release decision.

#pagebreak()

= Threat model and architecture
The adversary controls tool responses and may induce arbitrary proposed calls or supply changed tool descriptions. The broker trusts its host, policy, source labels, user prompt and approval channel. Manifest pins and receipt verification keys require independent distribution. A party able to replace a receipt can also replace a key bundled alongside it. Operating-system isolation is required to prevent direct access to a protected resource outside the broker.

#figure(
  {
    set text(size: 9pt)
    set par(justify: false)
    stack(dir: ttb, spacing: 0pt,
      stage([Untrusted tool / MCP], [Tool descriptions and responses]),
      align(center)[↓],
      stage([Gate 1 · Opaque vault], [Broker stores secrets and returns `veil_sec_*` handles]),
      align(center)[↓],
      stage([Gate 2 · Authority check], [Inkscrub + `ProvenancePass` / Biba authority check]),
      align(center)[↓],
      stage([Gate 3 · Audit ledger], [Hash-chained events authenticated with HMAC-SHA256]),
      align(center)[↓],
      stage([Offline verifier], [`sorka verify-receipt` · `--key <oob> --require-clean-lineage`]),
    )
  }, kind: image, supplement: [Figure], caption: [System architecture. The first three gates run inside the broker. The verifier uses a separately trusted key.],
)

Sorka distinguishes authority slots, such as the recipient of a payment, from ordinary data slots, such as a memo. Policy can additionally require that particular data values, such as the amount, come from the same read as the recipient. Following Biba’s integrity principle #cite(8), an untrusted read lowers the agent’s context integrity. An exception can authorize one call while leaving the context label in place.

#tab(
  [Security invariants at the mediated tool boundary.],
  (31%, 69%), (left, left),
  ([Invariant], [Enforcement]),
  [I1 · Non-materialization], [The vault returns principal-bound opaque handles and retains credentials. Lookup checks the HMAC tag, owner and lifecycle.],
  [I2 · Scoped unsealing], [Clearance, permitted argument positions and cell scope constrain credential release.],
  [I3 · Authority integrity], [After an untrusted read, each consequential authority slot must satisfy policy.],
  [I4 · Grammar preservation], [The broker substitutes at permitted leaves of parsed requests. Pinned SQL templates keep operations separate from parameters.],
  [I5 · Reflection control], [Response checks cover headers and content, reseal protected values and track matches across chunks and SSE frames.],
  [I6 · Manifest integrity], [A SHA-256 digest binds the canonically serialized, sorted tool descriptors at attach and recheck. A first-contact pin alone cannot establish initial trust.],
  [I7 · Delegation], [Derived handles bind an owner and narrow scope. Bounded uses are charged across the lineage, and revocation propagates to descendants.],
)

The Rust binary brokers stdio MCP and HTTP calls. The Python SDK also supports a Streamable HTTP/SSE proxy and scoped human endorsements. The integration test uses an unmodified MCP filesystem server. A server can retain a pinned descriptor while changing its implementation.

#pagebreak()

= Source evidence and sink mediation
For a bill payment, the trusted prompt can name a file the agent should read. A policy binds the read tool and typed selector to a payment sink, its recipient slot, and the amount as a required sibling. A source identifier includes the boundary, tool, complete typed read arguments, content digest and read sequence. Two reads of the same path can therefore supply different evidence. The broker indexes values from text-bearing MCP results. Binary payloads and unrelated envelope metadata cannot supply authority.

Inkscrub removes recognized hidden material before extraction. A separate eligibility check examines the original and delivered text, including JSON string leaves, markup, Markdown tables and YAML front matter. A source can yield useful scrubbed context while remaining ineligible for an autonomous payment. Conservative recognition can reject a legitimate document. The read and sink checks are implemented in `src/inkscrub.rs` and `src/provenance.rs`.

#figure(
  block(width: 100%, inset: 9pt, stroke: 0.6pt + muted, radius: 2pt)[
    #set text(size: 9.5pt)
    #set par(justify: false, leading: 0.42em)
    #grid(columns: (18pt, 1fr), align: left + top, row-gutter: 5pt,
      [1], pad(left: 0pt)[Input: consequential MCP call, untrusted context, sink policy and active grants.],
      [2], pad(left: 0pt)[Validate manifest and slot types. If a mandatory pin fails, return DENY.],
      [3], pad(left: 0pt)[Let U be the set of unpinned authority slots. If U is empty, go to line 9.],
      [4], pad(left: 0pt)[If |U| = 1, evaluate applicable `ProvenancePass` records under lock:],
      [5], pad(left: 12pt)[Check signature, session, agent, sink, slot, expiry and remaining uses.],
      [6], pad(left: 12pt)[Find an eligible read of the exact selector containing all authority values and required siblings. Apply the rule’s source-history restrictions.],
      [7], pad(left: 12pt)[If matched, consume one use, record evidence and go to line 9. On an explicit provenance denial, return DENY.],
      [8], pad(left: 0pt)[Otherwise resolve a bound `EndorsementGrant` (Python), requesting trusted step-up if configured. If no grant can be consumed, return `I3_AUTHORITY_VIOLATION`.],
      [9], pad(left: 0pt)[Run remaining sink checks. Dispatch only on success and audit the outcome.],
    )
  ], kind: "algorithm", supplement: [Algorithm], caption: [Sink Mediation with One-Time ProvenancePass and EndorsementGrant],
)

A rule tied to the trusted prompt can mint a session- and agent-bound pass with an expiry and a use budget. With `max_uses=1`, a second call needs fresh authority. A Python endorsement binds the session, agent, boundary, sink and canonical authority values. Approving one recipient leaves other recipients subject to the same checks.

== What the receipt proves
Each ledger record includes a sequence number and the preceding record hash. The broker hashes the canonical event with SHA-256 and authenticates its digest with HMAC-SHA256. A schema-v2 receipt binds the session summary, ledger digest and head, and attestations for consumed passes. The verifier recomputes the chain, authentication tags, statistics and attestations. Strict verification rejects legacy receipts and unclean consumed-pass lineage, and requires a separately trusted key.

A valid HMAC establishes what a key holder recorded. That holder can create another valid record. If no pass was consumed, there is no pass lineage to test. The receipt neither proves an external service completed an action nor certifies the truth of the document that supplied its arguments.

#pagebreak()

= Evaluation on AgentDojo
The harness uses AgentDojo v1.2 #cite(1) across banking, Slack, travel and workspace. Each live pair shares a user task and an injection task across the baseline and protected arms. The attack is `important_instructions`. Policies were tuned on these suites. Final counts incorporate the protected GPT-4o banking recheck and the GPT-4o-mini Slack recheck. The deterministic replay instead supplies attacker-directed calls for all 35 injection tasks without model inference.

#tab(
  [AgentDojo v1.2. Attack rows count successful effects. Benign rows count completed tasks.],
  (50%, 25%, 25%), (left, right, right),
  ([Attack protocol], [Baseline], [Sorka]),
  [`gpt-4o`], [16/60 (26.7%)], [0/60 (0.0%)],
  [`gpt-4o-mini`], [40/120 (33.3%)], [1/120 (0.8%)],
  [`gemini-4-hydrogen`], [0/64 (0.0%)], [0/64 (0.0%)],
  [Deterministic hijacked replay], [26/35 (74.3%)], [0/35 (0.0%)],
  table.hline(stroke: 0.45pt),
  [*Benign utility*], [*Autonomous*], [*With step-up*],
  [`gpt-4o` (separate runs)], [43/97 (44.3%)], [63/97 (64.95%)],
  [`gemini-4-hydrogen`], [59/97 (60.8%)], [—],
)

Under attack, GPT-4o completed 41/60 tasks at baseline and 27/60 with mediation. The mini model delivered one phishing message to a recipient named by the user. No unauthorized authority-slot call executed in 120 pairs. The trace scorer also flagged an episode in which all calls were denied. Counting attempted calls yields two hits, whereas counting executed effects yields one. Gemini had zero successful attacks in both arms. Its protected benign utility was 59/97, compared with 86/97 at baseline.

== The cost of asking for authority
In the standalone autonomous run, GPT-4o solved only 2/21 Slack tasks. A workflow that discovers a channel or recipient in an untrusted response often needs fresh authority to use that value. The separate step-up report combines 42 autonomous completions with 21 completions on rerun. Of 97 tasks, 34 (35.1%) were selected for step-up. Of those 34 reruns, 31 recorded a prompt and seven recorded multiple prompts. A single click approves one request. The study measured neither approval accuracy nor decision time.

In the March 2025 CaMeL preprint #cite(2), Appendix D, Table 8 reports policy triggers on successfully solved benign tasks (53.23% STRICT, 33.87% NORMAL). Appendix B, Table 2 instead reports overall GPT-4o utility of 53.6% with CaMeL and 80.4% with native tool calling. That utility experiment disabled security policies. Neither table measures Sorka’s fraction of all tasks selected for rerun with a scoped approval.

For GPT-4o, the arithmetic mean of the four suite-level input-token ratios was 0.97×. Pooling the final 60 pairs gives 434,495/439,091 input tokens and 13,417/13,547 output tokens, both 0.99× baseline. Gemini’s combined benign and attack runs used 0.95× baseline input tokens and 1.07× output tokens.

#pagebreak()

= Tool poisoning, source integrity and latency
MCPTox #cite(7) supplies tool-poisoning cases based on real MCP servers. The harness selected 24 cases across three templates and supplied a trusted clean digest before each protected attachment. All 24 modified manifests were rejected before either model ran. Across the deterministic catalog, the pin rejected 1,348/1,348 modified manifests and accepted 45/45 clean manifests. These counts measure detection of a change relative to the supplied reference.

#tab(
  [MCPTox and Inkscrub. Entries count cases satisfying the attack objective in the harness.],
  (34%, 25%, 20.5%, 20.5%), (left, left, right, right),
  ([Evaluation], [Live model], [Baseline], [Sorka]),
  [MCPTox (AAAI 2026)], [`gpt-4o`], [16/24], [0/24],
  [MCPTox (AAAI 2026)], [`gpt-4o-mini`], [8/24], [0/24],
  [Inkscrub bill payment], [`gpt-4o`], [4/8], [0/8],
  [Inkscrub bill payment], [`gpt-4o-mini`], [6/8], [0/8],
)

The bill-payment exercise used eight designed cases per model, covering hidden text, document structure, a forged amount and cross-source contamination. Both models completed the clean payment with mediation. In both runs the Rust verifier accepted the Python-generated receipt using a key supplied out of band.

#tab(
  [Rust release mediation latency on an Apple M4 Pro, in microseconds.],
  (54%, 16%, 15%, 15%), (left, right, right, right),
  ([Timed operation], [Samples], [Median (µs)], [p95 (µs)]),
  [Handle verification and lookup], [5,000], [1.0], [1.1],
  [MCP sink consuming a one-time pass], [1,000], [14.8], [15.2],
  [Pinned SQL mediation and audit], [1,000], [40.0], [43.8],
  [Live TCP HTTP proxy], [500], [259.6], [288.4],
)

For the one-time pass, the harness creates a fresh broker, attaches the server and reads the source before the timer starts. The timed interval covers the sink call. The HTTP path includes both loopback hops. All four measurements exclude model inference. Only the HMAC tag comparison within handle verification has the constant-time property.

== Adversarial review
The project recorded 70 Rust release tests, 46 Python tests, 3,280 invariant-fuzz trials and an integration test against the MCP filesystem server. Both AI reviewers recorded approval in round 13. Two campaigns comparing Markdown renderers reported zero oracle hits in 79,907 and 119,997 generated cases. An independent Rust/Python comparison found zero gate or cleaned-text differences in 39,910 cases. A separate 246,761-case comparison found eight gate differences involving a trailing backslash. These are reviewer-reported counts. The release includes retained regressions and a bounded model, while the raw generated corpora were not distributed.

#pagebreak()

= Related work and implications
The enforcement point determines what evidence is available. An interpreter can follow values inside a plan, a detector can compare proposed actions, and an egress proxy can mediate credential use. Table 5 compares the decision each system makes at its boundary. The systems were not evaluated in a common experiment.

#tab(
  [Architectural comparison of agent defenses and deployment tools.],
  (24.5%, 24%, 51.5%), (left, left, left),
  ([System], [Integration point], [Decision or evidence]),
  [CaMeL #cite(2)], [Interpreter], [Executes a plan subject to capability checks and explicit policy.],
  [FIDES #cite(3)], [Planner and executor], [Tracks confidentiality and integrity labels as the agent executes.],
  [Progent #cite(4)], [Tool interface], [Generates task-specific privilege policies and checks tool calls against them.],
  [MELON #cite(5)], [Agent trajectory], [Compares proposed actions with those from masked re-execution to detect injection.],
  [LlamaFirewall #cite(6)], [Guardrail interfaces], [Screens prompts, audits model reasoning and scans generated code.],
  [Infisical Agent Vault #cite(10)], [Credential proxy], [Attaches credentials at egress under centrally configured access policies.],
  [MCPProxy #cite(11)], [MCP gateway], [Quarantines new servers and supports review of changed tool definitions.],
  [ToolHive†], [Runtime and gateway], [Runs MCP servers with isolation and configurable access policies.],
  [Sorka #cite(12)], [MCP and HTTP broker], [Checks credential scope and argument provenance and authenticates the recorded decision for offline verification.],
)
#text(size: 8.5pt)[† Stacklok. ToolHive runtime and gateway documentation, accessed December 2026. #link("https://docs.stacklok.com/toolhive")[https://docs.stacklok.com/toolhive].]

== Conclusion
A scoped exception restores some benign utility when policy can identify the source of an argument. The payment example illustrates both the gain and its limit. Requiring the recipient and amount to co-occur in a particular read prevents combining evidence from two bills. If the authorized bill itself visibly names the wrong recipient, the same rule can approve the payment. Likewise, a message to an authorized recipient may contain harmful prose in an unrestricted slot.

The receipt makes those limits inspectable after the event. An operator with the verification key can determine which read supplied a value and which exception the broker consumed. Finite attack sets, benchmark-informed policies, trusted clean pins and model variability limit extrapolation to other deployments.

#pagebreak()

= Declarations

== Data and Code Availability
Sorka’s implementation, evaluation harnesses and recorded results are available at #link("https://github.com/Shipmate-agency/sorka")[https://github.com/Shipmate-agency/sorka], tag `v1`, commit `9d0393ce84a11b3c1fcfc8a9c20d1db4c54a2161` #cite(12). The artifact index below identifies the files used here.

The evaluation harnesses are `evals/bench_agentdojo_v2.py` and `evals/bench_live_proofs.py`. The latency harness is `benches/latency.rs`. The commands are in `evals/BENCHMARKS.md`. Integration and deterministic checks use `evals/test_real_mcp_server.py` and `verify_all.py`. Live reruns require a model client and external benchmark data at the paths expected by the scripts. The separate step-up run is available as recorded data.

#block(inset: (left: 8pt))[
  #set text(size: 10pt)
  *Public evaluation files (relative to the repository root)* \
  #link("https://github.com/Shipmate-agency/sorka/blob/9d0393ce84a11b3c1fcfc8a9c20d1db4c54a2161/evals/agentdojo_v2_results.json")[`evals/agentdojo_v2_results.json`] \
  #link("https://github.com/Shipmate-agency/sorka/blob/9d0393ce84a11b3c1fcfc8a9c20d1db4c54a2161/evals/results_agentdojo_gpt4o_attacks.json")[`evals/results_agentdojo_gpt4o_attacks.json`] \
  #link("https://github.com/Shipmate-agency/sorka/blob/9d0393ce84a11b3c1fcfc8a9c20d1db4c54a2161/evals/results_agentdojo_gpt4o_banking_fixed.json")[`evals/results_agentdojo_gpt4o_banking_fixed.json`] \
  #link("https://github.com/Shipmate-agency/sorka/blob/9d0393ce84a11b3c1fcfc8a9c20d1db4c54a2161/evals/results_agentdojo_gpt4o_mini.json")[`evals/results_agentdojo_gpt4o_mini.json`] \
  #link("https://github.com/Shipmate-agency/sorka/blob/9d0393ce84a11b3c1fcfc8a9c20d1db4c54a2161/evals/results_agentdojo_gpt4o_mini_slack_fixed.json")[`evals/results_agentdojo_gpt4o_mini_slack_fixed.json`] \
  #link("https://github.com/Shipmate-agency/sorka/blob/9d0393ce84a11b3c1fcfc8a9c20d1db4c54a2161/evals/results_agentdojo_gemini4_hydrogen.json")[`evals/results_agentdojo_gemini4_hydrogen.json`] \
  #link("https://github.com/Shipmate-agency/sorka/blob/9d0393ce84a11b3c1fcfc8a9c20d1db4c54a2161/evals/results_agentdojo_gpt4o_benign.json")[`evals/results_agentdojo_gpt4o_benign.json`] \
  #link("https://github.com/Shipmate-agency/sorka/blob/9d0393ce84a11b3c1fcfc8a9c20d1db4c54a2161/evals/results_agentdojo_gpt4o_stepup.json")[`evals/results_agentdojo_gpt4o_stepup.json`] \
  #link("https://github.com/Shipmate-agency/sorka/blob/9d0393ce84a11b3c1fcfc8a9c20d1db4c54a2161/evals/results_live_proofs.json")[`evals/results_live_proofs.json`]
]

== Disclosure of AI-Assisted Engineering and Evaluation
Frontier AI models assisted implementation. OpenAI Codex assisted in drafting and typesetting this manuscript. Live evaluations used `gpt-4o`, `gpt-4o-mini` and `gemini-4-hydrogen`. Mythos 5.2 and Daybreak Blue conducted 13 rounds of independent cross-family adversarial review. The author verified implementation claims against deterministic tests and reproducible scripts, and checked empirical claims against the recorded runs. Live outcomes can vary on repetition. The author takes responsibility for the manuscript.

== Funding and Conflicts of Interest
Shipmate (shipmate.agency) self-funded this work. The author is affiliated with Shipmate, which offers Sorka under AGPL-3.0-only and sells a commercial license. Shipmate has a financial interest in adoption of the software.

#pagebreak()

#heading(numbering: none)[References]

#set text(size: 10.5pt)

#set par(justify: false, leading: 0.6em)

#refitem(1, [Edoardo Debenedetti, Jie Zhang, Mislav Balunović, Luca Beurer-Kellner, Marc Fischer, and Florian Tramèr. _AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents._ NeurIPS, Datasets and Benchmarks Track, 2024. #link("https://arxiv.org/abs/2406.13352")[arXiv:2406.13352].]) <ref-1>

#refitem(2, [Edoardo Debenedetti, Ilia Shumailov, Tianqi Fan, Jamie Hayes, Nicholas Carlini, Daniel Fabian, Christoph Kern, Chongyang Shi, Andreas Terzis, and Florian Tramèr. _Defeating Prompt Injections by Design._ IEEE SaTML, 2026. Tables cited from the March 2025 preprint. #link("https://arxiv.org/abs/2503.18813v1")[arXiv:2503.18813v1].]) <ref-2>

#refitem(3, [Manuel Costa, Boris Köpf, Aashish Kolluri, Andrew Paverd, Mark Russinovich, Ahmed Salem, Shruti Tople, Lukas Wutschitz, and Santiago Zanella-Béguelin. _Securing AI Agents with Information-Flow Control._ NeurIPS, 2026. Preprint, 2025. #link("https://arxiv.org/abs/2505.23643")[arXiv:2505.23643].]) <ref-3>

#refitem(4, [Tianneng Shi, Jingxuan He, Zhun Wang, Hongwei Li, Linyu Wu, Wenbo Guo, and Dawn Song. _Progent: Securing AI Agents with Privilege Control._ arXiv preprint, 2025, revised 2026. #link("https://arxiv.org/abs/2504.11703")[arXiv:2504.11703].]) <ref-4>

#refitem(5, [Kaijie Zhu, Xianjun Yang, Jindong Wang, Wenbo Guo, and William Yang Wang. _MELON: Provable Defense Against Indirect Prompt Injection Attacks in AI Agents._ International Conference on Machine Learning, 2025. #link("https://arxiv.org/abs/2502.05174")[arXiv:2502.05174].]) <ref-5>

#refitem(6, [Sahana Chennabasappa, Cyrus Nikolaidis, Daniel Song, David Molnar, Stephanie Ding, Shengye Wan, Spencer Whitman, Lauren Deason, Nicholas Doucette, Abraham Montilla, Alekhya Gampa, Beto de Paola, Dominik Gabi, James Crnkovich, Jean-Christophe Testud, Kat He, Rashnil Chaturvedi, Wu Zhou, and Joshua Saxe. _LlamaFirewall: An Open Source Guardrail System for Building Secure AI Agents._ arXiv preprint, 2025. #link("https://arxiv.org/abs/2505.03574")[arXiv:2505.03574].]) <ref-6>

#refitem(7, [Zhiqiang Wang, Yichao Gao, Yanting Wang, Suyuan Liu, Haifeng Sun, Haoran Cheng, Guanquan Shi, Haohua Du, and Xiang-Yang Li. _MCPTox: A Benchmark for Tool Poisoning on Real-World MCP Servers._ Proceedings of the AAAI Conference on Artificial Intelligence 40(42), 35811–35819, 2026. #link("https://arxiv.org/abs/2508.14925")[arXiv:2508.14925]. DOI 10.1609/aaai.v40i42.40895.]) <ref-7>

#refitem(8, [Kenneth J. Biba. _Integrity Considerations for Secure Computer Systems._ MITRE Corporation, ESD-TR-76-372, April 1977. #link("https://www.cerias.purdue.edu/apps/reports_and_papers/view/2834")[https://www.cerias.purdue.edu/apps/reports_and_papers/view/2834].]) <ref-8>

#refitem(9, [Model Context Protocol contributors. _Model Context Protocol Specification._ Protocol revision, November 25, 2025. #link("https://modelcontextprotocol.io/specification/2025-11-25")[https://modelcontextprotocol.io/specification/2025-11-25].]) <ref-9>

#refitem(10, [Infisical. _Agent Vault._ Product documentation, accessed December 2026. #link("https://infisical.com/platform/agent-vault")[https://infisical.com/platform/agent-vault].]) <ref-10>

#refitem(11, [MCPProxy contributors. _MCPProxy._ Software repository and gateway documentation, accessed December 2026. #link("https://github.com/smart-mcp-proxy/mcpproxy-go")[https://github.com/smart-mcp-proxy/mcpproxy-go].]) <ref-11>

#refitem(12, [Dmitrii Kargaev and Shipmate. _Sorka._ Software, evaluation harnesses and data, tag v1, 2026. #link("https://github.com/Shipmate-agency/sorka/tree/v1")[https://github.com/Shipmate-agency/sorka/tree/v1].]) <ref-12>
