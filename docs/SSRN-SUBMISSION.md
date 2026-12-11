---
papersize: us-letter
margin:
  x: 1in
  y: 1in
fontsize: 10.5pt
---

# SSRN submission sheet

**Title**  
Sorka: Deterministic Capability Mediation, Value-Level Provenance, and Offline-Verifiable Smart Receipts for Unmodified AI Agents

**Author**  Dmitrii Kargaev · Shipmate · hello@shipmate.agency · **Date written**  December 11, 2026

**Abstract Body**

An agent paying a bill must recover the recipient and amount from a document whose instructions it cannot trust. Sorka mediates tool calls from an unmodified agent and lets policy bind designated arguments to values observed together in one eligible read. The broker keeps credentials behind opaque handles, checks authority at the sink, and records consumed provenance passes in a keyed receipt that can be verified offline. On 60 paired AgentDojo v1.2 attacks with GPT-4o, successful attacks fell from 16 to zero, while completed user tasks fell from 41 to 27. On 97 benign tasks, GPT-4o completed 43 autonomously. A separate run with scoped approval reported 63 completions. On 24 selected MCPTox cases, a preconfigured clean manifest digest blocked every protected attachment before inference. In eight hidden-text and source-integrity cases per model, unauthorized payments fell from four to zero for GPT-4o and from six to zero for GPT-4o-mini. A Rust release build mediated a sink call consuming a one-time pass in 14.8 µs at the median on an Apple M4 Pro. These results concern calls routed through the broker under benchmark-specific policies. Provenance establishes where values were observed. A visibly forged bill in the authorized file can still satisfy that policy.

**Keywords**  
AI Agent Security; Prompt Injection; Capability-Based Security; Information-Flow Control; Model Context Protocol (MCP); Cryptographic Provenance; Audit Receipts

**Suggested SSRN networks and eJournals**  
Computer Science Research Network. Select Security & Privacy (Cybersecurity, Privacy, & Networks eJournal) as the primary subject. Also consider Artificial Intelligence and Software Engineering.

**Declarations**

**Data and code availability.** Sorka’s code, harnesses and recorded results are public at https://github.com/Shipmate-agency/sorka, tag `v1`, commit `9d0393ce84a11b3c1fcfc8a9c20d1db4c54a2161`.

**AI-assisted engineering and evaluation.** Frontier AI models assisted implementation. OpenAI Codex assisted in drafting and typesetting this manuscript. Live evaluations used gpt-4o, gpt-4o-mini and gemini-4-hydrogen. Mythos 5.2 and Daybreak Blue conducted 13 rounds of independent cross-family adversarial review. The author verified implementation claims against deterministic tests and reproducible scripts, and checked empirical claims against the recorded runs. Live outcomes can vary on repetition. The author takes responsibility for the manuscript.

**Funding and conflicts of interest.** Shipmate (shipmate.agency) self-funded this work. The author is affiliated with Shipmate, which offers Sorka under AGPL-3.0-only and sells a commercial license. Shipmate has a financial interest in adoption of the software.

**Pre-upload checklist**

- [x] Author name `Dmitrii Kargaev` matches SSRN, paper body, and PDF metadata.
- [ ] Confirm the verification statement, affiliation, email and commercial interest.
- [x] Uploaded `docs/sorka-paper.pdf` to SSRN on December 11, 2026 — **SSRN Abstract ID: `7813358`** (`https://papers.ssrn.com/sol3/papers.cfm?abstract_id=7813358`, CC BY, CSRN: Cybersecurity/Privacy/Networks, AI, Software Engineering).
