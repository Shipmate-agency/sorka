//! Sorka by Shipmate — single-binary Rust capability membrane.
//!
//! Modules:
//! - [`lattice`]: Dual security lattice (`Clearance x Monotonic Biba I_ctx x Product Scope Pi_HTTP x Pi_MCP`)
//! - [`store`]: Sealed Capability Store Sigma (non-materializable HMAC handles, constant-time verify, DAG delegation, oracle ledger)
//! - [`canonical`]: Invariant I4 strict canonical wire parser (dup JSON keys, fixpoint URLs, headers, Host validation)
//! - [`providers`]: 34-provider `.env` / `.env.schema` auto-scoping registry
//! - [`config`]: Declarative JSON policy & secret-registration loader (`${VAR}` expansion)
//! - [`unseal`]: Grammar-typed AST leaf-terminal unsealer (JSON, URL query, form-urlencoded, HTTP headers, Basic Auth)
//! - [`reflection`]: Invariant I5 multi-encoding reflection quarantine & bounded-memory streaming chunk/SSE guard
//! - [`audit`]: Hash-chained HMAC-SHA256 JSONL audit ledger, signed JSON/HTML compliance receipts & tamper verifier
//! - [`tls`]: Pure-Rust Ephemeral Per-Session ECDSA P-256 CA & SNI-verifying `rustls` server/client configs
//! - [`broker`]: Core `VeilCapBroker` TCB mediating HTTP/HTTPS & MCP boundaries (Invariants I1–I7)
//! - [`mcp`]: Full-manifest SHA-256 MCP STDIO proxy (`sorka mcp-proxy`)
//! - [`proxy`]: Real local HTTP + Ephemeral-CA HTTPS MITM forward proxy (`VeilCapHttpProxy`)
//! - [`sandbox`]: macOS Seatbelt (`sandbox-exec`) & Linux Landlock confinement profile generator (`--sandbox`)
//! - [`cli`]: Drop-in CLI (`wrap`, `run`, `mcp-proxy`, `verify-receipt`) with zero-leak child env sanitization

pub mod audit;
pub mod broker;
pub mod canonical;
pub mod cli;
pub mod config;
mod diagnostics;
pub mod inkscrub;
pub mod lattice;
pub mod provenance;
pub mod mcp;
pub mod providers;
pub mod proxy;
pub mod reflection;
pub mod sandbox;
pub mod scrub;
pub mod store;
pub mod tls;
pub mod unseal;
