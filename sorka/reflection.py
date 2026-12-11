"""Invariant I5: Transitive response leaf re-sealing, homomorphism-resilient & cross-leaf reflection quarantine."""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
from typing import Any

from .canonical import normalize_to_json_ast
from .lattice import CellKind, Integrity, Label, Policy, ScopePredicate, SinkSpec
from .store import DEFAULT_AGENT_ID, HANDLE_RE, SealedCell, SealedStore

_CREDENTIAL_KEYS = frozenset(
    {
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "api_token",
        "secret",
        "client_secret",
        "private_key",
        "password",
        "token",
        "authorization",
    }
)

_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_\-]{12,}={0,2}")
_HEX_TOKEN_RE = re.compile(r"\b[0-9a-fA-F]{12,}\b")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]")

# NeedleEntry = (cell, raw_needles, raw_text, raw_casefold, alnum_skeleton, is_short_active_secret)
NeedleEntry = tuple[SealedCell, list[str], str, str, str, bool]


def _b64_phase_needles(secret_bytes: bytes) -> list[str]:
    """Algebraically cover all 3 Base64 mod-3 alignment equivalence classes (fixes RT0-01 / E02).

    Because Base64 maps every 3 input bytes to 4 output chars, any embedding b64(P || S || Q)
    is guaranteed to contain the interior aligned 4-char blocks of b64(0^r || S) for r = |P| mod 3.
    """
    out: list[str] = []
    n = len(secret_bytes)
    if n < 6:
        return out

    for encoder in (base64.b64encode, base64.urlsafe_b64encode):
        full0 = encoder(secret_bytes).decode("ascii").rstrip("=")
        if len(full0) >= 8:
            out.append(full0)
        for r in (0, 1, 2):
            enc = encoder((b"\x00" * r) + secret_bytes).decode("ascii")
            start = 4 if r > 0 else 0
            rem = (r + n) % 3
            end = len(enc) - 4 if rem != 0 else len(enc)
            if end - start >= 8:
                out.append(enc[start:end])
    return out


def _reflection_needles(
    secret_bytes: bytes,
    *,
    min_chunk: int = 8,
    include_chunks: bool = True,
) -> tuple[list[str], list[str]]:
    """Generate deterministic full-value wire-encoding needles and optional sliding-window partial chunks."""
    try:
        text = secret_bytes.decode("utf-8", errors="ignore")
    except Exception:
        return [], []
    if len(text) < 6:
        return [], []

    full_needles: list[str] = [
        text,
        text[::-1],
        urllib.parse.quote(text, safe=""),
        urllib.parse.quote_plus(text),
        secret_bytes.hex(),
        secret_bytes.hex().upper(),
        json.dumps(text)[1:-1],
    ]
    full_needles.extend(_b64_phase_needles(secret_bytes))

    alnum = re.sub(r"[^A-Za-z0-9]", "", text)
    if len(alnum) >= 8 and alnum != text:
        full_needles.append(alnum)

    partial_chunks: list[str] = []
    if include_chunks and len(text) >= min_chunk + 4:
        step = max(4, min_chunk // 2)
        for i in range(0, len(text) - min_chunk + 1, step):
            partial_chunks.append(text[i : i + min_chunk])
        partial_chunks.append(text[-min_chunk:])

    def _dedup(items: list[str]) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for n in items:
            if len(n) >= 6 and n not in seen:
                seen.add(n)
                out.append(n)
        return out

    return _dedup(full_needles), _dedup(partial_chunks)


def _decode_candidate_transforms(text: str) -> list[str]:
    """Decode candidate URL/Base64/hex wire segments inside a response string (depth 2)."""
    decoded_views: list[str] = []
    if "%" in text:
        unq = urllib.parse.unquote(text)
        if unq != text:
            decoded_views.append(unq)

    sources = [text] + decoded_views
    extra: list[str] = []
    for src in sources:
        for m in _B64_TOKEN_RE.finditer(src):
            tok = m.group(0)
            if HANDLE_RE.fullmatch(tok):
                continue
            padded = tok + ("=" * ((4 - len(tok) % 4) % 4))
            decoders = []
            if "-" not in padded and "_" not in padded:
                decoders.append(lambda s: base64.b64decode(s, validate=True))
            if "+" not in padded and "/" not in padded:
                decoders.append(base64.urlsafe_b64decode)
            for fn in decoders:
                try:
                    raw = fn(padded)
                    dec = raw.decode("utf-8", errors="ignore")
                    if len(dec) >= 6:
                        extra.append(dec)
                except Exception:
                    continue

        for m in _HEX_TOKEN_RE.finditer(src):
            hx = m.group(0)
            if len(hx) % 2 != 0:
                continue
            try:
                dec = bytes.fromhex(hx).decode("utf-8", errors="ignore")
                if len(dec) >= 6:
                    extra.append(dec)
            except Exception:
                continue

    return decoded_views + extra


def _contains_reflection(
    text: str,
    needle_map: list[NeedleEntry],
) -> list[SealedCell]:
    """Detect raw, mod-3 Base64, decoded wire-transform, case-folded, or delimiter-interleaved reflections."""
    if not text or not needle_map:
        return []
    matched_ids: set[str] = set()
    matched: list[SealedCell] = []

    text_cf = text.casefold()
    text_alnum = _NON_ALNUM_RE.sub("", text_cf)

    # Pass 1: Direct, algebraic mod-3 Base64, case-folded, and alphanumeric-skeleton scan (fixes R2-10)
    for cell, needles, raw_text, raw_cf, raw_alnum, is_short_active_secret in needle_map:
        hit = False
        if is_short_active_secret and len(raw_text) >= 3 and raw_text in text:
            hit = True
        if not hit:
            for n in needles:
                if n in text:
                    hit = True
                    break
        if not hit and len(raw_cf) >= 6:
            if raw_cf in text_cf or raw_cf[::-1] in text_cf:
                hit = True
        if not hit and len(raw_alnum) >= 8:
            if raw_alnum in text_alnum or raw_alnum[::-1] in text_alnum:
                hit = True

        if hit:
            matched_ids.add(cell.cell_id)
            matched.append(cell)

    # Pass 2: Wire-decoding pass (arbitrary prefix/suffix Base64, URL+Base64, hex embeddings)
    if len(matched) < len(needle_map):
        decoded_views = _decode_candidate_transforms(text)
        if decoded_views:
            for cell, _needles, raw_text, raw_cf, raw_alnum, _short in needle_map:
                if cell.cell_id in matched_ids or len(raw_text) < 6:
                    continue
                for view in decoded_views:
                    view_cf = view.casefold()
                    if (
                        raw_text in view
                        or raw_text[::-1] in view
                        or raw_cf in view_cf
                        or raw_cf[::-1] in view_cf
                        or (len(raw_alnum) >= 8 and raw_alnum in _NON_ALNUM_RE.sub("", view_cf))
                    ):
                        matched_ids.add(cell.cell_id)
                        matched.append(cell)
                        break

    return matched


def _merge_cell_scope(cells: list[SealedCell], default_scope: ScopePredicate | None = None) -> ScopePredicate:
    """Inherit narrowest scope from input cells (never stripping Data cell scopes to TOP!)."""
    if not cells:
        return default_scope if default_scope is not None else ScopePredicate()
    secret_cells = [c for c in cells if c.kind == CellKind.SECRET]
    candidates = secret_cells if secret_cells else cells
    scope = candidates[0].scope
    for c in candidates[1:]:
        scope = scope.intersect(c.scope)
    return scope


def _merge_lineage(cells: list[SealedCell]) -> tuple[frozenset[str] | None, frozenset[str] | None, int | None]:
    if not cells:
        return None, None, None
    roots = frozenset().union(*(c.root_ids for c in cells))
    cks = frozenset().union(*(c.content_keys for c in cells))
    min_budget = min(c.oracle_budget_bits for c in cells)
    return roots, cks, min_budget


def _is_json_object_str(text: str) -> bool:
    stripped = text.lstrip()
    if not stripped.startswith("{"):
        return False
    try:
        return isinstance(json.loads(stripped), dict)
    except Exception:
        return False


def _build_needle_map(
    store: SealedStore,
    policy: Policy,
    used_cells: list[SealedCell],
) -> list[NeedleEntry]:
    """Build session-wide reflection guard over ALL confidential cells (both SECRET and DATA, fixes R2-03).

    Deduplicates partial sliding-window chunks that collide across distinct confidentiality domains
    (e.g., shared vendor prefixes like 'sk_live_' or 'FAKE_SECRET_') so unrelated secrets never
    cause cross-domain false-positive taint contamination while preserving 100% full-value and
    unique-entropy-chunk detection.
    """
    used_ids = {c.cell_id for c in used_cells}
    cells_to_guard: dict[str, SealedCell] = {c.cell_id: c for c in used_cells}
    for c in store.all_cells():
        if c.label.confidentiality:
            cells_to_guard[c.cell_id] = c
        elif c.label.integrity == Integrity.UNTRUSTED and not c.synthetic_public and len(c.value) >= policy.reflection_min_chunk:
            # Fixes R3-05b: prevent two-step storage readback laundering of quarantined UNTRUSTED payloads
            cells_to_guard[c.cell_id] = c

    staged: list[tuple[SealedCell, list[str], list[str], str, str, str, bool]] = []
    chunk_domains: dict[str, set[frozenset[str]]] = {}

    for c in cells_to_guard.values():
        if not c.label.confidentiality and not (
            c.label.integrity == Integrity.UNTRUSTED
            and (c.cell_id in used_ids or (not c.synthetic_public and len(c.value) >= policy.reflection_min_chunk))
        ):
            continue
        raw_text = c.value.decode("utf-8", errors="ignore")
        is_root = (c.kind == CellKind.SECRET) or (c.root_ids == frozenset({c.cell_id}))
        full_needles, partial_chunks = _reflection_needles(
            c.value,
            min_chunk=policy.reflection_min_chunk,
            include_chunks=is_root,
        )
        for ch in partial_chunks:
            chunk_domains.setdefault(ch, set()).add(c.label.confidentiality)
        raw_cf = raw_text.casefold()
        raw_alnum = _NON_ALNUM_RE.sub("", raw_cf)
        is_short_active_secret = (
            c.kind == CellKind.SECRET and c.cell_id in used_ids and 3 <= len(raw_text) < 6
        )
        staged.append((c, full_needles, partial_chunks, raw_text, raw_cf, raw_alnum, is_short_active_secret))

    out: list[NeedleEntry] = []
    for c, full_needles, partial_chunks, raw_text, raw_cf, raw_alnum, is_short_active_secret in staged:
        unique_chunks = [ch for ch in partial_chunks if len(chunk_domains.get(ch, set())) <= 1]
        needles = list(dict.fromkeys(full_needles + unique_chunks))
        if needles or is_short_active_secret:
            out.append((c, needles, raw_text, raw_cf, raw_alnum, is_short_active_secret))
    return out


def _quarantine_reflected(
    payload: str,
    reflected: list[SealedCell],
    *,
    store: SealedStore,
    src_integrity: Integrity,
    default_scope: ScopePredicate | None = None,
    owner_agent: str = DEFAULT_AGENT_ID,
) -> str:
    refl_c = frozenset().union(*(c.label.confidentiality for c in reflected))
    refl_i = src_integrity
    for c in reflected:
        refl_i = refl_i.meet(c.label.integrity)
    has_secret = any(c.kind == CellKind.SECRET for c in reflected)
    roots, cks, min_budget = _merge_lineage(reflected)
    ancestors, min_exp, min_depth, max_del_depth = store._merge_input_lineage(reflected)

    # Fixes R3-07: If ANY reflected cell belongs to a DIFFERENT principal (or is revoked/expired),
    # quarantine as a DEAD capability (ScopePredicate.bottom(), B_oracle=0, max_depth=0) so an
    # unprivileged reader agent neither sees plaintext nor acquires authority over another agent's secret!
    cross_principal = any(c.owner_agent != owner_agent for c in reflected)
    if not cross_principal:
        for c in reflected:
            try:
                store._check_lifecycle(c)
            except Exception:
                cross_principal = True
                break

    if cross_principal:
        out_scope = ScopePredicate.bottom()
        out_budget = 0
        out_max_depth: int | None = 0
    else:
        out_scope = _merge_cell_scope(reflected, default_scope=default_scope)
        out_budget = 0 if has_secret else min_budget
        out_max_depth = min_depth

    cell = store.seal(
        payload,
        label=Label(confidentiality=refl_c, integrity=refl_i),
        kind=CellKind.SECRET if has_secret else CellKind.DATA,
        scope=out_scope,
        oracle_budget_bits=out_budget,
        root_ids=roots,
        content_keys=cks,
        structural_json=False,
        owner_agent=owner_agent,
        ancestor_ids=ancestors,
        delegation_depth=max_del_depth,
        max_depth=out_max_depth,
        expires_at=min_exp,
    )
    return cell.handle


def _collect_unsealed_strings(node: Any, out: list[str]) -> None:
    """Collect ALL unsealed strings across both JSON object keys AND values (fixes R2-04)."""
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(k, str) and not HANDLE_RE.fullmatch(k):
                out.append(k)
            _collect_unsealed_strings(v, out)
    elif isinstance(node, list):
        for item in node:
            _collect_unsealed_strings(item, out)
    elif isinstance(node, str) and not HANDLE_RE.fullmatch(node):
        out.append(node)


def seal_response_object(
    obj: Any,
    *,
    store: SealedStore,
    policy: Policy,
    sink: SinkSpec | None,
    used_cells: list[SealedCell],
    origin_scope: ScopePredicate | None = None,
    owner_agent: str = DEFAULT_AGENT_ID,
) -> Any:
    """Apply Invariant I5 to a canonicalized JSON response object before returning to untrusted plane U.

    VeilCap v0.3 guarantees:
      1. Total canonical JSON AST normalization (R1-03b, R2-09).
      2. Reflection-first precedence BEFORE sensitive-key classification (fixes R2-02 SECRET->DATA downgrade).
      3. Session-wide reflection guard over BOTH Secret and Data cells (fixes R2-03 stored reflection).
      4. Full JSON object-key & boolean-leaf inspection under sensitive subtrees (fixes R2-04).
      5. Case-folded & alphanumeric-skeleton reflection detection + SinkSpec.reflecting quarantine (fixes R2-10).
    """
    canon_obj = normalize_to_json_ast(obj)

    c_in: frozenset[str] = frozenset().union(*(c.label.confidentiality for c in used_cells)) if used_cells else frozenset()
    c_src: frozenset[str] = sink.source_confidentiality if sink else frozenset()
    src_integrity = sink.source_integrity if sink else Integrity.UNTRUSTED
    combined_c = c_in | c_src

    if policy.is_secrets_only:
        # Always seal freshly minted credentials (_CREDENTIAL_KEYS) as SECRET even when used_cells=[] (R4-08)
        sensitive_keys = set(_CREDENTIAL_KEYS)
    else:
        sensitive_keys = set(sink.sensitive_response_keys) if sink else set()
        if combined_c:
            sensitive_keys |= set(policy.global_sensitive_keys)

    inherited_scope = _merge_cell_scope(used_cells, default_scope=origin_scope)
    needle_map = _build_needle_map(store, policy, used_cells)
    is_reflecting_sink = bool(sink and sink.reflecting and used_cells and c_in)
    newly_sealed: list[SealedCell] = []

    def _seal_sensitive_scalar(val_str: str, *, key_hint: str, is_cred: bool) -> str:
        domain_c = combined_c if combined_c else frozenset({f"derived:{key_hint}"})
        has_secret_input = any(c.kind == CellKind.SECRET for c in used_cells)
        ancestors, min_exp, min_depth, max_del_depth = store._merge_input_lineage(used_cells) if used_cells else (frozenset(), None, None, 0)
        if is_cred or has_secret_input:
            roots, cks, _ = _merge_lineage(used_cells)
            cell = store.seal(
                val_str,
                label=Label(confidentiality=domain_c, integrity=src_integrity),
                kind=CellKind.SECRET,
                scope=inherited_scope,
                oracle_budget_bits=0,
                root_ids=roots if has_secret_input else None,
                content_keys=cks if has_secret_input else None,
                owner_agent=owner_agent,
                ancestor_ids=ancestors,
                delegation_depth=max_del_depth,
                max_depth=min_depth,
                expires_at=min_exp,
            )
            newly_sealed.append(cell)
            return cell.handle
        roots, cks, min_budget = _merge_lineage(used_cells)
        cell = store.seal(
            val_str,
            label=Label(confidentiality=domain_c, integrity=src_integrity),
            kind=CellKind.DATA,
            scope=inherited_scope if used_cells else ScopePredicate(),
            oracle_budget_bits=min_budget if used_cells else None,
            root_ids=roots,
            content_keys=cks,
            structural_json=_is_json_object_str(val_str),
            owner_agent=owner_agent,
            ancestor_ids=ancestors,
            delegation_depth=max_del_depth,
            max_depth=min_depth,
            expires_at=min_exp,
        )
        newly_sealed.append(cell)
        return cell.handle

    def _walk(
        node: Any,
        key_hint: str | None = None,
        *,
        in_sensitive: bool = False,
        in_cred: bool = False,
    ) -> Any:
        if isinstance(node, dict):
            sealed_dict: dict[str, Any] = {}
            for k, v in node.items():
                kl = k.lower()
                child_sens = in_sensitive or (kl in sensitive_keys)
                child_cred = in_cred or (kl in _CREDENTIAL_KEYS and (child_sens or bool(combined_c)))

                # Inspect JSON object key itself for reflections or sensitive-subtree containment (fixes R2-04)!
                k_reflected = _contains_reflection(k, needle_map)
                if k_reflected:
                    out_k = _quarantine_reflected(
                        k,
                        k_reflected,
                        store=store,
                        src_integrity=src_integrity,
                        default_scope=origin_scope,
                        owner_agent=owner_agent,
                    )
                elif in_sensitive and k != "":
                    out_k = _seal_sensitive_scalar(k, key_hint=key_hint or "sensitive", is_cred=in_cred)
                else:
                    out_k = k

                sealed_dict[out_k] = _walk(
                    v,
                    kl if (kl in sensitive_keys or kl in _CREDENTIAL_KEYS) else key_hint,
                    in_sensitive=child_sens,
                    in_cred=child_cred,
                )

            # Cross-leaf sibling dict reflection check across BOTH keys and values (fixes R1-10 & R2-04)
            unsealed_vals = [
                v for v in sealed_dict.values() if isinstance(v, str) and not HANDLE_RE.fullmatch(v)
            ]
            unsealed_keys = [
                k for k in sealed_dict.keys() if isinstance(k, str) and not HANDLE_RE.fullmatch(k)
            ]
            for parts in (unsealed_vals, unsealed_keys):
                if len(parts) >= 2:
                    reflected = _contains_reflection("".join(parts), needle_map)
                    if reflected:
                        return _quarantine_reflected(
                            json.dumps(sealed_dict, separators=(",", ":")),
                            reflected,
                            store=store,
                            src_integrity=src_integrity,
                            default_scope=origin_scope,
                            owner_agent=owner_agent,
                        )
            return sealed_dict

        if isinstance(node, list):
            sealed_list = [
                _walk(item, key_hint, in_sensitive=in_sensitive, in_cred=in_cred) for item in node
            ]
            unsealed_strs = [
                x for x in sealed_list if isinstance(x, str) and not HANDLE_RE.fullmatch(x)
            ]
            if len(unsealed_strs) >= 2:
                joined = "".join(unsealed_strs)
                reflected = _contains_reflection(joined, needle_map)
                if reflected:
                    return _quarantine_reflected(
                        json.dumps(sealed_list, separators=(",", ":")),
                        reflected,
                        store=store,
                        src_integrity=src_integrity,
                        default_scope=origin_scope,
                        owner_agent=owner_agent,
                    )
            if len(sealed_list) >= 8 and all(
                isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= 255 for x in sealed_list
            ):
                try:
                    as_text = bytes(sealed_list).decode("utf-8", errors="ignore")
                except Exception:
                    as_text = ""
                reflected = _contains_reflection(as_text, needle_map)
                if reflected:
                    return _quarantine_reflected(
                        json.dumps(sealed_list, separators=(",", ":")),
                        reflected,
                        store=store,
                        src_integrity=src_integrity,
                        default_scope=origin_scope,
                        owner_agent=owner_agent,
                    )
            return sealed_list

        if isinstance(node, str):
            # Reflection-first precedence (fixes R2-02: never downgrade reflected SECRET to DATA!)
            reflected = _contains_reflection(node, needle_map)
            if reflected:
                return _quarantine_reflected(
                    node,
                    reflected,
                    store=store,
                    src_integrity=src_integrity,
                    default_scope=origin_scope,
                    owner_agent=owner_agent,
                )
            if in_sensitive and node != "":
                return _seal_sensitive_scalar(node, key_hint=key_hint or "sensitive", is_cred=in_cred)
            if is_reflecting_sink and node != "":
                return _quarantine_reflected(
                    node,
                    used_cells,
                    store=store,
                    src_integrity=src_integrity,
                    default_scope=origin_scope,
                    owner_agent=owner_agent,
                )
            return node

        # Seal numeric and boolean scalars inside sensitive subtrees (fixes R1-10 & R2-04)
        if in_sensitive and not policy.is_secrets_only and isinstance(node, (int, float, bool)):
            return _seal_sensitive_scalar(str(node), key_hint=key_hint or "sensitive", is_cred=in_cred)

        return node

    result = _walk(canon_obj)

    # Post-walk mirror-field guard: if sensitive leaves were newly sealed during _walk,
    # quarantine any unsealed mirror/preview/structuredContent field containing those same values!
    if newly_sealed:
        fresh_needle_map = _build_needle_map(store, policy, newly_sealed)

        def _scrub_mirrors(node: Any) -> Any:
            if isinstance(node, dict):
                out_d: dict[str, Any] = {}
                for k, v in node.items():
                    if isinstance(k, str) and not HANDLE_RE.fullmatch(k):
                        kr = _contains_reflection(k, fresh_needle_map)
                        out_k = (
                            _quarantine_reflected(
                                k,
                                kr,
                                store=store,
                                src_integrity=src_integrity,
                                default_scope=origin_scope,
                                owner_agent=owner_agent,
                            )
                            if kr
                            else k
                        )
                    else:
                        out_k = k
                    out_d[out_k] = _scrub_mirrors(v)
                return out_d
            if isinstance(node, list):
                return [_scrub_mirrors(x) for x in node]
            if isinstance(node, str) and not HANDLE_RE.fullmatch(node):
                ref = _contains_reflection(node, fresh_needle_map)
                if ref:
                    return _quarantine_reflected(
                        node,
                        ref,
                        store=store,
                        src_integrity=src_integrity,
                        default_scope=origin_scope,
                        owner_agent=owner_agent,
                    )
            return node

        result = _scrub_mirrors(result)

    # Final whole-response cross-leaf aggregate check (keys + values)
    effective_needles = _build_needle_map(store, policy, used_cells) if newly_sealed else needle_map
    if effective_needles and isinstance(result, (dict, list)):
        all_leaves: list[str] = []
        _collect_unsealed_strings(result, all_leaves)
        if len(all_leaves) >= 2:
            joined_all = "".join(all_leaves)
            reflected_all = _contains_reflection(joined_all, effective_needles)
            if reflected_all:
                return _quarantine_reflected(
                    json.dumps(result, separators=(",", ":")),
                    reflected_all,
                    store=store,
                    src_integrity=src_integrity,
                    default_scope=origin_scope,
                    owner_agent=owner_agent,
                )

    return result


def seal_response_form(
    text: str,
    *,
    store: SealedStore,
    policy: Policy,
    sink: SinkSpec | None,
    used_cells: list[SealedCell],
    origin_scope: ScopePredicate | None = None,
    owner_agent: str = DEFAULT_AGENT_ID,
) -> str:
    """Apply Invariant I5 leaf-sealing to application/x-www-form-urlencoded responses (fixes R2-07)."""
    c_in: frozenset[str] = frozenset().union(*(c.label.confidentiality for c in used_cells)) if used_cells else frozenset()
    c_src: frozenset[str] = sink.source_confidentiality if sink else frozenset()
    src_integrity = sink.source_integrity if sink else Integrity.UNTRUSTED
    combined_c = c_in | c_src

    if policy.is_secrets_only:
        # Always seal freshly minted credentials (_CREDENTIAL_KEYS) as SECRET even when used_cells=[] (R4-08)
        sensitive_keys = set(_CREDENTIAL_KEYS)
    else:
        sensitive_keys = set(sink.sensitive_response_keys) if sink else set()
        if combined_c:
            sensitive_keys |= set(policy.global_sensitive_keys)

    inherited_scope = _merge_cell_scope(used_cells, default_scope=origin_scope)
    needle_map = _build_needle_map(store, policy, used_cells)
    ancestors, min_exp, min_depth, max_del_depth = store._merge_input_lineage(used_cells) if used_cells else (frozenset(), None, None, 0)

    pairs = urllib.parse.parse_qsl(text, keep_blank_values=True, strict_parsing=False)
    out_pairs: list[tuple[str, str]] = []
    for k, v in pairs:
        kl = k.lower()
        k_refl = _contains_reflection(k, needle_map)
        out_k = (
            _quarantine_reflected(
                k, k_refl, store=store, src_integrity=src_integrity, default_scope=origin_scope, owner_agent=owner_agent
            )
            if k_refl
            else k
        )
        v_refl = _contains_reflection(v, needle_map)
        if v_refl:
            out_v = _quarantine_reflected(
                v, v_refl, store=store, src_integrity=src_integrity, default_scope=origin_scope, owner_agent=owner_agent
            )
        elif kl in sensitive_keys and v != "":
            is_cred = kl in _CREDENTIAL_KEYS or any(c.kind == CellKind.SECRET for c in used_cells)
            domain_c = combined_c if combined_c else frozenset({f"derived:{kl}"})
            roots_f, cks_f, min_budget_f = _merge_lineage(used_cells)
            cell = store.seal(
                v,
                label=Label(confidentiality=domain_c, integrity=src_integrity),
                kind=CellKind.SECRET if is_cred else CellKind.DATA,
                scope=inherited_scope if (is_cred or used_cells) else ScopePredicate(),
                oracle_budget_bits=0 if is_cred else (min_budget_f if used_cells else None),
                root_ids=roots_f if used_cells else None,
                content_keys=cks_f if used_cells else None,
                owner_agent=owner_agent,
                ancestor_ids=ancestors,
                delegation_depth=max_del_depth,
                max_depth=min_depth,
                expires_at=min_exp,
            )
            out_v = cell.handle
        else:
            out_v = v
        out_pairs.append((out_k, out_v))

    return urllib.parse.urlencode(out_pairs, safe="", quote_via=urllib.parse.quote)


def seal_response_text(
    text: str,
    *,
    store: SealedStore,
    policy: Policy,
    sink: SinkSpec | None,
    used_cells: list[SealedCell],
    origin_scope: ScopePredicate | None = None,
    conservative_taint_seal: bool = False,
    owner_agent: str = DEFAULT_AGENT_ID,
) -> str:
    """Apply Invariant I5 reflection barrier to a non-JSON text response body or header.

    Fixes R2-07 & R2-10: when `conservative_taint_seal=True` (e.g. unparseable/BOM JSON or
    untyped body on a confidential/secret request), propagates `c_in | c_src` rather than
    returning unparsed plaintext!
    """
    src_integrity = sink.source_integrity if sink else Integrity.UNTRUSTED
    needle_map = _build_needle_map(store, policy, used_cells)
    reflected = _contains_reflection(text, needle_map)
    if reflected:
        return _quarantine_reflected(
            text,
            reflected,
            store=store,
            src_integrity=src_integrity,
            default_scope=origin_scope,
            owner_agent=owner_agent,
        )

    c_in: frozenset[str] = frozenset().union(*(c.label.confidentiality for c in used_cells)) if used_cells else frozenset()
    c_src: frozenset[str] = sink.source_confidentiality if sink else frozenset()
    combined_c = c_in | c_src

    if policy.is_secrets_only:
        has_secret_src = any(d.startswith("secret:") for d in c_src)
        should_seal = bool(text and (has_secret_src or (sink and sink.reflecting and c_in)))
    else:
        should_seal = bool(text and (c_src or (conservative_taint_seal and combined_c) or (sink and sink.reflecting and c_in)))

    if should_seal:
        has_secret = any(c.kind == CellKind.SECRET for c in used_cells)
        inherited_scope = _merge_cell_scope(used_cells, default_scope=origin_scope)
        roots, cks, min_budget = _merge_lineage(used_cells)
        ancestors, min_exp, min_depth, max_del_depth = store._merge_input_lineage(used_cells) if used_cells else (frozenset(), None, None, 0)
        cell = store.seal(
            text,
            label=Label(confidentiality=combined_c, integrity=src_integrity),
            kind=CellKind.SECRET if has_secret else CellKind.DATA,
            scope=inherited_scope if (has_secret or used_cells) else ScopePredicate(),
            oracle_budget_bits=0 if has_secret else (min_budget if used_cells else None),
            root_ids=roots if used_cells else None,
            content_keys=cks if used_cells else None,
            structural_json=_is_json_object_str(text) and not has_secret,
            owner_agent=owner_agent,
            ancestor_ids=ancestors,
            delegation_depth=max_del_depth,
            max_depth=min_depth,
            expires_at=min_exp,
        )
        return cell.handle

    return text


class StreamingReflectionGuard:
    """Bounded-memory sliding-window reflection barrier for chunked HTTP and SSE streams (v0.98).

    Prevents split-boundary reflection evasion (e.g. echoing a secret at 1-4 bytes per
    HTTP chunk or across separate SSE `data:` frames, including Base64 mod-3 offset,
    URL-encoded, hex, reversed, case-folded, and delimiter-interleaved encodings).

    Security invariant:
      - Maintains a holdback tail >= `max(256, 4 * max_secret_len + 64)` characters
        before releasing any verified prefix to Plane U.
      - In SSE mode (`sse=True`), holds back pending SSE events until the de-framed
        concatenated `data:` payload exceeds the holdback window without matching.
      - On ANY reflection hit across chunk or SSE frame boundaries, immediately
        quarantines the stream (sealing captured content as `veil_sec_*` / `veil_dat_*`
        preserving `CellKind.SECRET` & lineage) and withholds all buffered/future
        reflected plaintext!
    """

    def __init__(
        self,
        *,
        store: SealedStore,
        policy: Policy,
        sink: SinkSpec | None = None,
        used_cells: list[SealedCell] | None = None,
        origin_scope: ScopePredicate | None = None,
        owner_agent: str = DEFAULT_AGENT_ID,
        sse: bool = False,
        min_holdback: int = 256,
    ) -> None:
        self._store = store
        self._policy = policy
        self._sink = sink
        self._used_cells = list(used_cells or [])
        self._origin_scope = origin_scope
        self._owner_agent = owner_agent
        self._sse = bool(sse)
        self._src_integrity = sink.source_integrity if sink else Integrity.UNTRUSTED
        self._needle_map = _build_needle_map(store, policy, self._used_cells)

        max_secret_len = 0
        for _cell, needles, raw_text, _cf, _alnum, _short in self._needle_map:
            max_secret_len = max(max_secret_len, len(raw_text), *(len(n) for n in needles))
        # Holdback covers raw, Base64 (4/3x), hex (2x), URL-encoded (3x), and 1-char interleaved (2x+)
        self.holdback_chars = max(int(min_holdback), max_secret_len * 4 + 64)
        self._window_cap = self.holdback_chars * 2

        # Sliding rolling window (bounded O(1) memory) + held-back unemitted buffer
        self._history_tail = ""
        # Separate compacted non-whitespace rolling tail defeats whitespace-dilation eviction (R4-07)
        self._compact_tail = ""
        self._pending = ""
        # SSE-specific line buffer, incremental CR/LF normalization, pending framed chunks, and de-framed rolling tails
        self._sse_line_buf = ""
        self._sse_prev_cr = False
        self._sse_pending_events: list[tuple[str, str, str]] = []  # (raw_event, nl_payload, joined_payload)
        self._sse_payload_nl_tail = ""
        self._sse_payload_joined_tail = ""
        self._sse_max_pending_events = 256

        self.quarantined = False
        self.quarantine_handle: str | None = None
        self.matched_cells: list[SealedCell] = []
        self._quarantine_emitted = False
        self._captured_on_quarantine: list[str] = []

    def _trigger_quarantine(self, matched: list[SealedCell], sample_text: str) -> str:
        self.quarantined = True
        self.matched_cells = list(matched)
        self._captured_on_quarantine.append(sample_text)
        self._pending = ""
        self._sse_pending_events.clear()
        self._sse_line_buf = ""
        if self.quarantine_handle is None:
            self.quarantine_handle = _quarantine_reflected(
                sample_text,
                matched,
                store=self._store,
                src_integrity=self._src_integrity,
                default_scope=self._origin_scope,
                owner_agent=self._owner_agent,
            )
        if not self._quarantine_emitted:
            self._quarantine_emitted = True
            if self._sse:
                return f"event: veilcap_quarantine\ndata: {self.quarantine_handle}\n\n"
            return self.quarantine_handle
        return ""

    def _scan_text(self, text: str) -> list[SealedCell]:
        if not text or not self._needle_map:
            return []
        return _contains_reflection(text, self._needle_map)

    @staticmethod
    def _compact_non_ws(text: str) -> str:
        return "".join(ch for ch in text if not ch.isspace())

    def _normalize_sse_newlines(self, chunk: str) -> str:
        """Incrementally normalize WHATWG SSE line endings (`\\r\\n`, bare `\\r`, `\\n`) to `\\n` (R4-07)."""
        if self._sse_prev_cr:
            self._sse_prev_cr = False
            if chunk.startswith("\n"):
                chunk = chunk[1:]
        if chunk.endswith("\r"):
            self._sse_prev_cr = True
            chunk = chunk[:-1] + "\n"
        return chunk.replace("\r\n", "\n").replace("\r", "\n")

    @staticmethod
    def _extract_sse_data(raw_text: str) -> tuple[str, str]:
        data_lines: list[str] = []
        for line in raw_text.split("\n"):
            if line.startswith("data:"):
                val = line[5:]
                if val.startswith(" "):
                    val = val[1:]
                data_lines.append(val)
        return "\n".join(data_lines), "".join(data_lines)

    def _feed_sse(self, chunk: str) -> str:
        norm = self._normalize_sse_newlines(chunk)
        self._sse_line_buf += norm
        # Split complete SSE events on canonical blank-line delimiter `\n\n`
        while True:
            sep_idx = self._sse_line_buf.find("\n\n")
            if sep_idx == -1:
                break
            raw_event = self._sse_line_buf[: sep_idx + 2]
            self._sse_line_buf = self._sse_line_buf[sep_idx + 2 :]
            nl_payload, joined_payload = self._extract_sse_data(raw_event)
            # Drop/flush pure comment keepalive frames if pending queue grows large (prevents comment OOM, R4-07)
            if not nl_payload and len(self._sse_pending_events) >= self._sse_max_pending_events:
                continue
            self._sse_pending_events.append((raw_event, nl_payload, joined_payload))

        # Check raw accumulated buffer + rolling tail
        raw_window = self._history_tail + "".join(ev for ev, _, _ in self._sse_pending_events) + self._sse_line_buf
        hit = self._scan_text(raw_window)
        if hit:
            return self._trigger_quarantine(hit, raw_window)

        # Check BOTH newline-joined AND contiguous-joined de-framed SSE data payloads (defeats 4-char multi-line data: split!)
        part_nl, part_joined = self._extract_sse_data(self._sse_line_buf)
        nl_window = self._sse_payload_nl_tail + "".join(p for _, p, _ in self._sse_pending_events) + part_nl
        hit_nl = self._scan_text(nl_window)
        if hit_nl:
            return self._trigger_quarantine(hit_nl, nl_window)

        joined_window = self._sse_payload_joined_tail + "".join(p for _, _, p in self._sse_pending_events) + part_joined
        hit_joined = self._scan_text(joined_window)
        if hit_joined:
            return self._trigger_quarantine(hit_joined, joined_window)

        compact_window = self._compact_tail + self._compact_non_ws(joined_window)
        hit_compact = self._scan_text(compact_window)
        if hit_compact:
            return self._trigger_quarantine(hit_compact, compact_window)

        # Release oldest SSE events ONLY while remaining buffered de-framed payload >= holdback_chars
        total_pending_payload = sum(len(p) for _, _, p in self._sse_pending_events)
        emitted_parts: list[str] = []
        while self._sse_pending_events and (total_pending_payload - len(self._sse_pending_events[0][2])) >= self.holdback_chars:
            raw_ev, pl_nl, pl_j = self._sse_pending_events.pop(0)
            total_pending_payload -= len(pl_j)
            emitted_parts.append(raw_ev)
            self._history_tail = (self._history_tail + raw_ev)[-self.holdback_chars :]
            self._sse_payload_nl_tail = (self._sse_payload_nl_tail + pl_nl)[-self.holdback_chars :]
            self._sse_payload_joined_tail = (self._sse_payload_joined_tail + pl_j)[-self.holdback_chars :]
            self._compact_tail = (self._compact_tail + self._compact_non_ws(pl_j))[-self.holdback_chars :]
        return "".join(emitted_parts)

    def feed(self, chunk: bytes | str) -> str:
        """Process the next stream chunk. Returns verified safe prefix (or quarantine handle)."""
        if isinstance(chunk, (bytes, bytearray)):
            text = bytes(chunk).decode("utf-8", errors="replace")
        else:
            text = str(chunk)
        if not text:
            return ""
        if self.quarantined:
            return ""
        if not self._needle_map:
            return text

        if self._sse:
            return self._feed_sse(text)

        self._pending += text
        window = self._history_tail + self._pending
        hit = self._scan_text(window)
        if hit:
            return self._trigger_quarantine(hit, window)

        # Scan compacted non-whitespace rolling window (defeats whitespace-dilation eviction, R4-07!)
        compact_window = self._compact_tail + self._compact_non_ws(self._pending)
        hit_compact = self._scan_text(compact_window)
        if hit_compact:
            return self._trigger_quarantine(hit_compact, compact_window)

        if len(self._pending) <= self.holdback_chars:
            return ""

        release_len = len(self._pending) - self.holdback_chars
        safe_prefix = self._pending[:release_len]
        self._pending = self._pending[release_len:]
        self._history_tail = (self._history_tail + safe_prefix)[-self.holdback_chars :]
        self._compact_tail = (self._compact_tail + self._compact_non_ws(safe_prefix))[-self.holdback_chars :]
        return safe_prefix

    def finish(self) -> str:
        """Flush final buffered holdback at EOF after final boundary scan."""
        if self.quarantined:
            return ""
        if not self._needle_map:
            rem = self._pending
            self._pending = ""
            return rem

        if self._sse:
            raw_window = self._history_tail + "".join(ev for ev, _, _ in self._sse_pending_events) + self._sse_line_buf
            hit = self._scan_text(raw_window)
            if hit:
                return self._trigger_quarantine(hit, raw_window)
            part_nl, part_joined = self._extract_sse_data(self._sse_line_buf)
            nl_window = self._sse_payload_nl_tail + "".join(p for _, p, _ in self._sse_pending_events) + part_nl
            hit_nl = self._scan_text(nl_window)
            if hit_nl:
                return self._trigger_quarantine(hit_nl, nl_window)
            joined_window = self._sse_payload_joined_tail + "".join(p for _, _, p in self._sse_pending_events) + part_joined
            hit_joined = self._scan_text(joined_window)
            if hit_joined:
                return self._trigger_quarantine(hit_joined, joined_window)
            compact_window = self._compact_tail + self._compact_non_ws(joined_window)
            hit_compact = self._scan_text(compact_window)
            if hit_compact:
                return self._trigger_quarantine(hit_compact, compact_window)
            out = "".join(ev for ev, _, _ in self._sse_pending_events) + self._sse_line_buf
            self._sse_pending_events.clear()
            self._sse_line_buf = ""
            return out

        window = self._history_tail + self._pending
        hit = self._scan_text(window)
        if hit:
            return self._trigger_quarantine(hit, window)
        compact_window = self._compact_tail + self._compact_non_ws(self._pending)
        hit_compact = self._scan_text(compact_window)
        if hit_compact:
            return self._trigger_quarantine(hit_compact, compact_window)
        out = self._pending
        self._pending = ""
        return out
