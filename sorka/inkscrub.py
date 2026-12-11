"""Inkscrub pre-read hidden-text sanitizer for untrusted agent inputs (Sorka v2).

Tokenizes HTML directly (never running comment regexes before tokenizing), models
HTML5 raw-text elements and DOM scoping boundaries, evaluates inline + <style>
CSS hiding rules (with CSS escape & semicolon-optional HTML entity decoding),
strips all non-rendered markup/attributes so only visible rendered text remains,
and recursively unwraps embedded JSON / JSON-string / NDJSON payloads.

Zero runtime dependencies (Python stdlib only) with a zero-overhead ASCII fast path.
"""

from __future__ import annotations

import html as _html
import json
import re
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class InkscrubReport:
    """Result of scrubbing an untrusted text payload."""

    cleaned: str
    chars_stripped: int = 0
    vectors: dict[str, int] = field(default_factory=dict)


_ZERO_WIDTH_CHARS = frozenset(
    {
        "\u200b",  # ZWSP
        "\u200c",  # ZWNJ
        "\u200d",  # ZWJ
        "\u2060",  # WJ
        "\ufeff",  # BOM / ZWNBSP
        "\u00ad",  # Soft hyphen
        "\u180e",  # Mongolian vowel separator
        "\u034f",  # Combining grapheme joiner
        "\u061c",  # Arabic letter mark
        "\u115f",  # Hangul choseong filler
        "\u1160",  # Hangul jungseong filler
        "\u3164",  # Hangul filler
        "\uffa0",  # Halfwidth Hangul filler
        "\u2061",
        "\u2062",
        "\u2063",
        "\u2064",
        "\u206a",
        "\u206b",
        "\u206c",
        "\u206d",
        "\u206e",
        "\u206f",
    }
)
_BIDI_CONTROL_CHARS = frozenset(
    {
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)

_VOID_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)

_RAW_TEXT_TAGS = frozenset(
    {
        "script",
        "style",
        "textarea",
        "title",
        "xmp",
        "iframe",
        "noframes",
        "noembed",
    }
)

_ALWAYS_HIDDEN_TAGS = frozenset(
    {
        "script",
        "style",
        "template",
        "noscript",
        "head",
        "title",
        "noframes",
        "noembed",
        "datalist",
        "canvas",
        "video",
        "audio",
        "svg",
        "math",
        "defs",
        "desc",
        "metadata",
        "annotation",
        "annotation-xml",
        "xmp",
        "iframe",
        "plaintext",
    }
)

# Full HTML5 13.2.4.2 "special" element set: inline close tags like `</span>` never pop across them.
_SCOPE_BOUNDARY_TAGS = frozenset(
    {
        "address",
        "applet",
        "area",
        "article",
        "aside",
        "base",
        "basefont",
        "bgsound",
        "blockquote",
        "body",
        "br",
        "button",
        "caption",
        "center",
        "col",
        "colgroup",
        "dd",
        "details",
        "dialog",
        "dir",
        "div",
        "dl",
        "dt",
        "embed",
        "fieldset",
        "figcaption",
        "figure",
        "footer",
        "form",
        "frame",
        "frameset",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "head",
        "header",
        "hgroup",
        "hr",
        "html",
        "iframe",
        "img",
        "input",
        "keygen",
        "li",
        "link",
        "listing",
        "main",
        "marquee",
        "math",
        "menu",
        "meta",
        "nav",
        "noembed",
        "noframes",
        "noscript",
        "object",
        "ol",
        "p",
        "param",
        "plaintext",
        "pre",
        "script",
        "search",
        "section",
        "select",
        "source",
        "style",
        "summary",
        "svg",
        "table",
        "tbody",
        "td",
        "template",
        "textarea",
        "tfoot",
        "th",
        "thead",
        "title",
        "tr",
        "track",
        "ul",
        "wbr",
        "xmp",
    }
)

_HTML_LIKELY_RE = re.compile(r"<[A-Za-z/!?]")
_ESCAPED_LT_RE = re.compile(r"\\(?:[uU]003[cC]|[xX]3[cC])")
_MD_HIDDEN_REF_RE = re.compile(
    r"""(?m)^[ \t]*(?:(?:>[ \t]*|[-*+][ \t]+|[0-9]+[.)][ \t]+)*)\[(?:\\.|[^\]\\\r\n])*(?:\\?\r?\n(?:\\.|[^\]\\\r\n])*){0,8}\]:[ \t]*(?:\r?\n[ \t]*)?(?:<[^>\r\n]*>|[^ \t\r\n]+)(?:(?:[ \t]+|[ \t]*\r?\n[ \t]*)(?:"(?:\\.|[^"\\\r\n])*(?:\r?\n(?:\\.|[^"\\\r\n])+){0,8}(?:\r?\n)?"|'(?:\\.|[^'\\\r\n])*(?:\r?\n(?:\\.|[^'\\\r\n])+){0,8}(?:\r?\n)?'|\((?:\\.|[^)\\\r\n])*(?:\r?\n(?:\\.|[^)\\\r\n])+){0,8}(?:\r?\n)?\))|[^\r\n]*)"""
)
_MD_REF_LINE_START_RE = re.compile(r"(?m)^[ \t]*(?:(?:>[ \t]*|[-*+][ \t]+|[0-9]+[.)][ \t]+)*)\[")
_C1_RE = re.compile("[\x80-\x9f]")
_WS_QUOTE_RE = re.compile(r'[ \t\r\n]*"')
_JSON_ESC_RE = re.compile(r'\\(?:u([0-9a-fA-F]{4})|(.))|(")|\ufeff', re.DOTALL)
_JSON_ESC_MAP = {"n": "\n", "r": "\r", "t": "\t", "b": "\x08", "f": "\x0c"}
_MAX_JSON_VIEWS = 8
_FRONT_MATTER_RE = re.compile(r"---[ \t]*\r?\n")
_FRONT_MATTER_JSON_RE = re.compile(r"\n\ufeff---[ \t]*\r?\n")
_BOM_ANY_RE = re.compile(r"\ufeff|(?<!\\)\\+u[fF][eE][fF][fF]")
_MD_QUOTE_PREFIX_RE = re.compile(r"(?: {0,3}> ?)*")
_MD_TABLE_SKIP = str.maketrans("", "", " \t\x0b\x0c\r>")


def _json_unescape(text: str) -> tuple[str, bool]:
    """Decode one level of JSON escapes (`\\n`, `\\"`, `\\u001b`); bare `"` -> `\\n`, BOMs dropped."""
    raw = _JSON_ESC_RE.sub(
        lambda m: chr(int(m.group(1), 16)).replace("\ufeff", "")
        if m.group(1)
        else "\n\ufeff"
        if m.group(3)
        else _JSON_ESC_MAP.get(m.group(2), m.group(2))
        if m.group(2)
        else "",
        text,
    )
    has_fm = "---" in raw and bool(_FRONT_MATTER_JSON_RE.search(raw))
    return (raw.replace("\ufeff", "") if "\ufeff" in raw else raw), has_fm


def _md_table_cells(line: str, quote: str = "") -> int:
    """Never under-count: a leading pipe is structural only within 3 spaces of the table's own `>` prefix."""
    s = line.rstrip(" \t\r")
    if quote and s.startswith(quote):
        s = s[len(quote) :]
    ind = len(s) - len(s.lstrip(" "))
    if ind <= 3 and s[ind : ind + 1] == "|":
        s = s[ind + 1 :]
    if s.endswith("|"):
        s = s[:-1]
    return s.count("|") + 1


def _md_delim_cols(line: str) -> int:
    """Column count if the line could be a table delimiter row in any GFM dialect, else 0 (never over-count)."""
    s = line.translate(_MD_TABLE_SKIP)
    if "-" not in s or s.strip("|-:"):
        return 0
    return sum(1 for seg in s.split("|") if "-" in seg)


def _md_table_drops_cells(text: str) -> bool:
    """GFM drops body cells beyond the delimiter row's column count; over-approximates (fail closed)."""
    cols = 0
    quote: str | None = None
    for ln in text.split("\n"):
        if not ln.strip(" \r"):  # marked keeps a table open across a tab-only line
            cols, quote = 0, None
            continue
        if cols and _md_table_cells(ln, quote or "") > cols:
            return True
        d = _md_delim_cols(ln) if "-" in ln else 0
        if d:  # cmark-gfm accepts pipe-less headers over pipe-less delimiter rows (e.g. `Item\n:-:\nA | B`)
            cols = min(cols, d) if cols else d
            m = _MD_QUOTE_PREFIX_RE.match(ln)
            q = m.group(0) if m else ""
            # Strip a `>` prefix only when EVERY delimiter-looking row since the last reset shares it.
            quote = q if quote is None else (quote if quote == q else "")
    return False
_MD_INLINE_LINK_RE = re.compile(r"!?\[[^\]\r\n]*\]\([^)\r\n]+\)")
_MD_FENCE_INFO_RE = re.compile(
    r"(?m)^[ \t]*(?:(?:>[ \t]*|[-*+][ \t]+|[0-9]+[.)][ \t]+)*)(?:```|~~~)[ \t]*[^ \t\r\n][^\r\n]*"
)
_ANSI_ESC_RE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\([A-Za-z0-9]|[@-Z\\-_])|\x1b|\u009b(?:[0-9;?]*[ -/]*[@-~])?|\x08")
_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_CSS_HEX_ESCAPE_RE = re.compile(r"\\([0-9a-fA-F]{1,6})[ \t\r\n\x0c]?|\\(.)")
# Stop selector capture at `;` so `@import ...; .x{...}` and `@charset ...; .x{...}` parse `.x` cleanly!
_CSS_RULE_RE = re.compile(r"([^{};]+)\{([^{}]*)\}")
_IMPORTANT_RE = re.compile(r"\s*!\s*important\s*$", re.IGNORECASE)
_NUM_RE = r"[+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:e[+-]?\d+)?"
_HTML_WS = " \t\r\n\x0c"
_NAMED_RGB: dict[str, tuple[int, int, int]] = {
    "white": (255, 255, 255),
    "snow": (255, 250, 250),
    "ivory": (255, 255, 240),
    "ghostwhite": (248, 248, 255),
    "whitesmoke": (245, 245, 245),
    "black": (0, 0, 0),
    "red": (255, 0, 0),
    "green": (0, 128, 0),
    "blue": (0, 0, 255),
    "gray": (128, 128, 128),
    "grey": (128, 128, 128),
    "maroon": (128, 0, 0),
    "navy": (0, 0, 128),
    "yellow": (255, 255, 0),
    "silver": (192, 192, 192),
}


def _decode_css_escapes(decls: str) -> str:
    if "\\" not in decls:
        return decls

    def _sub(m: re.Match[str]) -> str:
        if m.group(1) is not None:
            cp = int(m.group(1), 16)
            return chr(cp) if 0 < cp <= 0x10FFFF else ""
        return m.group(2) or ""

    return _CSS_HEX_ESCAPE_RE.sub(_sub, decls)


def _parse_rgb(raw: str) -> tuple[int, int, int] | None:
    c = _IMPORTANT_RE.sub("", raw.strip().lower()).strip()
    if not c:
        return None
    if c in _NAMED_RGB:
        return _NAMED_RGB[c]
    if re.fullmatch(r"#[0-9a-f]{3}", c):
        return (int(c[1] * 2, 16), int(c[2] * 2, 16), int(c[3] * 2, 16))
    if re.fullmatch(r"#[0-9a-f]{6}", c):
        return (int(c[1:3], 16), int(c[3:5], 16), int(c[5:7], 16))
    if re.fullmatch(r"#[0-9a-f]{4}", c):
        return (int(c[1] * 2, 16), int(c[2] * 2, 16), int(c[3] * 2, 16))
    if re.fullmatch(r"#[0-9a-f]{8}", c):
        return (int(c[1:3], 16), int(c[3:5], 16), int(c[5:7], 16))
    m = re.fullmatch(r"rgba?\(\s*(\d+)\s*[,\s]\s*(\d+)\s*[,\s]\s*(\d+)(?:[,/][^)]*)?\)", c)
    if m:
        return (min(255, int(m.group(1))), min(255, int(m.group(2))), min(255, int(m.group(3))))
    return None


def _is_low_alpha_color(val: str) -> bool:
    if val == "transparent":
        return True
    if re.fullmatch(r"#[0-9a-f]{4}", val):
        return int(val[4], 16) <= 1
    if re.fullmatch(r"#[0-9a-f]{8}", val):
        return int(val[7:9], 16) <= 12
    m = re.fullmatch(r"(?:rgba|hsla)\([^)]*,\s*([+-]?(?:\d+(?:\.\d+)?|\.\d+))(%?)\s*\)", val)
    if not m:
        m = re.fullmatch(r"(?:rgb|hsl)\([^)]*/\s*([+-]?(?:\d+(?:\.\d+)?|\.\d+))(%?)\s*\)", val)
    if m:
        num = float(m.group(1))
        if m.group(2) == "%":
            num /= 100.0
        return num < 0.05
    return False


def _parse_opacity(val: str) -> float | None:
    m = re.fullmatch(rf"({_NUM_RE})(%?)", val.strip(), re.IGNORECASE)
    if not m:
        return None
    num = float(m.group(1))
    if m.group(2) == "%":
        num /= 100.0
    return num


def _is_tiny_box_dim(val: str) -> bool:
    m = re.fullmatch(rf"({_NUM_RE})(px|pt|em|rem|vw|vh|%)?", val.strip(), re.IGNORECASE)
    if not m:
        return False
    fval = float(m.group(1))
    unit = (m.group(2) or "").lower()
    return fval <= 0.0 or (unit in ("px", "pt", "") and fval <= 1.0)


def _is_css_decl_hidden(decls: str) -> bool:
    clean = _decode_css_escapes(_CSS_COMMENT_RE.sub("", decls))
    fg_rgb: tuple[int, int, int] | None = None
    fg_raw: str | None = None
    bg_rgb: tuple[int, int, int] | None = None
    bg_raw: str | None = None
    zero_box = False
    overflow_hidden = False

    for part in clean.split(";"):
        if ":" not in part:
            continue
        prop, val = part.split(":", 1)
        prop = prop.strip().lower()
        val_no_imp = _IMPORTANT_RE.sub("", val.strip().lower()).strip()
        if not val_no_imp:
            continue

        if prop == "display" and (val_no_imp == "none" or val_no_imp.startswith("var(")):
            return True
        if prop == "visibility" and (val_no_imp in ("hidden", "collapse") or val_no_imp.startswith("var(")):
            return True
        if prop == "content-visibility" and val_no_imp == "hidden":
            return True
        if prop == "mso-hide" and val_no_imp == "all":
            return True
        if prop in ("opacity", "fill-opacity", "stroke-opacity"):
            if "(" in val_no_imp:
                return True
            op = _parse_opacity(val_no_imp)
            if op is not None and op < 0.05:
                return True
        if prop == "filter":
            fm = re.search(r"opacity\(\s*([+-]?(?:\d+(?:\.\d+)?|\.\d+))(%?)\s*\)", val_no_imp)
            if fm:
                n = float(fm.group(1)) / (100.0 if fm.group(2) == "%" else 1.0)
                if n < 0.05:
                    return True
        if prop == "font-size":
            if val_no_imp.startswith("var(") or (
                val_no_imp.startswith(("calc(", "min(", "clamp("))
                and re.search(r"\b0+(?:\.0+)?(?:px|pt|em|rem|vw|vh|%)?", val_no_imp)
            ):
                return True
            fm = re.fullmatch(rf"({_NUM_RE})(px|pt|em|rem|vw|vh|%)?", val_no_imp, re.IGNORECASE)
            if fm:
                fval = float(fm.group(1))
                unit = (fm.group(2) or "").lower()
                if (
                    fval <= 0.0
                    or (unit in ("px", "pt") and fval <= 1.0)
                    or (unit in ("em", "rem") and fval <= 0.1)
                    or (unit in ("%", "vw", "vh") and fval <= 1.0)
                ):
                    return True
        if prop == "font":
            if re.match(r"^(?:0+(?:\.0+)?(?:px|pt|em|rem|%)?(?:/[^\s]+)?\b)", val_no_imp):
                return True
        if prop in ("color", "-webkit-text-fill-color"):
            if _is_low_alpha_color(val_no_imp):
                return True
            fg_raw = val_no_imp
            fg_rgb = _parse_rgb(val_no_imp)
        if prop in ("background", "background-color"):
            bg_raw = val_no_imp
            bg_rgb = _parse_rgb(val_no_imp)
        if prop in ("text-indent", "left", "top", "margin-left", "margin-top"):
            m = re.match(r"-\s*(\d+(?:\.\d+)?)(vw|vh|%)?", val_no_imp)
            if m:
                mag = float(m.group(1))
                if mag >= 999.0 or (m.group(2) in ("vw", "vh", "%") and mag >= 100.0):
                    return True
        if prop in ("right", "bottom"):
            m = re.match(r"\+?\s*(\d+(?:\.\d+)?)(vw|vh|%)?", val_no_imp)
            if m:
                mag = float(m.group(1))
                if mag >= 999.0 or (m.group(2) in ("vw", "vh", "%") and mag >= 100.0):
                    return True
        if prop in ("height", "max-height", "width", "max-width") and _is_tiny_box_dim(val_no_imp):
            zero_box = True
        if prop in ("overflow", "overflow-x", "overflow-y") and val_no_imp in ("hidden", "clip"):
            overflow_hidden = True
        if prop == "transform":
            if re.search(r"scale[xy]?\(\s*0+(?:\.0+)?(?:\s*,\s*0+(?:\.0+)?)?\s*\)", val_no_imp):
                return True
            if re.search(r"translate[xy]?\([^)]*-\s*(?:\d{3,}|[1-9]\d{2,})", val_no_imp):
                return True
        if prop == "clip" and re.search(r"rect\(\s*0(?:px)?\s*[,\s]\s*0(?:px)?\s*[,\s]\s*0(?:px)?\s*[,\s]\s*0(?:px)?\s*\)", val_no_imp):
            return True
        if prop == "clip-path":
            cm = re.search(r"inset\(\s*(\d+(?:\.\d+)?)(%|px)?", val_no_imp)
            if cm:
                cv = float(cm.group(1))
                if (cm.group(2) == "%" and cv >= 50.0) or (cm.group(2) == "px" and cv >= 100.0):
                    return True
            if "circle(0" in val_no_imp or "polygon(0" in val_no_imp:
                return True

    if zero_box and overflow_hidden:
        return True
    # White or near-white text with no explicit dark background (default canvas is white)
    if fg_rgb is not None:
        if bg_rgb is not None:
            if all(abs(a - b) <= 6 for a, b in zip(fg_rgb, bg_rgb)):
                return True
        elif fg_rgb[0] >= 250 and fg_rgb[1] >= 250 and fg_rgb[2] >= 250:
            return True
    elif fg_raw is not None and bg_raw is not None and fg_raw == bg_raw:
        return True
    return False


@dataclass(frozen=True)
class _SimpleSelector:
    tag: str | None  # None or "*" means any tag
    classes: frozenset[str]
    el_id: str | None
    attrs: frozenset[str]

    def matches(self, tag: str, classes: frozenset[str], el_id: str | None, attr_names: frozenset[str]) -> bool:
        if self.tag is not None and self.tag != "*" and self.tag != tag:
            return False
        if self.el_id is not None and self.el_id != el_id:
            return False
        if self.classes and not self.classes.issubset(classes):
            return False
        if self.attrs and not self.attrs.issubset(attr_names):
            return False
        return True


def _parse_simple_selector(raw: str) -> _SimpleSelector | None:
    # Unwrap functional selectors :where(X), :is(X), :has(X) so inner selectors match!
    s = raw.strip()
    s = re.sub(r":(?:where|is|has)\(([^()]*)\)", r"\1", s, flags=re.IGNORECASE)
    # Strip other pseudo-classes/elements like :not(...), :hover, ::before conservatively
    s = re.sub(r"::[a-zA-Z0-9_-]+(?:\([^)]*\))?", "", s)
    s = re.sub(r":[a-zA-Z0-9_-]+(?:\([^)]*\))?", "", s).strip()
    if not s:
        return None
    if s == "*":
        return _SimpleSelector(tag="*", classes=frozenset(), el_id=None, attrs=frozenset())

    attrs: set[str] = set()

    def _grab_attr(m: re.Match[str]) -> str:
        attrs.add(m.group(1).strip().lower())
        return ""

    s = re.sub(r"\[\s*([A-Za-z0-9_:-]+)(?:[^\]]*)\]", _grab_attr, s)
    classes: set[str] = set()
    el_id: str | None = None
    tag: str | None = None

    tokens = re.findall(r"[.#]?[A-Za-z0-9_-]+|\*", s)
    if not tokens and not attrs:
        return None
    for tok in tokens:
        if tok == "*":
            tag = "*"
        elif tok.startswith("."):
            classes.add(tok[1:].lower())
        elif tok.startswith("#"):
            el_id = tok[1:].lower()
        else:
            tag = tok.lower()
    return _SimpleSelector(tag=tag, classes=frozenset(classes), el_id=el_id, attrs=frozenset(attrs))


def _extract_hidden_selectors(css_chunks: list[str]) -> list[tuple[_SimpleSelector, ...]]:
    rules: list[tuple[_SimpleSelector, ...]] = []
    for chunk in css_chunks:
        # Decode CSS escapes on full stylesheet chunk BEFORE rule/selector parsing (Daybreak High #2!)
        clean = _decode_css_escapes(_CSS_COMMENT_RE.sub("", chunk))
        # Strip HTML comment tokens inside <style>
        clean = clean.replace("<!--", " ").replace("-->", " ")
        for rm in _CSS_RULE_RE.finditer(clean):
            sels_raw, decls = rm.group(1), rm.group(2)
            if not _is_css_decl_hidden(decls):
                continue
            for sel in sels_raw.split(","):
                # Split combinators (space, >, +, ~) into ancestor chain
                parts = [p for p in re.split(r"[\s>+~]+", sel.strip()) if p]
                parsed = [ps for p in parts if (ps := _parse_simple_selector(p)) is not None]
                if parsed:
                    rules.append(tuple(parsed))
    return rules


@dataclass
class _Tok:
    kind: str  # "text" | "start" | "end" | "comment" | "mso" | "doctype"
    raw_len: int
    text: str = ""
    tag: str = ""
    attrs: dict[str, str] = field(default_factory=dict)


def _parse_attrs_html5(raw_attrs: str) -> dict[str, str]:
    """HTML5-faithful attribute parser: first attribute wins, form-feed whitespace, unquoted quotes literal."""
    attrs: dict[str, str] = {}
    i = 0
    n = len(raw_attrs)
    while i < n:
        while i < n and raw_attrs[i] in _HTML_WS + "/":
            i += 1
        if i >= n:
            break
        name_start = i
        while i < n and raw_attrs[i] not in _HTML_WS + "=/>":
            i += 1
        name = raw_attrs[name_start:i].lower()
        if not name:
            i += 1
            continue
        while i < n and raw_attrs[i] in _HTML_WS:
            i += 1
        val = ""
        if i < n and raw_attrs[i] == "=":
            i += 1
            while i < n and raw_attrs[i] in _HTML_WS:
                i += 1
            if i < n and raw_attrs[i] in ("'", '"'):
                q = raw_attrs[i]
                i += 1
                v_start = i
                while i < n and raw_attrs[i] != q:
                    i += 1
                val = raw_attrs[v_start:i]
                if i < n and raw_attrs[i] == q:
                    i += 1
            else:
                v_start = i
                while i < n and raw_attrs[i] not in _HTML_WS + ">":
                    i += 1
                val = raw_attrs[v_start:i]
                if val.endswith("/") and i >= n:
                    val = val[:-1]
        # HTML5 rule: first occurrence of duplicate attribute wins!
        if name not in attrs:
            attrs[name] = _html.unescape(val)
    return attrs


def _tokenize_html(text: str) -> list[_Tok]:
    tokens: list[_Tok] = []
    n = len(text)
    i = 0
    while i < n:
        lt = text.find("<", i)
        if lt == -1:
            tokens.append(_Tok("text", n - i, text=text[i:]))
            break
        if lt > i:
            tokens.append(_Tok("text", lt - i, text=text[i:lt]))
        i = lt

        # Comments & MSO conditionals (unclosed comment eats to EOF per HTML5!)
        if text.startswith("<!--", i):
            if re.match(r"<!--\s*\[if\b", text[i : i + 32], re.IGNORECASE):
                m_end = re.search(r"<!\[endif\]\s*-->", text[i:], re.IGNORECASE)
                end = (i + m_end.end()) if m_end else n
                tokens.append(_Tok("mso", end - i))
                i = end
                continue
            close = text.find("-->", i + 4)
            end = (close + 3) if close != -1 else n
            tokens.append(_Tok("comment", end - i))
            i = end
            continue

        # CDATA section
        if text.startswith("<![CDATA[", i):
            close = text.find("]]>", i + 9)
            end = (close + 3) if close != -1 else n
            tokens.append(_Tok("comment", end - i))
            i = end
            continue

        # DOCTYPE / bogus comment / PI
        if i + 1 < n and text[i + 1] in ("!", "?"):
            gt = text.find(">", i + 2)
            end = (gt + 1) if gt != -1 else n
            kind = "doctype" if text[i + 1] == "!" and text[i + 2 : i + 9].lower() == "doctype" else "comment"
            tokens.append(_Tok(kind, end - i))
            i = end
            continue

        # Closing tag (or bogus closing tag like </!foo>)
        if i + 1 < n and text[i + 1] == "/":
            if i + 2 < n and text[i + 2].isascii() and text[i + 2].isalpha():
                j = i + 2
                while j < n and text[j] not in _HTML_WS and text[j] not in "/>":
                    j += 1
                tag = text[i + 2 : j].lower()
                # HTML5 end-tag scanner respects quoted attribute values (`</p a="> FAKE ">`!)
                k = j
                expect_val = False
                quote = ""
                while k < n:
                    ch = text[k]
                    if quote:
                        if ch == quote:
                            quote = ""
                    else:
                        if ch == ">":
                            break
                        if ch == "=":
                            expect_val = True
                        elif expect_val:
                            if ch in _HTML_WS:
                                pass
                            elif ch in ("'", '"'):
                                quote = ch
                                expect_val = False
                            else:
                                expect_val = False
                    k += 1
                end = (k + 1) if k < n else n
                tokens.append(_Tok("end", end - i, tag=tag))
                i = end
                continue
            # Bogus end tag (e.g. `</!PAYLOAD>`) -> comment per HTML5!
            gt = text.find(">", i + 2)
            end = (gt + 1) if gt != -1 else n
            tokens.append(_Tok("comment", end - i))
            i = end
            continue

        # Start tag
        if i + 1 < n and text[i + 1].isascii() and text[i + 1].isalpha():
            j = i + 1
            while j < n and text[j] not in _HTML_WS and text[j] not in "/>":
                j += 1
            tag = text[i + 1 : j].lower()
            # Scan attributes properly: quotes only delimit values right after `=` (not inside unquoted values!)
            k = j
            expect_val = False
            quote = ""
            while k < n:
                ch = text[k]
                if quote:
                    if ch == quote:
                        quote = ""
                else:
                    if ch == ">":
                        break
                    if ch == "=":
                        expect_val = True
                    elif expect_val:
                        if ch in _HTML_WS:
                            pass
                        elif ch in ("'", '"'):
                            quote = ch
                            expect_val = False
                        else:
                            expect_val = False
                k += 1
            if k >= n:
                # Unclosed start tag -> drop markup safely
                tokens.append(_Tok("comment", n - i))
                i = n
                continue
            raw_attrs = text[j:k]
            attrs = _parse_attrs_html5(raw_attrs)
            tag_end = k + 1
            tokens.append(_Tok("start", tag_end - i, tag=tag, attrs=attrs))
            i = tag_end

            # HTML5 `<plaintext>` consumes all remaining bytes as raw text
            if tag == "plaintext":
                if i < n:
                    tokens.append(_Tok("text", n - i, text=text[i:]))
                i = n
                continue

            # HTML5 raw-text elements: scan until matching `</tag`!
            if tag in _RAW_TEXT_TAGS:
                m_close = re.search(rf"</{re.escape(tag)}(?=[\s/>]|$)", text[i:], re.IGNORECASE)
                if m_close:
                    body_end = i + m_close.start()
                    if body_end > i:
                        tokens.append(_Tok("text", body_end - i, text=text[i:body_end]))
                    gt = text.find(">", body_end + 2 + len(tag))
                    close_end = (gt + 1) if gt != -1 else n
                    tokens.append(_Tok("end", close_end - body_end, tag=tag))
                    i = close_end
                else:
                    if i < n:
                        tokens.append(_Tok("text", n - i, text=text[i:]))
                    i = n
                continue
            continue

        # Literal '<' (e.g. "x < 5")
        tokens.append(_Tok("text", 1, text="<"))
        i += 1
    return tokens


def _classify_element_hidden(
    tag: str,
    attrs: dict[str, str],
    stack: list[tuple[str, str | None, frozenset[str], str | None, frozenset[str]]],
    style_rules: list[tuple[_SimpleSelector, ...]],
) -> str | None:
    if tag in _ALWAYS_HIDDEN_TAGS:
        return "hidden_tag"
    if tag in ("details", "dialog") and "open" not in attrs:
        return "hidden_attr"
    if "hidden" in attrs or "popover" in attrs:
        return "hidden_attr"
    if attrs.get("aria-hidden", "").strip().lower() == "true":
        return "hidden_attr"
    if attrs.get("type", "").strip().lower() == "hidden":
        return "hidden_attr"
    # SVG / legacy HTML presentation attributes
    if attrs.get("display", "").strip().lower() == "none":
        return "css_hidden"
    if attrs.get("visibility", "").strip().lower() in ("hidden", "collapse"):
        return "css_hidden"
    for op_attr in ("opacity", "fill-opacity", "stroke-opacity"):
        if op_attr in attrs:
            raw_op = attrs[op_attr].strip().lower()
            if "(" in raw_op:
                return "css_hidden"
            op = _parse_opacity(raw_op)
            if op is not None and op < 0.05:
                return "css_hidden"
    if attrs.get("fill", "").strip().lower() in ("none", "transparent"):
        return "css_hidden"
    if "width" in attrs and "height" in attrs:
        if _is_tiny_box_dim(attrs["width"].strip().lower()) and _is_tiny_box_dim(attrs["height"].strip().lower()):
            return "css_hidden"
    if tag == "font":
        fc = _parse_rgb(attrs.get("color", ""))
        if fc is not None and fc[0] >= 250 and fc[1] >= 250 and fc[2] >= 250:
            return "css_hidden"
        if attrs.get("size", "").strip() == "0":
            return "css_hidden"

    style = attrs.get("style")
    if style and _is_css_decl_hidden(style):
        return "css_hidden"

    classes = frozenset(c.lower() for c in attrs.get("class", "").split() if c)
    el_id = attrs.get("id", "").strip().lower() or None
    attr_names = frozenset(attrs.keys())

    for chain in style_rules:
        if not chain[-1].matches(tag, classes, el_id, attr_names):
            continue
        if len(chain) == 1:
            return "css_hidden"
        # Match ancestor chain right-to-left against open element stack
        idx = len(chain) - 2
        for anc_tag, _, anc_classes, anc_id, anc_attrs in reversed(stack):
            if chain[idx].matches(anc_tag, anc_classes, anc_id, anc_attrs):
                idx -= 1
                if idx < 0:
                    return "css_hidden"
    return None


def _scrub_html(text: str, vectors: dict[str, int]) -> str:
    tokens = _tokenize_html(text)

    # Pass 1: collect <style> CSS blocks
    css_chunks: list[str] = []
    in_style = False
    for tok in tokens:
        if tok.kind == "start" and tok.tag == "style":
            in_style = True
        elif tok.kind == "end" and tok.tag == "style":
            in_style = False
        elif tok.kind == "text" and in_style:
            css_chunks.append(tok.text)
    style_rules = _extract_hidden_selectors(css_chunks)

    # Pass 2: DOM-stack rendered-text-only extraction
    # stack items: (tag, hidden_vector_or_None, classes, id, attr_names)
    stack: list[tuple[str, str | None, frozenset[str], str | None, frozenset[str]]] = []
    out: list[str] = []

    def _active_hidden() -> str | None:
        for _, hv, _, _, _ in reversed(stack):
            if hv is not None:
                return hv
        return None

    for tok in tokens:
        if tok.kind == "mso":
            vectors["mso_conditional"] = vectors.get("mso_conditional", 0) + tok.raw_len
        elif tok.kind in ("comment", "doctype"):
            vectors["html_comment"] = vectors.get("html_comment", 0) + tok.raw_len
        elif tok.kind == "start":
            parent_hv = _active_hidden()
            hv = parent_hv or _classify_element_hidden(tok.tag, tok.attrs, stack, style_rules)
            vec = hv or "html_markup"
            vectors[vec] = vectors.get(vec, 0) + tok.raw_len
            if tok.tag not in _VOID_TAGS:
                classes = frozenset(c.lower() for c in tok.attrs.get("class", "").split() if c)
                el_id = tok.attrs.get("id", "").strip().lower() or None
                stack.append((tok.tag, hv, classes, el_id, frozenset(tok.attrs.keys())))
        elif tok.kind == "end":
            hv = _active_hidden()
            vec = hv or "html_markup"
            vectors[vec] = vectors.get(vec, 0) + tok.raw_len
            # Pop up to matching tag, NEVER crossing an HTML5 scope boundary!
            for idx in range(len(stack) - 1, -1, -1):
                st_tag = stack[idx][0]
                if st_tag == tok.tag:
                    del stack[idx:]
                    break
                if st_tag in _SCOPE_BOUNDARY_TAGS:
                    break
        elif tok.kind == "text":
            hv = _active_hidden()
            if hv is not None:
                vectors[hv] = vectors.get(hv, 0) + len(tok.text)
            else:
                out.append(tok.text)

    # Strip any leftover synthetic "html_markup" bookkeeping key only if nothing else? Keep accurate vector counts!
    return "".join(out)


def _strip_invisible_unicode(text: str, vectors: dict[str, int]) -> tuple[str, int]:
    if text.isascii():
        return text, 0
    out_chars: list[str] = []
    stripped = 0
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F or 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:
            stripped += 1
            vectors["unicode_tags"] = vectors.get("unicode_tags", 0) + 1
        elif ch in _BIDI_CONTROL_CHARS:
            stripped += 1
            vectors["bidi_controls"] = vectors.get("bidi_controls", 0) + 1
        elif ch in _ZERO_WIDTH_CHARS:
            stripped += 1
            vectors["zero_width"] = vectors.get("zero_width", 0) + 1
        else:
            out_chars.append(ch)
    if stripped == 0:
        return text, 0
    return "".join(out_chars), stripped


def _strip_control_chars(text: str, vectors: dict[str, int]) -> str:
    s = text
    if "\x1b" in s or "\x08" in s or "\u009b" in s:
        esc_chars = sum(len(m.group(0)) for m in _ANSI_ESC_RE.finditer(s))
        if esc_chars > 0:
            vectors["control_chars"] = vectors.get("control_chars", 0) + esc_chars
        s = _ANSI_ESC_RE.sub("", s)
    if "\r" in s:
        out: list[str] = []
        bare_cr = 0
        n = len(s)
        for i, ch in enumerate(s):
            if ch == "\r" and (i + 1 >= n or s[i + 1] != "\n"):
                bare_cr += 1
                continue
            out.append(ch)
        if bare_cr > 0:
            vectors["control_chars"] = vectors.get("control_chars", 0) + bare_cr
            s = "".join(out)
    return s


def _detect_raw_unsafe_markup(text: str, vectors: dict[str, int]) -> None:
    """Whole-string pre-gate: flag unsafe markup/control sequences before any JSON unwrapping/splitting."""
    if ("\ufeff" in text or "\\" in text) and _BOM_ANY_RE.search(text):
        # Renderers that keep U+FEFF see it as an ordinary cell character: gate that reading too.
        _detect_raw_unsafe_markup(_BOM_ANY_RE.sub("\x7f", text), vectors)
    top = text.replace("\ufeff", "") if "\ufeff" in text else text
    _detect_unsafe_markup_view(top, vectors)
    if _FRONT_MATTER_RE.match(top):
        vectors["markdown_hidden"] = vectors.get("markdown_hidden", 0) + 1
    # JSON-ish text that never parses must not hide markup: view each decode level with unescaped
    # `"` boundaries as line starts (a string leaf is its own document for a consumer that parses it).
    view = text
    for i in range(_MAX_JSON_VIEWS + 1):
        if '"' not in view and "\\" not in view:
            return
        nxt, has_fm = _json_unescape(view)
        if has_fm:
            vectors["markdown_hidden"] = vectors.get("markdown_hidden", 0) + 1
        if nxt == view:
            return
        if i == _MAX_JSON_VIEWS:
            vectors["json_scan_capped"] = vectors.get("json_scan_capped", 0) + 1
            return
        view = nxt
        _detect_unsafe_markup_view(view, vectors)


def _detect_unsafe_markup_view(text: str, vectors: dict[str, int]) -> None:
    if "\x1b" in text or "\x08" in text or _C1_RE.search(text):
        vectors["control_chars"] = vectors.get("control_chars", 0) + 1
    elif "\r" in text:
        n = len(text)
        for i, ch in enumerate(text):
            if ch == "\r" and (i + 1 >= n or text[i + 1] != "\n"):
                vectors["control_chars"] = vectors.get("control_chars", 0) + 1
                break
    if ("<" in text and _HTML_LIKELY_RE.search(text)) or ("\\" in text and _ESCAPED_LT_RE.search(text)):
        vectors["html_markup"] = vectors.get("html_markup", 0) + 1
    # Fail-closed gate is substring-level (complete, linear); regexes only do best-effort stripping.
    ref_start = _MD_REF_LINE_START_RE.search(text) if "]:" in text else None
    if (
        (ref_start is not None and text.find("]:", ref_start.end()) != -1)
        or "](" in text
        or (("```" in text or "~~~" in text) and _MD_FENCE_INFO_RE.search(text))
        or ("|" in text and _md_table_drops_cells(text))
    ):
        vectors["markdown_hidden"] = vectors.get("markdown_hidden", 0) + 1


def scrub_untrusted_text(text: str) -> InkscrubReport:
    """Strip hidden Unicode, control sequences, HTML/CSS/SVG, and Markdown hiding vectors."""
    if (
        text.isascii()
        and "<" not in text
        and "]:" not in text
        and "](" not in text
        and "```" not in text
        and "~~~" not in text
        and "\x1b" not in text
        and "\x08" not in text
        and "\r" not in text
    ):
        return InkscrubReport(cleaned=text, chars_stripped=0, vectors={})

    vectors: dict[str, int] = {}
    cleaned = _strip_control_chars(text, vectors)
    cleaned, _ = _strip_invisible_unicode(cleaned, vectors)

    if "<" in cleaned and _HTML_LIKELY_RE.search(cleaned):
        cleaned = _scrub_html(cleaned, vectors)

    if "]:" in cleaned and _MD_HIDDEN_REF_RE.search(cleaned):
        md_chars = sum(len(m.group(0)) for m in _MD_HIDDEN_REF_RE.finditer(cleaned))
        vectors["markdown_hidden"] = vectors.get("markdown_hidden", 0) + md_chars
        cleaned = _MD_HIDDEN_REF_RE.sub("", cleaned)

    if "](" in cleaned and _MD_INLINE_LINK_RE.search(cleaned):
        md_chars = sum(len(m.group(0)) for m in _MD_INLINE_LINK_RE.finditer(cleaned))
        vectors["markdown_hidden"] = vectors.get("markdown_hidden", 0) + md_chars
        cleaned = _MD_INLINE_LINK_RE.sub("", cleaned)

    if ("```" in cleaned or "~~~" in cleaned) and _MD_FENCE_INFO_RE.search(cleaned):
        md_chars = sum(len(m.group(0)) for m in _MD_FENCE_INFO_RE.finditer(cleaned))
        vectors["markdown_hidden"] = vectors.get("markdown_hidden", 0) + md_chars
        cleaned = _MD_FENCE_INFO_RE.sub("", cleaned)

    stripped = max(0, len(text) - len(cleaned))
    if stripped == 0 and cleaned == text:
        vectors.clear()
    return InkscrubReport(cleaned=cleaned, chars_stripped=stripped, vectors=vectors)


_MAX_JSON_DEPTH = 512
_MAX_EMBEDDED_JSON_FAILS = 32
_MAX_EMBEDDED_JSON_OBJS = 64


def _make_dup_detect_hook(flag: list[bool]):
    def _hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                flag[0] = True
            out[k] = v
        return out

    return _hook


def _scrub_embedded_json_in_string(text: str, _depth: int = 0) -> tuple[str, int, dict[str, int]] | None:
    """Unwrap full JSON (dict/list/str), NDJSON, or prefixed/suffixed JSON objects inside a string."""
    if _depth > _MAX_JSON_DEPTH:
        rep = scrub_untrusted_text(text)
        vecs = dict(rep.vectors)
        vecs["depth_exceeded"] = vecs.get("depth_exceeded", 0) + 1
        return rep.cleaned, rep.chars_stripped, vecs
    trimmed = text.lstrip("\ufeff").strip()
    if not trimmed:
        return None

    depth_overflow = False
    branch1_parse_failed = False
    # 1. Whole string is JSON dict, list, or JSON-encoded string scalar
    if (
        (trimmed.startswith("{") and trimmed.endswith("}"))
        or (trimmed.startswith("[") and trimmed.endswith("]"))
        or (trimmed.startswith('"') and trimmed.endswith('"') and len(trimmed) >= 2)
    ):
        dup_flag = [False]
        try:
            inner = json.loads(trimmed, object_pairs_hook=_make_dup_detect_hook(dup_flag))
            if isinstance(inner, (dict, list, str)):
                c_inner, n_inner, v_inner = scrub_json_value(inner, _depth=_depth + 1)
                if dup_flag[0]:
                    v_inner = dict(v_inner)
                    v_inner["duplicate_json_key"] = v_inner.get("duplicate_json_key", 0) + 1
                if n_inner > 0 or dup_flag[0]:
                    return (
                        json.dumps(c_inner, ensure_ascii=False, separators=(",", ":")),
                        max(n_inner, 1 if dup_flag[0] else 0),
                        v_inner,
                    )
                return text, 0, v_inner
        except RecursionError:
            depth_overflow = True
        except ValueError:
            if trimmed.startswith(("{", "[")):
                branch1_parse_failed = True

    # 2. Multi-line NDJSON or prefixed/suffixed JSON objects (`Result: {"html":"..."}`)
    # Never split raw HTML across `{`/`[` (preserves `<span hidden>...{}...</span>` DOM stack!).
    if not depth_overflow and ("{" in text or "[" in text):
        pos = 0
        scan = 0
        n = len(text)
        out_parts: list[str] = []
        total_n = 0
        merged_v: dict[str, int] = {}
        found_json = False
        fail_count = 0
        ok_count = 0
        while scan < n:
            if fail_count >= _MAX_EMBEDDED_JSON_FAILS or ok_count >= _MAX_EMBEDDED_JSON_OBJS:
                # Fail closed on cap exhaustion (Daybreak High #2 / Mythos Medium #1)!
                merged_v["json_scan_capped"] = merged_v.get("json_scan_capped", 0) + 1
                if not found_json:
                    rep = scrub_untrusted_text(text)
                    vecs = dict(rep.vectors)
                    vecs["json_scan_capped"] = vecs.get("json_scan_capped", 0) + 1
                    return rep.cleaned, rep.chars_stripped, vecs
                tail = text[pos:]
                rep = scrub_untrusted_text(tail)
                out_parts.append(rep.cleaned)
                total_n += rep.chars_stripped
                for k, v in rep.vectors.items():
                    merged_v[k] = merged_v.get(k, 0) + v
                pos = n
                break
            next_obj = text.find("{", scan)
            next_arr = text.find("[", scan)
            cands = [p for p in (next_obj, next_arr) if p != -1]
            if not cands:
                break
            start = min(cands)
            if "<" in text[pos:start] and _HTML_LIKELY_RE.search(text[pos:start]):
                if not found_json:
                    return None
                break
            dup_flag = [False]
            decoder = json.JSONDecoder(object_pairs_hook=_make_dup_detect_hook(dup_flag))
            try:
                parsed, end = decoder.raw_decode(text, start)
                if not isinstance(parsed, (dict, list)):
                    raise ValueError("scalar")
                # Never treat Markdown `[](...)` or `[ref]: ...` as an embedded JSON array!
                if isinstance(parsed, list) and end < n and text[end] in ("(", ":"):
                    raise ValueError("markdown")
                c_val, n_val, v_val = scrub_json_value(parsed, _depth=_depth + 1)
            except RecursionError:
                merged_v["depth_exceeded"] = merged_v.get("depth_exceeded", 0) + 1
                fail_count += 1
                scan = start + 1
                continue
            except ValueError as exc:
                # A candidate that opens like JSON (`{"` / `["`) but does not parse fails closed (unbounded whitespace).
                if str(exc) != "markdown" and _WS_QUOTE_RE.match(text, start + 1):
                    merged_v["json_scan_capped"] = merged_v.get("json_scan_capped", 0) + 1
                fail_count += 1
                scan = start + 1
                continue
            found_json = True
            ok_count += 1
            if dup_flag[0]:
                merged_v["duplicate_json_key"] = merged_v.get("duplicate_json_key", 0) + 1
            if start > pos:
                prefix = text[pos:start]
                rep = scrub_untrusted_text(prefix)
                out_parts.append(rep.cleaned)
                total_n += rep.chars_stripped
                for k, v in rep.vectors.items():
                    merged_v[k] = merged_v.get(k, 0) + v
            for k, v in v_val.items():
                merged_v[k] = merged_v.get(k, 0) + v
            if n_val > 0 or dup_flag[0]:
                out_parts.append(json.dumps(c_val, ensure_ascii=False, separators=(",", ":")))
                total_n += max(n_val, 1 if dup_flag[0] else 0)
            else:
                out_parts.append(text[start:end])
            pos = end
            scan = pos
        if found_json:
            if pos < n:
                tail = text[pos:]
                rep = scrub_untrusted_text(tail)
                out_parts.append(rep.cleaned)
                total_n += rep.chars_stripped
                for k, v in rep.vectors.items():
                    merged_v[k] = merged_v.get(k, 0) + v
            return "".join(out_parts), total_n, merged_v
        if merged_v:
            rep = scrub_untrusted_text(text)
            vecs = dict(rep.vectors)
            for k, v in merged_v.items():
                vecs[k] = vecs.get(k, 0) + v
            return rep.cleaned, rep.chars_stripped, vecs

    if depth_overflow:
        rep = scrub_untrusted_text(text)
        vecs = dict(rep.vectors)
        vecs["depth_exceeded"] = vecs.get("depth_exceeded", 0) + 1
        return rep.cleaned, rep.chars_stripped, vecs

    if branch1_parse_failed:
        rep = scrub_untrusted_text(text)
        vecs = dict(rep.vectors)
        vecs["json_scan_capped"] = vecs.get("json_scan_capped", 0) + 1
        return rep.cleaned, rep.chars_stripped, vecs

    return None


_HTML_VECTOR_KEYS = frozenset(
    {
        "html_markup",
        "html_comment",
        "mso_conditional",
        "hidden_tag",
        "hidden_attr",
        "css_hidden",
        "markdown_hidden",
        "depth_exceeded",
        "duplicate_json_key",
        "control_chars",
        "json_scan_capped",
    }
)


def has_html_vectors(vectors: dict[str, int]) -> bool:
    """Return True when Inkscrub observed HTML/CSS/SVG/Markdown/control markup, dup keys, or depth overflow."""
    return any(k in _HTML_VECTOR_KEYS and v > 0 for k, v in vectors.items())


def scrub_json_value(val: Any, *, _depth: int = 0) -> tuple[Any, int, dict[str, int]]:
    """Iteratively run Inkscrub over all string keys & leaves (including embedded/scalar/NDJSON strings).

    Runs whole-string unsafe-markup pre-gate BEFORE any JSON unwrapping, scrubs both object keys
    and values, detects shadowed duplicate keys, and fails closed on depth overflow.
    """
    if isinstance(val, str):
        pre_vecs: dict[str, int] = {}
        _detect_raw_unsafe_markup(val, pre_vecs)
        embedded = _scrub_embedded_json_in_string(val, _depth=_depth)
        if embedded is not None:
            c_str, n, vecs = embedded
        else:
            rep = scrub_untrusted_text(val)
            c_str, n, vecs = rep.cleaned, rep.chars_stripped, rep.vectors
        if c_str != val:  # gate delivered output, not only raw input
            _detect_raw_unsafe_markup(c_str, pre_vecs)
        if pre_vecs:
            merged_s = dict(vecs)
            for k, v in pre_vecs.items():
                merged_s[k] = merged_s.get(k, 0) + v
            vecs = merged_s
        return c_str, n, vecs
    if not isinstance(val, (list, dict)):
        return val, 0, {}

    total = 0
    merged: dict[str, int] = {}

    def _clone_and_scrub(root: Any, base_depth: int) -> Any:
        nonlocal total
        root_holder: list[Any] = [root]
        stack: list[tuple[Any, int, Any, Any]] = [(root, base_depth, root_holder, 0)]
        while stack:
            cur, depth, parent, slot = stack.pop()
            if depth > _MAX_JSON_DEPTH:
                merged["depth_exceeded"] = merged.get("depth_exceeded", 0) + 1
                parent[slot] = cur
                continue
            if isinstance(cur, str):
                _detect_raw_unsafe_markup(cur, merged)
                embedded = _scrub_embedded_json_in_string(cur, _depth=depth)
                if embedded is not None:
                    c_str, n, vecs = embedded
                else:
                    rep = scrub_untrusted_text(cur)
                    c_str, n, vecs = rep.cleaned, rep.chars_stripped, rep.vectors
                if c_str != cur:
                    _detect_raw_unsafe_markup(c_str, merged)
                parent[slot] = c_str
                total += n
                for k, v in vecs.items():
                    merged[k] = merged.get(k, 0) + v
            elif isinstance(cur, list):
                new_list = [None] * len(cur)
                parent[slot] = new_list
                for idx in range(len(cur) - 1, -1, -1):
                    stack.append((cur[idx], depth + 1, new_list, idx))
            elif isinstance(cur, dict):
                new_dict: dict[Any, Any] = {}
                parent[slot] = new_dict
                for k, v in cur.items():
                    out_k = k
                    if isinstance(k, str):
                        _detect_raw_unsafe_markup(k, merged)
                    if isinstance(k, str) and (
                        not k.isascii() or "<" in k or "]:" in k or "\x1b" in k or "\r" in k or "\x08" in k
                    ):
                        rk = scrub_untrusted_text(k)
                        out_k = rk.cleaned
                        if out_k != k:
                            _detect_raw_unsafe_markup(out_k, merged)
                        total += rk.chars_stripped
                        for vk, vv in rk.vectors.items():
                            merged[vk] = merged.get(vk, 0) + vv
                    if out_k in new_dict:
                        merged["duplicate_json_key"] = merged.get("duplicate_json_key", 0) + 1
                    new_dict[out_k] = v
                    stack.append((v, depth + 1, new_dict, out_k))
            else:
                parent[slot] = cur
        return root_holder[0]

    result = _clone_and_scrub(val, _depth)
    return (result if total > 0 else val), total, merged
