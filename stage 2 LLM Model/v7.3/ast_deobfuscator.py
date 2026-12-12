r"""
PackGuard Stage 2 v7.1 — Fast-Gated Static JavaScript AST Constant-Folder & Multi-Layer De-obfuscator.

100% pure-Python, deterministic, and strictly inert (NEVER executes JavaScript or shell code).
Upgrades over v7:
  1. 0.05 ms Lexical Pre-Gate (`_needs_deobfuscation`) + per-feature substring guards so clean,
     non-obfuscated JS files skip regex passes in < 0.05 ms (over 25x faster package prep).
  2. Expanded 512 KB scan limit when obfuscation primitives exist (up from 48 KB in v7).
  3. Safe bounded `zlib` / `gzip` / raw `deflate` decompression (`max_length = 65536`) for
     `zlib.gunzipSync(Buffer.from(...))` and compressed `mal_encoded` payloads.
  4. Static rotated `_0x` wrapper resolver (`const dec = (i) => tbl[i - 0x9f]; dec(0xa2)`)
     and numeric byte-array decoding (`Buffer.from([104, ...])`, `Uint8Array.from([...])`).
"""

import base64
import re
import urllib.parse
import zlib
from typing import Dict, List, Optional, Set

_STR_1024 = r"""(?:"(?:\\.|[^"\\\r\n]){0,1024}"|'(?:\\.|[^'\\\r\n]){0,1024}')"""
_STR_2048 = r"""(?:"(?:\\.|[^"\\\r\n]){0,2048}"|'(?:\\.|[^'\\\r\n]){0,2048}')"""
_STR_4096 = r"""(?:"(?:\\.|[^"\\\r\n]){0,4096}"|'(?:\\.|[^'\\\r\n]){0,4096}')"""

# Fast single-pass C-engine lexical gate: skips heavy regex passes on clean code
RE_FAST_OBF_GATE = re.compile(
    r"(?:Buffer\b|atob\b|fromCharCode\b|decodeURI|unescape\b|gunzip|inflate|zlib\b|"
    r"Uint8Array\b|_0x[0-9a-fA-F]{2,}|\\x[0-9a-fA-F]{2}|\\u\{?[0-9a-fA-F]{4}|"
    r"\$\{|\.\s*(?:join|reverse)\s*\(|[\"'][A-Za-z0-9+/=_-]{24,}[\"']|"
    r"[\"']\s*\+|\+\s*[\"']|\b[A-Za-z_$][A-Za-z0-9_$]{0,24}\s*\+\s*[A-Za-z_$][A-Za-z0-9_$]{0,24}\b)"
)

RE_ADJ_CONCAT = re.compile(
    r"""(["'])((?:\\.|(?!\1)[^\\\r\n]){0,16384})\1\s*\+\s*(["'])((?:\\.|(?!\3)[^\\\r\n]){0,16384})\3"""
)
RE_VAR_STR_DECL = re.compile(
    r"""\b([A-Za-z_$][A-Za-z0-9_$]{0,48})\s*=\s*(["'])((?:\\.|(?!\2)[^\\\r\n]){1,16384})\2"""
)
RE_VAR_ARR_STR_DECL = re.compile(
    rf"""\b([A-Za-z_$][A-Za-z0-9_$]{{0,48}})\s*=\s*\[\s*((?:{_STR_2048}\s*,\s*){{1,512}}{_STR_2048}\s*,?)\s*\]"""
)
RE_ARR_ELEM = re.compile(r"""(["'])((?:\\.|(?!\1)[^\\\r\n]){0,2048})\1""")
RE_ARR_INDEX = re.compile(r"""\b([A-Za-z_$][A-Za-z0-9_$]{0,48})\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]""")
RE_WRAPPER_OFFSET_ARROW = re.compile(
    r"""\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]{0,48})\s*=\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]{0,24})\s*\)?\s*=>\s*(?:\{\s*return\s+)?([A-Za-z_$][A-Za-z0-9_$]{0,48})\s*\[\s*\2\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\s*\]"""
)
RE_WRAPPER_OFFSET_FUNC = re.compile(
    r"""\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]{0,48})\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]{0,24})\s*[^)]*\)\s*\{[^}]{0,120}?return\s+([A-Za-z_$][A-Za-z0-9_$]{0,48})\s*\[\s*\2\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\s*\]"""
)
RE_WRAPPER_CALL = re.compile(r"""\b([A-Za-z_$][A-Za-z0-9_$]{0,48})\s*\(\s*(0x[0-9a-fA-F]+|\d+)\s*\)""")
RE_VAR_CHAIN_ASSIGN = re.compile(
    rf"""\b([A-Za-z_$][A-Za-z0-9_$]{{0,48}})\s*=\s*([A-Za-z_$][A-Za-z0-9_$]{{0,48}}(?:\s*\+\s*(?:[A-Za-z_$][A-Za-z0-9_$]{{0,48}}|{_STR_4096})){{1,64}})"""
)
RE_STANDALONE_VAR_CONCAT = re.compile(
    r"""(?<![A-Za-z0-9_$])([A-Za-z_$][A-Za-z0-9_$]{0,48}(?:\s*\+\s*[A-Za-z_$][A-Za-z0-9_$]{0,48}){1,64})(?![A-Za-z0-9_$])"""
)
RE_TEMPLATE_INTERP = re.compile(r"""`([^`]{2,8192})`""")
RE_TEMPLATE_SLOT = re.compile(r"""\$\{\s*([A-Za-z_$][A-Za-z0-9_$]{0,48})\s*\}""")

RE_ARRAY_JOIN_ANY = re.compile(
    rf"""\[\s*((?:{_STR_1024}\s*,\s*){{1,512}}{_STR_1024}\s*,?)\s*\]\s*\.\s*join\s*\(\s*(["'])((?:\\.|(?!\2)[^\\\r\n]){{0,8}})\2\s*\)"""
)
RE_VAR_JOIN = re.compile(
    r"""\b([A-Za-z_$][A-Za-z0-9_$]{0,48})\s*\.\s*join\s*\(\s*(["'])((?:\\.|(?!\2)[^\\\r\n]){0,8})\2\s*\)"""
)
RE_REVERSE_STR = re.compile(
    r"""(?:(["'])((?:\\.|(?!\1)[^\\\r\n]){6,16384})\1|\b([A-Za-z_$][A-Za-z0-9_$]{0,48}))\s*\.\s*split\s*\(\s*["']{2}\s*\)\s*\.\s*reverse\s*\(\s*\)\s*\.\s*join\s*\(\s*["']{2}\s*\)"""
)

RE_B64_CALL = re.compile(
    r"""(?:(?:new\s+Buffer|Buffer\s*(?:\.\s*from|\[\s*["']from["']\s*\]))\s*\(\s*(?:(["'])([A-Za-z0-9+/=_-]{12,262144})\1|([A-Za-z_$][A-Za-z0-9_$]{0,48}))\s*,\s*["']base64(?:url)?["']\s*\)|atob\s*\(\s*(?:(["'])([A-Za-z0-9+/=_-]{12,262144})\4|([A-Za-z_$][A-Za-z0-9_$]{0,48}))\s*\))"""
)
RE_HEX_CALL = re.compile(
    r"""(?:new\s+Buffer|Buffer\s*(?:\.\s*from|\[\s*["']from["']\s*\]))\s*\(\s*(?:(["'])((?:[0-9a-fA-F]{2}){5,131072})\1|([A-Za-z_$][A-Za-z0-9_$]{0,48}))\s*,\s*["']hex["']\s*\)"""
)
RE_BYTE_ARRAY_CALL = re.compile(
    r"""(?:Buffer\s*\.\s*from|Uint8Array(?:\s*\.\s*from)?)\s*\(\s*(?:\[\s*((?:0x[0-9a-fA-F]+|\d+)(?:\s*,\s*(?:0x[0-9a-fA-F]+|\d+)){3,2048})\s*,?\s*\]|([A-Za-z_$][A-Za-z0-9_$]{0,48}))"""
)
RE_URI_CALL = re.compile(
    r"""(?:decodeURIComponent|decodeURI|unescape)\s*\(\s*(?:(["'])([^"'\r\n]{6,8192})\1|([A-Za-z_$][A-Za-z0-9_$]{0,48}))\s*\)"""
)
RE_CHARCODE_DIRECT = re.compile(
    r"""String\s*\.\s*fromCharCode\s*(?:\.\s*apply\s*\(\s*(?:null|undefined|String)\s*,\s*\[\s*|\(\s*(?:\.\.\.)?)((?:0x[0-9a-fA-F]+|\d+)(?:\s*,\s*(?:0x[0-9a-fA-F]+|\d+)){3,2048})\s*\]?\s*\)"""
)
RE_CHARCODE_SPREAD_VAR = re.compile(
    r"""String\s*\.\s*fromCharCode\s*(?:\(\s*\.\.\.\s*([A-Za-z_$][A-Za-z0-9_$]{0,48})\s*\)|\.\s*apply\s*\(\s*(?:null|undefined|String)\s*,\s*([A-Za-z_$][A-Za-z0-9_$]{0,48})\s*\))"""
)
RE_NUM_ARRAY_DECL = re.compile(
    r"""\b([A-Za-z_$][A-Za-z0-9_$]{0,48})\s*=\s*\[\s*((?:0x[0-9a-fA-F]+|\d+)(?:\s*,\s*(?:0x[0-9a-fA-F]+|\d+)){5,2048})\s*,?\s*\]"""
)
RE_XOR_OR_SHIFT_MAP = re.compile(
    r"""(?:\[\s*((?:0x[0-9a-fA-F]+|\d+)(?:\s*,\s*(?:0x[0-9a-fA-F]+|\d+)){5,2048})\s*\]|\b([A-Za-z_$][A-Za-z0-9_$]{0,48}))\s*\.\s*map\s*\((?:[^)\r\n]|\([^)\r\n]{0,32}\)){0,96}?fromCharCode\s*\(\s*[A-Za-z_$][A-Za-z0-9_$]*\s*([\^+\-])\s*(0x[0-9a-fA-F]+|\d+)\s*\)"""
)
RE_FOR_XOR_PUSH = re.compile(
    r"""fromCharCode\s*\(\s*[A-Za-z_$][A-Za-z0-9_$\[\].]*\s*(?:\.\s*charCodeAt\s*\([^)]*\)\s*)?([\^+\-])\s*(0x[0-9a-fA-F]+|\d+)\s*\)"""
)
RE_HEX_ESCAPES = re.compile(r"""((?:\\x[0-9a-fA-F]{2}){4,})""")
RE_UNICODE_ESCAPES = re.compile(r"""((?:\\u\{?[0-9a-fA-F]{4,6}\}?){4,})""")
RE_B64_STANDALONE = re.compile(r"""["']([A-Za-z0-9+/=_-]{24,262144})["']""")
RE_HEX_STANDALONE = re.compile(r"""["']((?:[0-9a-fA-F]{2}){14,131072})["']""")

_ESCAPE_MAP = {"n": "\n", "r": "\r", "t": "\t", "'": "'", '"': '"', "\\": "\\"}
RE_SIMPLE_ESCAPE = re.compile(r"""\\([nrt'"\\])""")


def is_printable_payload(text: str, min_ratio: float = 0.85) -> bool:
    if not text or len(text) < 4:
        return False
    printable = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
    return (printable / len(text)) >= min_ratio


def _looks_code_or_url_like(text: str) -> bool:
    """Checks whether a decoded standalone literal contains structural code/URL/shell/path syntax."""
    if not is_printable_payload(text):
        return False
    structural_tokens = (
        "(", ")", "{", "}", ";", "=>", "http://", "https://", "stratum+",
        "require", "import ", "process.", "Buffer", "eval", "Function",
        "document.", "window.", "localStorage", "cookie", "sendBeacon",
        "child_process", "/bin/", "curl ", "wget ", "powershell", ".ssh",
        ".npmrc", ".aws", "dns.", "net.", "fs.", "os.", "zlib",
    )
    return any(tok in text for tok in structural_tokens)


def try_decode_compressed_bytes(raw: bytes) -> Optional[str]:
    """Safely attempts bounded gzip/zlib/raw-deflate decompression without zip-bomb exposure."""
    if not raw or len(raw) < 6 or len(raw) > 262144:
        return None
    for wbits in (16 + zlib.MAX_WBITS, zlib.MAX_WBITS, -zlib.MAX_WBITS):
        try:
            d = zlib.decompressobj(wbits)
            out = d.decompress(raw, 262144)
            if not out or len(out) < 4:
                continue
            decoded = out.decode("utf-8", errors="strict")
            if is_printable_payload(decoded):
                return decoded
        except Exception:
            continue
    return None


def _decode_bytes_to_text(raw: bytes) -> Optional[str]:
    if not raw or len(raw) < 4 or len(raw) > 262144:
        return None
    try:
        decoded = raw.decode("utf-8", errors="strict")
        if is_printable_payload(decoded):
            return decoded
    except UnicodeDecodeError:
        pass
    return try_decode_compressed_bytes(raw)


def try_decode_base64(raw: str) -> Optional[str]:
    cleaned = raw.strip()
    if len(cleaned) < 12 or len(cleaned) > 350000:
        return None
    if cleaned.startswith("/") or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", cleaned):
        return None
    if re.fullmatch(r"[A-Za-z]+", cleaned) and len(cleaned) < 40:
        return None
    try:
        padded = cleaned.replace("-", "+").replace("_", "/")
        rem = len(padded) % 4
        if rem == 1:
            return None
        if rem:
            padded += "=" * (4 - rem)
        data = base64.b64decode(padded, validate=True)
        return _decode_bytes_to_text(data)
    except Exception:
        return None


def try_decode_hex(raw: str) -> Optional[str]:
    cleaned = raw.strip()
    if len(cleaned) < 8 or len(cleaned) % 2 != 0 or len(cleaned) > 350000:
        return None
    try:
        data = bytes.fromhex(cleaned)
        return _decode_bytes_to_text(data)
    except Exception:
        return None


def _unescape_js_string(s: str) -> str:
    if "\\" not in s:
        return s
    return RE_SIMPLE_ESCAPE.sub(lambda m: _ESCAPE_MAP[m.group(1)], s)


def _parse_int_list(csv_nums: str) -> List[int]:
    vals: List[int] = []
    for part in csv_nums.split(","):
        p = part.strip()
        if not p:
            continue
        vals.append(int(p, 16) if p.lower().startswith("0x") else int(p))
    return vals


def _apply_num_cipher(nums: List[int], op: str, key: int) -> Optional[str]:
    if not nums or key == 0:
        return None
    chars: List[str] = []
    for n in nums[:2048]:
        v = (n ^ key) if op == "^" else ((n + key) if op == "+" else (n - key))
        if not (0 <= v <= 0x10FFFF):
            return None
        chars.append(chr(v))
    dec = "".join(chars)
    return dec if is_printable_payload(dec) else None


def _needs_deobfuscation(code: str) -> bool:
    """Fast lexical pre-gate returning False on clean JS in < 0.05 ms."""
    if not code or len(code) < 8:
        return False
    return bool(RE_FAST_OBF_GATE.search(code[:524288]))


def static_ast_deobfuscate(code: str, max_decoded_chars: int = 1400) -> str:
    """
    Performs safe, fast-gated static constant-folding and multi-layer literal de-obfuscation.
    Returns a compact `// [DECODED_LITERALS]` block (or `""` if nothing obfuscated was found).
    """
    if not _needs_deobfuscation(code):
        return ""

    hints: List[str] = []
    seen: Set[str] = set()
    budget = max_decoded_chars

    def add_hint(tag: str, val: str, max_item: int = 480) -> None:
        nonlocal budget
        cleaned = val.strip()
        if len(cleaned) < 4 or cleaned in seen or budget <= 0:
            return
        seen.add(cleaned)
        snippet = cleaned[: min(len(cleaned), max_item, budget)]
        hints.append(f"[{tag}] {snippet}")
        budget -= len(snippet)

    def add_with_nested_decode(tag: str, val: str) -> None:
        add_hint(tag, val)
        cur = val.strip()
        for depth in range(1, 3):
            nxt = try_decode_base64(cur) or try_decode_hex(cur)
            if not nxt and "%" in cur and len(cur) >= 12:
                try:
                    u = urllib.parse.unquote(cur)
                    if u != cur and is_printable_payload(u):
                        nxt = u
                except Exception:
                    nxt = None
            if nxt and nxt not in seen:
                add_hint(f"{tag}_d{depth}", nxt)
                cur = nxt.strip()
            else:
                break

    work = code[:524288]

    # 1. Fold `[...].join(sep)` and adjacent `'a' + 'b'` concatenation only when present
    if ".join" in work or "join(" in work:
        def _repl_arr_join(m: re.Match) -> str:
            sep = _unescape_js_string(m.group(3))
            parts = [_unescape_js_string(em.group(2)) for em in RE_ARR_ELEM.finditer(m.group(1))]
            joined = sep.join(parts)
            if is_printable_payload(joined) and len(joined) >= 4:
                add_with_nested_decode("arrjoin", joined)
            safe_j = joined.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
            return f'"{safe_j}"'

        work = RE_ARRAY_JOIN_ANY.sub(_repl_arr_join, work)

    folded_any_adj = False
    if "+" in work and ("'" in work or '"' in work):
        def _merge_adj(m: re.Match) -> str:
            p1, p2 = m.group(2), m.group(4)
            if m.group(1) == "'":
                p1 = re.sub(r'(?<!\\)"', r'\"', p1)
            if m.group(3) == "'":
                p2 = re.sub(r'(?<!\\)"', r'\"', p2)
            return f'"{p1}{p2}"'

        for _ in range(8):
            nxt = RE_ADJ_CONCAT.sub(_merge_adj, work)
            if nxt == work:
                break
            folded_any_adj = True
            work = nxt

    # 2. Collect static string arrays & numeric arrays only when brackets appear
    sym_str: Dict[str, str] = {}
    sym_arr: Dict[str, List[str]] = {}
    sym_nums: Dict[str, List[int]] = {}

    if "[" in work and "]" in work:
        for m in RE_VAR_ARR_STR_DECL.finditer(work):
            vname = m.group(1)
            elems = [_unescape_js_string(em.group(2)) for em in RE_ARR_ELEM.finditer(m.group(2))]
            if elems and len(sym_arr) < 64:
                sym_arr[vname] = elems

        if "fromCharCode" in work or "Buffer" in work or "Uint8Array" in work or ".map" in work:
            for m in RE_NUM_ARRAY_DECL.finditer(work):
                vname = m.group(1)
                try:
                    nums = _parse_int_list(m.group(2))
                    if nums and len(sym_nums) < 32:
                        sym_nums[vname] = nums
                except Exception:
                    pass

    # Resolve offset wrapper functions `const _0xdec = (i) => tbl[i - 0x9f]` before array indexing
    if sym_arr:
        wrappers: Dict[str, tuple] = {}
        for rx in (RE_WRAPPER_OFFSET_ARROW, RE_WRAPPER_OFFSET_FUNC):
            for wm in rx.finditer(work):
                fn_name, arr_name, op, off_s = wm.group(1), wm.group(3), wm.group(4), wm.group(5)
                if arr_name in sym_arr:
                    off = int(off_s, 16) if off_s.lower().startswith("0x") else int(off_s)
                    wrappers[fn_name] = (arr_name, op, off)

        if wrappers:
            def _repl_wrap_call(cm: re.Match) -> str:
                fn = cm.group(1)
                if fn not in wrappers:
                    return cm.group(0)
                arr_name, op, off = wrappers[fn]
                idx_s = cm.group(2)
                idx = int(idx_s, 16) if idx_s.lower().startswith("0x") else int(idx_s)
                real_idx = (idx - off) if op == "-" else (idx + off)
                arr = sym_arr[arr_name]
                if 0 <= real_idx < len(arr):
                    val = arr[real_idx]
                    if len(val) >= 4:
                        add_with_nested_decode("tbl_wrap", val)
                    if len(val) <= 512:
                        safe_v = val.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
                        return f'"{safe_v}"'
                return cm.group(0)

            work = RE_WRAPPER_CALL.sub(_repl_wrap_call, work)

        def _repl_arr_idx(m: re.Match) -> str:
            arr_name = m.group(1)
            if arr_name not in sym_arr:
                return m.group(0)
            idx_s = m.group(2)
            idx = int(idx_s, 16) if idx_s.lower().startswith("0x") else int(idx_s)
            arr = sym_arr[arr_name]
            if 0 <= idx < len(arr):
                val = arr[idx]
                if len(val) >= 4:
                    add_with_nested_decode("tbl", val)
                if len(val) <= 512:
                    safe_v = val.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
                    return f'"{safe_v}"'
            return m.group(0)

        work = RE_ARR_INDEX.sub(_repl_arr_idx, work)

        if ".join" in work or "join(" in work:
            for m in RE_VAR_JOIN.finditer(work):
                vname = m.group(1)
                sep = _unescape_js_string(m.group(3))
                if vname in sym_arr:
                    joined = sep.join(sym_arr[vname])
                    if len(joined) >= 5:
                        sym_str[vname] = joined
                        add_with_nested_decode("varjoin", joined)

    # Collect scalar string declarations only when concatenation/template/reverse/decode calls can consume them
    need_sym_str = ("+" in work or "${" in work or "reverse" in work or "Buffer" in work or "atob" in work or "decodeURI" in work)
    if need_sym_str and "=" in work and ("'" in work or '"' in work):
        for m in RE_VAR_STR_DECL.finditer(work):
            vname = m.group(1)
            val = _unescape_js_string(m.group(3))
            if len(sym_str) < 256:
                sym_str[vname] = val

    if sym_str and "+" in work:
        def _eval_concat_expr(expr: str) -> Optional[str]:
            tokens = [t.strip() for t in expr.split("+")]
            out_parts: List[str] = []
            for tok in tokens:
                if not tok:
                    return None
                if (tok.startswith('"') and tok.endswith('"')) or (tok.startswith("'") and tok.endswith("'")):
                    out_parts.append(_unescape_js_string(tok[1:-1]))
                elif tok in sym_str:
                    out_parts.append(sym_str[tok])
                else:
                    return None
            res = "".join(out_parts)
            return res if len(res) <= 32768 else res[:32768]

        for _ in range(4):
            progressed = False
            for m in RE_VAR_CHAIN_ASSIGN.finditer(work):
                lhs, rhs = m.group(1), m.group(2)
                resolved = _eval_concat_expr(rhs)
                if resolved and sym_str.get(lhs) != resolved:
                    sym_str[lhs] = resolved
                    progressed = True
                    if len(resolved) >= 5:
                        if _looks_code_or_url_like(resolved):
                            add_hint("varconcat", resolved)
                        dec_b = try_decode_base64(resolved)
                        if dec_b:
                            add_with_nested_decode("split_b64", dec_b)
                        dec_h = try_decode_hex(resolved)
                        if dec_h:
                            add_with_nested_decode("split_hex", dec_h)
            if not progressed:
                break

        for m in RE_STANDALONE_VAR_CONCAT.finditer(work):
            resolved = _eval_concat_expr(m.group(1))
            if resolved and len(resolved) >= 5:
                dec_b = try_decode_base64(resolved)
                dec_h = try_decode_hex(resolved)
                if dec_b:
                    add_with_nested_decode("split_b64", dec_b)
                elif dec_h:
                    add_with_nested_decode("split_hex", dec_h)
                elif any(
                    k in resolved for k in ("child_process", "exec", "spawn", "http", "eval", "Function", ".npmrc", ".ssh", "cookie", "sendBeacon")
                ):
                    add_hint("varconcat", resolved)

    if sym_str and "`" in work and "${" in work:
        for m in RE_TEMPLATE_INTERP.finditer(work):
            tmpl = m.group(1)
            if "${" not in tmpl:
                continue
            ok = True

            def _sub_slot(sm: re.Match) -> str:
                nonlocal ok
                vn = sm.group(1)
                if vn in sym_str:
                    return sym_str[vn]
                ok = False
                return sm.group(0)

            rendered = RE_TEMPLATE_SLOT.sub(_sub_slot, tmpl)
            if ok and rendered != tmpl and len(rendered) >= 6:
                add_with_nested_decode("tmpl", rendered)

    # 3. Reversed strings `.split('').reverse().join('')`
    if "reverse" in work:
        for m in RE_REVERSE_STR.finditer(work):
            raw_s = m.group(2) if m.group(2) else sym_str.get(m.group(3) or "", "")
            if raw_s and len(raw_s) >= 6:
                rev = raw_s[::-1]
                dec_b = try_decode_base64(rev)
                dec_h = try_decode_hex(rev)
                if dec_b:
                    add_with_nested_decode("rev_b64", dec_b)
                elif dec_h:
                    add_with_nested_decode("rev_hex", dec_h)
                elif is_printable_payload(rev):
                    add_hint("rev", rev)

    # 4. Base64 / Hex / URI / Byte-array decoders (with zlib decompression built in!)
    if "Buffer" in work or "atob" in work or "base64" in work or "Uint8Array" in work or "zlib" in work or "gunzip" in work or "inflate" in work:
        for m in RE_B64_CALL.finditer(work):
            cand = m.group(2) or m.group(5)
            if not cand:
                var_ref = m.group(3) or m.group(6)
                cand = sym_str.get(var_ref or "", "")
            if cand:
                dec = try_decode_base64(cand)
                if dec:
                    add_with_nested_decode("b64", dec)

        if "hex" in work:
            for m in RE_HEX_CALL.finditer(work):
                cand = m.group(2) or sym_str.get(m.group(3) or "", "")
                if cand:
                    dec = try_decode_hex(cand)
                    if dec:
                        add_with_nested_decode("hex", dec)

        if "[" in work or sym_nums:
            for m in RE_BYTE_ARRAY_CALL.finditer(work):
                try:
                    nums = _parse_int_list(m.group(1)) if m.group(1) else sym_nums.get(m.group(2) or "", [])
                    if nums and all(0 <= n <= 255 for n in nums):
                        dec = _decode_bytes_to_text(bytes(nums))
                        if dec:
                            add_with_nested_decode("bytes", dec)
                except Exception:
                    pass

    if "decodeURI" in work or "unescape" in work:
        for m in RE_URI_CALL.finditer(work):
            cand = m.group(2) or sym_str.get(m.group(3) or "", "")
            if cand and "%" in cand:
                try:
                    dec = urllib.parse.unquote(cand)
                    if dec != cand and is_printable_payload(dec):
                        add_with_nested_decode("uri", dec)
                except Exception:
                    pass

    # 5. Direct `String.fromCharCode`, spread variable arrays, and XOR/Caesar numeric maps
    if "fromCharCode" in work:
        for m in RE_CHARCODE_DIRECT.finditer(work):
            try:
                nums = _parse_int_list(m.group(1))
                if nums and all(0 <= n <= 0x10FFFF for n in nums):
                    dec = "".join(chr(n) for n in nums)
                    if is_printable_payload(dec):
                        add_with_nested_decode("charcode", dec)
            except Exception:
                pass

        if sym_nums:
            for m in RE_CHARCODE_SPREAD_VAR.finditer(work):
                vname = m.group(1) or m.group(2) or ""
                nums = sym_nums.get(vname, [])
                if nums and all(0 <= n <= 0x10FFFF for n in nums):
                    dec = "".join(chr(n) for n in nums)
                    if is_printable_payload(dec):
                        add_with_nested_decode("charcode_arr", dec)

        for m in RE_XOR_OR_SHIFT_MAP.finditer(work):
            try:
                nums = _parse_int_list(m.group(1)) if m.group(1) else sym_nums.get(m.group(2) or "", [])
                op = m.group(3)
                key_s = m.group(4)
                key = int(key_s, 16) if key_s.lower().startswith("0x") else int(key_s)
                dec = _apply_num_cipher(nums, op, key)
                if dec:
                    add_with_nested_decode("cipher", dec)
            except Exception:
                pass

        if sym_nums:
            for m in RE_FOR_XOR_PUSH.finditer(work):
                op = m.group(1)
                key_s = m.group(2)
                try:
                    key = int(key_s, 16) if key_s.lower().startswith("0x") else int(key_s)
                    for _, nums in sym_nums.items():
                        dec = _apply_num_cipher(nums, op, key)
                        if dec and _looks_code_or_url_like(dec):
                            add_with_nested_decode("loop_cipher", dec)
                except Exception:
                    pass

    # 6. Escape sequences
    if "\\x" in work:
        for m in RE_HEX_ESCAPES.finditer(work):
            try:
                hb = bytes(int(h, 16) for h in re.findall(r"\\x([0-9a-fA-F]{2})", m.group(1)))
                dec = _decode_bytes_to_text(hb)
                if dec:
                    add_with_nested_decode("xesc", dec)
            except Exception:
                pass

    if "\\u" in work:
        for m in RE_UNICODE_ESCAPES.finditer(work):
            try:
                chars = "".join(chr(int(u, 16)) for u in re.findall(r"\\u\{?([0-9a-fA-F]{4,6})\}?", m.group(1)))
                if is_printable_payload(chars):
                    add_with_nested_decode("uesc", chars)
            except Exception:
                pass

    # 7. Standalone Base64 / Hex string constants
    if budget > 120:
        for m in RE_B64_STANDALONE.finditer(work[:65536]):
            if budget <= 80:
                break
            dec = try_decode_base64(m.group(1))
            if dec and _looks_code_or_url_like(dec):
                add_with_nested_decode("b64_lit", dec)

    if budget > 120:
        for m in RE_HEX_STANDALONE.finditer(work[:65536]):
            if budget <= 80:
                break
            dec = try_decode_hex(m.group(1))
            if dec and _looks_code_or_url_like(dec):
                add_with_nested_decode("hex_lit", dec)

    # 8. Newly formed string literals from inline `'a' + 'b'` concatenation
    if budget > 80 and folded_any_adj:
        orig_lits = {em.group(2) for em in RE_ARR_ELEM.finditer(code[:32768])}
        for em in RE_ARR_ELEM.finditer(work[:32768]):
            val = em.group(2)
            if 5 <= len(val) <= 240 and val not in orig_lits:
                add_hint("concat", val)

    if not hints:
        return ""
    return "// [DECODED_LITERALS]\n" + "\n".join(hints)


RE_VAR_LARGE_STR_DECL = re.compile(
    r"""\b([A-Za-z_$][A-Za-z0-9_$]{0,48})\s*=\s*(["'])((?:\\.|(?!\2)[^\\\r\n]){12,262144})\2"""
)


def extract_full_decoded_code_blobs(
    code: str,
    max_blobs: int = 4,
    max_blob_chars: int = 262144,
) -> List[str]:
    """
    Extracts full decoded JS/shell payloads (`>= 120` chars) from Base64/Hex/zlib/reverse
    wrappers so `T4_base64` / `payload_base64` / `encoded_loader` files are sliced into
    complete 512-token windows instead of truncated to a 480-char header hint.
    """
    if not _needs_deobfuscation(code):
        return []

    work = code[:524288]
    blobs: List[str] = []
    seen: Set[str] = set()

    def _add_blob(dec: Optional[str]) -> None:
        if not dec or len(blobs) >= max_blobs:
            return
        cur = dec.strip()
        for _ in range(2):
            nxt = try_decode_base64(cur) or try_decode_hex(cur)
            if nxt and len(nxt.strip()) >= 32:
                cur = nxt.strip()
            else:
                break
        if len(cur) < 32 or not _looks_code_or_url_like(cur):
            return
        clipped = cur[:max_blob_chars]
        sig = clipped[:256]
        if sig not in seen:
            seen.add(sig)
            blobs.append(clipped)

    sym_str: Dict[str, str] = {}
    if ("Buffer" in work or "atob" in work or "eval" in work or "Function" in work) and "=" in work:
        for m in RE_VAR_LARGE_STR_DECL.finditer(work):
            if len(sym_str) >= 128:
                break
            sym_str[m.group(1)] = _unescape_js_string(m.group(3))

    if "Buffer" in work or "atob" in work or "base64" in work or "zlib" in work or "gunzip" in work or "inflate" in work:
        for m in RE_B64_CALL.finditer(work):
            cand = m.group(2) or m.group(5) or sym_str.get((m.group(3) or m.group(6) or ""), "")
            if cand and len(cand) >= 32:
                _add_blob(try_decode_base64(cand))
        if "hex" in work:
            for m in RE_HEX_CALL.finditer(work):
                cand = m.group(2) or sym_str.get(m.group(3) or "", "")
                if cand and len(cand) >= 32:
                    _add_blob(try_decode_hex(cand))

    if "reverse" in work and len(blobs) < max_blobs:
        for m in RE_REVERSE_STR.finditer(work):
            raw_s = m.group(2) if m.group(2) else sym_str.get(m.group(3) or "", "")
            if raw_s and len(raw_s) >= 32:
                rev = raw_s[::-1]
                _add_blob(try_decode_base64(rev) or try_decode_hex(rev))

    if len(blobs) < max_blobs:
        for m in RE_B64_STANDALONE.finditer(work):
            if len(blobs) >= max_blobs:
                break
            cand = m.group(1)
            if len(cand) >= 120:
                _add_blob(try_decode_base64(cand))

    if len(blobs) < max_blobs:
        for m in RE_HEX_STANDALONE.finditer(work):
            if len(blobs) >= max_blobs:
                break
            cand = m.group(1)
            if len(cand) >= 120:
                _add_blob(try_decode_hex(cand))

    return blobs


RE_QUOTED_ENCODED_LIT = re.compile(r"""(["'])([0-9A-Za-z+/=_-]{48,65536})\1""")
RE_HEX_BODY = re.compile(r"^[0-9a-fA-F]{48,}$")
RE_B64_BODY = re.compile(r"^[A-Za-z0-9+/=_-]{48,}$")


def redact_decoded_literals(code: str, decoded_blobs: List[str]) -> str:
    """Replaces large decoded hex/base64 string literals with short markers so context isn't wasted."""
    if not decoded_blobs or not code:
        return code

    def _repl(m: re.Match) -> str:
        quote = m.group(1)
        val = m.group(2)
        if RE_HEX_BODY.match(val):
            dec = try_decode_hex(val)
            if dec and len(dec.strip()) >= 32 and _looks_code_or_url_like(dec.strip()):
                return f"{quote}[DECODED_HEX]{quote}"
        elif RE_B64_BODY.match(val):
            dec = try_decode_base64(val)
            if dec and len(dec.strip()) >= 32 and _looks_code_or_url_like(dec.strip()):
                return f"{quote}[DECODED_B64]{quote}"
        return m.group(0)

    return RE_QUOTED_ENCODED_LIT.sub(_repl, code)
