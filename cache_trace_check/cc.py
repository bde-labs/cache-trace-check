"""Directive lists from Cache-Control (RFC 9111 5.2) and from a targeted field (RFC 9213)."""
from typing import Dict, List, Optional, Tuple

from . import sf

BACKSLASH = chr(92)
TOKEN = sf.TCHAR


class Directive:
    def __init__(self, name: str, kind: str, text: str) -> None:
        self.name = name
        self.kind = kind  # none (bare), raw (Cache-Control value), or an sf kind
        self.text = text

    def qualified(self) -> bool:
        if self.kind == "none":
            return False
        if self.kind == "bool":
            return self.text != "true"
        return True


def _split(value: str) -> List[str]:
    parts: List[str] = []
    cur: List[str] = []
    quoted = False
    i = 0
    while i < len(value):
        c = value[i]
        if quoted and c == BACKSLASH and i + 1 < len(value):
            cur.append(c)
            cur.append(value[i + 1])
            i += 2
            continue
        if c == '"':
            quoted = not quoted
        if c == "," and not quoted:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    parts.append("".join(cur))
    return parts


def _unquote(val: str) -> str:
    if len(val) < 2 or val[0] != '"' or val[-1] != '"':
        return val
    out: List[str] = []
    i = 1
    end = len(val) - 1
    while i < end:
        c = val[i]
        if c == BACKSLASH:
            if i + 1 >= end:
                return val
            nxt = val[i + 1]
            code = ord(nxt)
            if nxt != "\t" and not (0x20 <= code <= 0x7E or code >= 0x80):
                return val
            out.append(nxt)
            i += 2
            continue
        if c == '"':
            return val
        out.append(c)
        i += 1
    return "".join(out)


def parse_cache_control(value: str) -> List[Directive]:
    out: List[Directive] = []
    for part in _split(value):
        part = part.strip(" " + chr(9))
        if part == "":
            continue
        if "=" in part:
            name, _, val = part.partition("=")
            val = _unquote(val.strip(" " + chr(9)))
            out.append(Directive(name.strip(" " + chr(9)).lower(), "raw", val))
        else:
            out.append(Directive(part.lower(), "none", ""))
    return out


def from_dictionary(members: Dict[str, Tuple[str, str]]) -> List[Directive]:
    return [Directive(k, v[0], v[1]) for k, v in members.items()]


def delta_seconds(d: Directive) -> Tuple[Optional[int], str]:
    """Return (value, problem). A value is None when the directive is not a usable delta-seconds."""
    if d.kind == "raw":
        if d.text != "" and all(c in sf.DIGIT for c in d.text):
            return min(int(d.text), 2147483648), ""
        return None, "value is not delta-seconds"
    if d.kind == "int":
        if d.text.startswith("-"):
            return None, "value is negative"
        return min(int(d.text), 2147483648), ""
    if d.kind in ("dec", "str"):
        return None, "value is a %s, which a cache SHOULD NOT consume (RFC 9213 2.1)" % ("decimal" if d.kind == "dec" else "string")
    return None, "value is not an integer"
