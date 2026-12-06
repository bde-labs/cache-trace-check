"""A small RFC 8941 Structured Field Dictionary parser: tokens, integers, decimals, strings, booleans.

Inner lists and byte sequences are not supported and make a field invalid.
Parameters on members are parsed and ignored.
"""
from typing import Dict, Optional, Tuple

Item = Tuple[str, str]  # (kind, text); kind is int, dec, str, tok or bool

ALPHA = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
DIGIT = "0123456789"
LCALPHA = "abcdefghijklmnopqrstuvwxyz"
KEY_REST = LCALPHA + DIGIT + "_-.*"
TCHAR = ALPHA + DIGIT + "!#$%&'*+-.^_`|~"
BACKSLASH = chr(92)


class _Parser:
    def __init__(self, text: str) -> None:
        self.s = text
        self.i = 0

    def peek(self) -> str:
        return self.s[self.i] if self.i < len(self.s) else ""

    def skip(self, chars: str) -> None:
        while self.i < len(self.s) and self.s[self.i] in chars:
            self.i += 1

    def key(self) -> Optional[str]:
        c = self.peek()
        if c == "" or (c not in LCALPHA and c != "*"):
            return None
        start = self.i
        self.i += 1
        while self.peek() != "" and self.peek() in KEY_REST:
            self.i += 1
        return self.s[start:self.i]

    def number(self) -> Optional[Item]:
        start = self.i
        if self.peek() == "-":
            self.i += 1
        d0 = self.i
        self.skip(DIGIT)
        ndig = self.i - d0
        if ndig == 0:
            return None
        if self.peek() == ".":
            if ndig > 12:
                return None
            self.i += 1
            f0 = self.i
            self.skip(DIGIT)
            nfrac = self.i - f0
            if nfrac < 1 or nfrac > 3:
                return None
            return ("dec", self.s[start:self.i])
        if ndig > 15:
            return None
        return ("int", self.s[start:self.i])

    def string(self) -> Optional[Item]:
        self.i += 1
        out = []
        while self.i < len(self.s):
            c = self.s[self.i]
            self.i += 1
            if c == BACKSLASH:
                n = self.peek()
                if n not in ('"', BACKSLASH) or n == "":
                    return None
                out.append(n)
                self.i += 1
            elif c == '"':
                return ("str", "".join(out))
            elif ord(c) < 32 or ord(c) > 126:
                return None
            else:
                out.append(c)
        return None

    def token(self) -> Optional[Item]:
        c = self.peek()
        if c == "" or (c not in ALPHA and c != "*"):
            return None
        start = self.i
        self.i += 1
        while self.peek() != "" and (self.peek() in TCHAR or self.peek() in ":/"):
            self.i += 1
        return ("tok", self.s[start:self.i])

    def boolean(self) -> Optional[Item]:
        self.i += 1
        c = self.peek()
        if c in ("0", "1") and c != "":
            self.i += 1
            return ("bool", "true" if c == "1" else "false")
        return None

    def bare_item(self) -> Optional[Item]:
        c = self.peek()
        if c == "":
            return None
        if c == "-" or c in DIGIT:
            return self.number()
        if c == '"':
            return self.string()
        if c == "?":
            return self.boolean()
        return self.token()

    def parameters(self) -> bool:
        while self.peek() == ";":
            self.i += 1
            self.skip(" ")
            if self.key() is None:
                return False
            if self.peek() == "=":
                self.i += 1
                if self.bare_item() is None:
                    return False
        return True

    def dictionary(self) -> Optional[Dict[str, Item]]:
        out: Dict[str, Item] = {}
        self.skip(" ")
        while self.i < len(self.s):
            k = self.key()
            if k is None:
                return None
            if self.peek() == "=":
                self.i += 1
                item = self.bare_item()
                if item is None:
                    return None
            else:
                item = ("bool", "true")
            if not self.parameters():
                return None
            out[k] = item
            self.skip(" " + chr(9))
            if self.i >= len(self.s):
                return out
            if self.peek() != ",":
                return None
            self.i += 1
            self.skip(" " + chr(9))
            if self.i >= len(self.s):
                return None
        return out


def parse_dictionary(text: str) -> Optional[Dict[str, Item]]:
    """Return the members in order (a repeated key keeps its last value) or None when invalid."""
    return _Parser(text).dictionary()
