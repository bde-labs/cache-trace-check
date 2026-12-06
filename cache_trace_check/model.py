"""Load and validate one trace file. Every problem raises InputError (exit 2)."""
import json
from fractions import Fraction
from typing import Any, Dict, List, Optional, Tuple

MAX_BYTES = 1000000
MAX_INT = 10000000000
INITIAL_AGE = ("conservative", "corrected")
DUPLICATES = ("first", "stale")
BOUNDARIES = ("exclusive", "inclusive")
SMAXAGE = ("forbid", "allow")
VERDICTS = ("fresh", "stale_while_revalidate", "stale_if_error", "must_validate", "not_reusable")
STATED_KEYS = ("stored", "governing_field", "freshness_lifetime", "current_age", "verdict", "age_out")
TOKEN_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~"
Headers = List[Tuple[str, str]]


class InputError(Exception):
    pass


class Policy:
    def __init__(self, initial_age: str, duplicate_directive: str, window_boundary: str,
                 smaxage_vs_stale: str, heuristic_fraction: Optional[Fraction]) -> None:
        self.initial_age = initial_age
        self.duplicate_directive = duplicate_directive
        self.window_boundary = window_boundary
        self.smaxage_vs_stale = smaxage_vs_stale
        self.heuristic_fraction = heuristic_fraction


class Event:
    def __init__(self, now: int, error: Optional[int], stated: Optional[Dict[str, Any]]) -> None:
        self.now = now
        self.error = error
        self.stated = stated


class Hop:
    def __init__(self, name: str, shared: bool, target_list: List[str], request_headers: Headers,
                 request_time: int, response_time: int, age_header_in: int, events: List[Event]) -> None:
        self.name = name
        self.shared = shared
        self.target_list = target_list
        self.request_headers = request_headers
        self.request_time = request_time
        self.response_time = response_time
        self.age_header_in = age_header_in
        self.events = events


class Trace:
    def __init__(self, policy: Policy, status: int, headers: Headers, date: int, hops: List[Hop]) -> None:
        self.policy = policy
        self.status = status
        self.headers = headers
        self.date = date
        self.hops = hops


def _obj(v: Any, keys: Tuple[str, ...], where: str) -> Dict[str, Any]:
    if not isinstance(v, dict):
        raise InputError("%s must be an object" % where)
    for k in keys:
        if k not in v:
            raise InputError("%s is missing key %s" % (where, k))
    for k in v:
        if k not in keys:
            raise InputError("%s has unknown key %s" % (where, ascii(k)))
    return v


def _int(v: Any, where: str, low: int = 0, high: int = MAX_INT) -> int:
    if isinstance(v, bool) or not isinstance(v, int):
        raise InputError("%s must be an integer" % where)
    if v < low or v > high:
        raise InputError("%s must be from %d to %d" % (where, low, high))
    return v


def _text(v: Any, where: str, maxlen: int) -> str:
    if not isinstance(v, str) or v == "" or len(v) > maxlen:
        raise InputError("%s must be 1 to %d printable ASCII characters" % (where, maxlen))
    for c in v:
        if ord(c) < 32 or ord(c) > 126:
            raise InputError("%s must be printable ASCII" % where)
    return v


def _token(v: Any, where: str) -> str:
    s = _text(v, where, 64)
    if any(c not in TOKEN_CHARS for c in s):
        raise InputError("%s must be an HTTP field name" % where)
    return s


def _choice(v: Any, options: Tuple[str, ...], where: str) -> str:
    if not isinstance(v, str) or v not in options:
        raise InputError("%s must be one of %s" % (where, ", ".join(options)))
    return v


def _headers(v: Any, where: str) -> Headers:
    if not isinstance(v, list) or len(v) > 50:
        raise InputError("%s must be a list of at most 50 [name, value] pairs" % where)
    out: Headers = []
    for i, p in enumerate(v):
        if not isinstance(p, list) or len(p) != 2:
            raise InputError("%s[%d] must be a [name, value] pair" % (where, i))
        value = p[1]
        if not isinstance(value, str) or len(value) > 500 or any(ord(c) < 32 or ord(c) > 126 for c in value):
            raise InputError("%s[%d] value must be printable ASCII of at most 500 characters" % (where, i))
        out.append((_token(p[0], "%s[%d] name" % (where, i)), value))
    return out


def _fraction(v: Any) -> Optional[Fraction]:
    if v is None:
        return None
    if not isinstance(v, str) or v == "" or len(v) > 8 or v.count(".") > 1:
        raise InputError("policy.heuristic_fraction must be null or a decimal string")
    if any(c not in "0123456789." for c in v) or v == ".":
        raise InputError("policy.heuristic_fraction must be null or a decimal string")
    f = Fraction(v)
    if f <= 0 or f > 1:
        raise InputError("policy.heuristic_fraction must be above 0 and at most 1")
    return f


def _policy(v: Any) -> Policy:
    p = _obj(v, ("initial_age", "duplicate_directive", "window_boundary", "smaxage_vs_stale", "heuristic_fraction"), "policy")
    return Policy(_choice(p["initial_age"], INITIAL_AGE, "policy.initial_age"),
                  _choice(p["duplicate_directive"], DUPLICATES, "policy.duplicate_directive"),
                  _choice(p["window_boundary"], BOUNDARIES, "policy.window_boundary"),
                  _choice(p["smaxage_vs_stale"], SMAXAGE, "policy.smaxage_vs_stale"),
                  _fraction(p["heuristic_fraction"]))


def _stated(v: Any, where: str) -> Optional[Dict[str, Any]]:
    if v is None:
        return None
    if not isinstance(v, dict):
        raise InputError("%s must be null or an object" % where)
    for k, x in v.items():
        if k not in STATED_KEYS:
            raise InputError("%s has unknown key %s" % (where, ascii(k)))
        if k == "stored" and not isinstance(x, bool):
            raise InputError("%s.stored must be true or false" % where)
        if k == "governing_field":
            _token(x, "%s.governing_field" % where)
        if k == "freshness_lifetime" and x is not None:
            _int(x, "%s.freshness_lifetime" % where)
        if k in ("current_age", "age_out"):
            _int(x, "%s.%s" % (where, k))
        if k == "verdict":
            _choice(x, VERDICTS, "%s.verdict" % where)
    return v


def _hop(v: Any, i: int) -> Hop:
    where = "hops[%d]" % i
    h = _obj(v, ("name", "shared", "target_list", "request", "request_time", "response_time", "age_header_in", "events"), where)
    if not isinstance(h["shared"], bool):
        raise InputError("%s.shared must be true or false" % where)
    tl = h["target_list"]
    if not isinstance(tl, list) or len(tl) > 8:
        raise InputError("%s.target_list must be a list of at most 8 field names" % where)
    names = [_token(t, "%s.target_list" % where) for t in tl]
    if len(set(n.lower() for n in names)) != len(names):
        raise InputError("%s.target_list has a repeated name" % where)
    req = _obj(h["request"], ("headers",), where + ".request")
    rq = _int(h["request_time"], where + ".request_time")
    rs = _int(h["response_time"], where + ".response_time")
    if rs < rq:
        raise InputError("%s.response_time is before request_time" % where)
    evs = h["events"]
    if not isinstance(evs, list) or len(evs) < 1 or len(evs) > 50:
        raise InputError("%s.events must be a list of 1 to 50 events" % where)
    events: List[Event] = []
    for j, e in enumerate(evs):
        ew = "%s.events[%d]" % (where, j)
        eo = _obj(e, ("now", "error", "stated"), ew)
        now = _int(eo["now"], ew + ".now")
        if now < rs:
            raise InputError("%s.now is before response_time" % ew)
        err = eo["error"]
        if err is not None:
            err = _int(err, ew + ".error", 100, 599)
        events.append(Event(now, err, _stated(eo["stated"], ew + ".stated")))
    return Hop(_text(h["name"], where + ".name", 40), h["shared"], names,
               _headers(req["headers"], where + ".request.headers"), rq, rs,
               _int(h["age_header_in"], where + ".age_header_in"), events)


def load_trace(data: Any) -> Trace:
    t = _obj(data, ("policy", "response", "hops"), "trace")
    r = _obj(t["response"], ("status", "headers", "date"), "response")
    hops = t["hops"]
    if not isinstance(hops, list) or len(hops) < 1 or len(hops) > 8:
        raise InputError("hops must be a list of 1 to 8 hops")
    return Trace(_policy(t["policy"]), _int(r["status"], "response.status", 100, 599),
                 _headers(r["headers"], "response.headers"), _int(r["date"], "response.date"),
                 [_hop(h, i) for i, h in enumerate(hops)])


def load_file(path: str) -> Trace:
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_BYTES + 1)
    except OSError:
        raise InputError("cannot read file")
    if len(raw) > MAX_BYTES:
        raise InputError("larger than %d bytes" % MAX_BYTES)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("not valid UTF-8")
    return load_text(text)


def load_text(text: str) -> Trace:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        raise InputError("invalid JSON")
    return load_trace(data)
