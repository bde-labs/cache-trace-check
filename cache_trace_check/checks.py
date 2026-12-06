"""The four checks. analyze() is pure; findings() compares it with what each hop says it did."""
from typing import Any, Dict, List, Optional, Tuple

from . import cc, sf
from .model import Event, Hop, Trace
from .rules import HEURISTIC_STATUSES, STALE_ERRORS, header_joined, header_lines, parse_http_date

AGE_CAP = 2147483648
CHECKS = ("target-list", "freshness-lifetime", "current-age", "store-and-serve")


class Finding:
    def __init__(self, hop: str, now: int, check: str, severity: str, message: str) -> None:
        self.hop = hop
        self.now = now
        self.check = check
        self.severity = severity
        self.message = message

    def line(self, file: str) -> str:
        return "%s: %s@%d %s %s: %s" % (file, self.hop, self.now, self.check, self.severity, self.message)


class Source:
    def __init__(self, field: str, directives: List[cc.Directive], fallback: bool) -> None:
        self.field = field
        self.directives = directives
        self.fallback = fallback


class Analysis:
    def __init__(self) -> None:
        self.field = ""
        self.lifetime: Optional[int] = None
        self.explicit = False
        self.initial_age = 0
        self.current_age = 0
        self.shortcut_age_only = 0
        self.shortcut_apparent = 0
        self.stored = True
        self.verdict = "fresh"
        self.notes: List[Tuple[str, str, str]] = []  # (check, severity, message)

    def note(self, check: str, severity: str, message: str) -> None:
        self.notes.append((check, severity, message))


def select_source(trace: Trace, hop: Hop, out: Analysis) -> Source:
    """RFC 9213 2.2: the first valid, non-empty targeted field on the hop's list, else Cache-Control."""
    for name in hop.target_list:
        text = header_joined(trace.headers, name)
        if text is None:
            continue
        members = sf.parse_dictionary(text)
        if members is None:
            out.note("target-list", "info", "%s is not a valid Structured Field Dictionary, so it is skipped" % name)
            continue
        if not members:
            out.note("target-list", "info", "%s is empty, so it is skipped" % name)
            continue
        return Source(name, cc.from_dictionary(members), False)
    text = header_joined(trace.headers, "Cache-Control")
    return Source("Cache-Control", cc.parse_cache_control(text) if text is not None else [], True)


def has(src: Source, name: str) -> bool:
    return any(d.name == name and not (d.kind == "bool" and d.text == "false") for d in src.directives)


def has_unqualified(src: Source, name: str) -> bool:
    return any(d.name == name and not d.qualified() for d in src.directives)


def delta(src: Source, name: str, trace: Trace, out: Analysis, check: str) -> Tuple[str, int]:
    """Return (state, seconds): absent, ok, or bad (a bad or duplicate value counts as 0)."""
    found = [d for d in src.directives if d.name == name]
    if not found:
        return "absent", 0
    if len(found) > 1 and trace.policy.duplicate_directive == "stale":
        out.note(check, "warn", "%s appears %d times; policy duplicate_directive is stale, so it counts as 0" % (name, len(found)))
        return "bad", 0
    value, problem = cc.delta_seconds(found[0])
    if value is None:
        out.note(check, "warn", "%s is invalid (%s); it counts as 0" % (name, problem))
        return "bad", 0
    return "ok", value


def freshness(trace: Trace, hop: Hop, src: Source, out: Analysis) -> None:
    names = (["s-maxage"] if hop.shared else []) + ["max-age"]
    for name in names:
        state, value = delta(src, name, trace, out, "freshness-lifetime")
        if state != "absent":
            out.lifetime, out.explicit = value, True
            return
    if src.fallback:
        lines = header_lines(trace.headers, "Expires")
        if lines:
            out.explicit = True
            if len(lines) > 1 and trace.policy.duplicate_directive == "stale":
                out.note("freshness-lifetime", "warn", "Expires appears %d times; policy duplicate_directive is stale, so it counts as 0" % len(lines))
                out.lifetime = 0
                return
            when = parse_http_date(lines[0], reference=trace.date)
            out.lifetime = 0 if when is None else max(0, when - trace.date)
            return
    frac = trace.policy.heuristic_fraction
    if frac is None:
        out.lifetime = None
        out.note("freshness-lifetime", "info", "heuristic: no explicit expiration, so freshness is not computed (declare policy.heuristic_fraction)")
        return
    text = header_joined(trace.headers, "Last-Modified")
    modified = parse_http_date(text, reference=trace.date) if text is not None else None
    if trace.status not in HEURISTIC_STATUSES or modified is None or modified > trace.date:
        out.lifetime = 0
        out.note("freshness-lifetime", "info", "heuristic: status %d with no usable Last-Modified allows no heuristic, so freshness is 0" % trace.status)
        return
    out.lifetime = int(frac * (trace.date - modified))
    out.note("freshness-lifetime", "info", "heuristic: %s of the %d seconds since Last-Modified" % (str(float(frac)), trace.date - modified))


def age(trace: Trace, hop: Hop, ev: Event, out: Analysis) -> None:
    apparent = max(0, hop.response_time - trace.date)
    corrected = hop.age_header_in + (hop.response_time - hop.request_time)
    out.initial_age = max(apparent, corrected) if trace.policy.initial_age == "conservative" else corrected
    run = ev.now - hop.response_time
    out.current_age = min(out.initial_age + run, AGE_CAP)
    out.shortcut_age_only = min(hop.age_header_in + run, AGE_CAP)
    out.shortcut_apparent = min(ev.now - trace.date, AGE_CAP) if ev.now >= trace.date else 0


def store_and_serve(trace: Trace, hop: Hop, ev: Event, src: Source, out: Analysis) -> None:
    out.stored = trace.status >= 200 and (
        trace.status in HEURISTIC_STATUSES
        or out.explicit
        or has_unqualified(src, "public")
        or (not hop.shared and has(src, "private"))
    )
    if has(src, "no-store"):
        out.stored = False
    if hop.shared and has_unqualified(src, "private"):
        out.stored = False
    if hop.shared and header_lines(hop.request_headers, "Authorization"):
        if not (has_unqualified(src, "public") or has(src, "s-maxage") or has(src, "must-revalidate")):
            out.stored = False
    if not out.stored:
        out.verdict = "not_reusable"
        return
    if hop.shared and has(src, "s-maxage") and has(src, "stale-while-revalidate"):
        out.note("store-and-serve", "warn", "s-maxage and stale-while-revalidate both apply to this shared hop; caches differ on the result")
    vary = header_joined(trace.headers, "Vary")
    if vary is not None and "*" in [v.strip() for v in vary.split(",")]:
        out.verdict = "not_reusable"
        return
    if has_unqualified(src, "no-cache"):
        out.verdict = "must_validate"
        return
    life = out.lifetime or 0
    if life > out.current_age:
        out.verdict = "fresh"
        return
    stale_by = out.current_age - life
    forbidden = has(src, "must-revalidate")
    if hop.shared and (has(src, "proxy-revalidate") or (has(src, "s-maxage") and trace.policy.smaxage_vs_stale == "forbid")):
        forbidden = True
    out.verdict = "must_validate"
    if forbidden:
        return
    inclusive = trace.policy.window_boundary == "inclusive"
    sie_state, sie = delta(src, "stale-if-error", trace, out, "store-and-serve")
    swr_state, swr = delta(src, "stale-while-revalidate", trace, out, "store-and-serve")
    if ev.error in STALE_ERRORS and sie_state == "ok" and (stale_by < sie or (inclusive and stale_by == sie)):
        out.verdict = "stale_if_error"
    elif swr_state == "ok" and (stale_by < swr or (inclusive and stale_by == swr)):
        out.verdict = "stale_while_revalidate"


def analyze(trace: Trace, hop: Hop, ev: Event) -> Analysis:
    out = Analysis()
    src = select_source(trace, hop, out)
    out.field = src.field
    freshness(trace, hop, src, out)
    age(trace, hop, ev, out)
    store_and_serve(trace, hop, ev, src, out)
    if header_lines(trace.headers, "Warning"):
        out.note("store-and-serve", "info", "obsolete (RFC 9111 5.5): a Warning header is present; it is neither required nor checked")
    return out


def _cmp(out: List[Finding], hop: Hop, ev: Event, check: str, key: str, label: str, expected: Any, detail: str) -> None:
    stated = ev.stated
    if stated is None or key not in stated:
        return
    got = stated[key]
    if key == "governing_field" and isinstance(got, str) and isinstance(expected, str):
        ok = got.lower() == expected.lower()
    else:
        ok = got == expected and type(got) is type(expected)
    if not ok:
        out.append(Finding(hop.name, ev.now, check, "error", "stated %s %s, expected %s (%s)" % (label, _show(got), _show(expected), detail)))


def _show(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def findings(trace: Trace) -> List[Finding]:
    result: List[Finding] = []
    for hop in trace.hops:
        for ev in hop.events:
            a = analyze(trace, hop, ev)
            for check, sev, msg in a.notes:
                result.append(Finding(hop.name, ev.now, check, sev, msg))
            _cmp(result, hop, ev, "target-list", "governing_field", "governing_field", a.field, "first valid non-empty field on the hop's list, else Cache-Control")
            life = "null" if a.lifetime is None else str(a.lifetime)
            _cmp(result, hop, ev, "freshness-lifetime", "freshness_lifetime", "freshness_lifetime", a.lifetime, "from %s" % a.field)
            detail = "initial %d, %d seconds after response_time" % (a.initial_age, ev.now - hop.response_time)
            _cmp(result, hop, ev, "current-age", "current_age", "current_age", a.current_age, detail)
            _cmp(result, hop, ev, "current-age", "age_out", "age_out", a.current_age, detail)
            if ev.stated is not None:
                for key in ("current_age", "age_out"):
                    if key in ev.stated and ev.stated[key] != a.current_age:
                        if ev.stated[key] == a.shortcut_age_only:
                            result.append(Finding(hop.name, ev.now, "current-age", "info", "stated %s %d equals the Age-header-only shortcut" % (key, a.shortcut_age_only)))
                        if ev.stated[key] == a.shortcut_apparent:
                            result.append(Finding(hop.name, ev.now, "current-age", "info", "stated %s %d equals the apparent-age-only shortcut" % (key, a.shortcut_apparent)))
            _cmp(result, hop, ev, "store-and-serve", "stored", "stored", a.stored, "status eligibility, no-store, private or Authorization rules")
            _cmp(result, hop, ev, "store-and-serve", "verdict", "verdict", a.verdict, "lifetime %s, current_age %d" % (life, a.current_age))
    return result
