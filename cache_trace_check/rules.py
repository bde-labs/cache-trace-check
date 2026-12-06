"""HTTP date parsing, header helpers and the fixed lists the checks use."""
import calendar
from datetime import datetime, timezone
from typing import List, Optional, Tuple

from .model import Headers

HEURISTIC_STATUSES = (200, 203, 204, 206, 300, 301, 308, 404, 405, 410, 414, 501)
STALE_ERRORS = (500, 502, 503, 504)
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
DAYS_LONG = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
DIGITS = "0123456789"


def header_lines(headers: Headers, name: str) -> List[str]:
    low = name.lower()
    return [v for k, v in headers if k.lower() == low]


def header_joined(headers: Headers, name: str) -> Optional[str]:
    lines = header_lines(headers, name)
    return ", ".join(lines) if lines else None


def _num(text: str, width: int) -> Optional[int]:
    if len(text) != width or any(c not in DIGITS for c in text):
        return None
    return int(text)


def _clock(text: str) -> Optional[Tuple[int, int, int]]:
    parts = text.split(":")
    if len(parts) != 3:
        return None
    h, m, s = _num(parts[0], 2), _num(parts[1], 2), _num(parts[2], 2)
    if h is None or m is None or s is None:
        return None
    return h, m, s


def _build_date(
    year: int,
    month_name: str,
    day: int,
    hms: Tuple[int, int, int],
    day_name: str,
    day_names: Tuple[str, ...],
) -> Optional[int]:
    if month_name not in MONTHS:
        return None
    try:
        moment = datetime(year, MONTHS.index(month_name) + 1, day, hms[0], hms[1], hms[2])
    except ValueError:
        return None
    if day_names[moment.weekday()] != day_name:
        return None
    return calendar.timegm(moment.timetuple())


def _resolve_two_digit_year(
    yy: int,
    month: int,
    day: int,
    hms: Tuple[int, int, int],
    reference: Optional[int],
) -> Optional[int]:
    if reference is None:
        return 1900 + yy if yy >= 70 else 2000 + yy
    try:
        ref = datetime.fromtimestamp(reference, timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None
    year = (ref.year // 100) * 100 + yy
    cutoff = (ref.year + 50, ref.month, ref.day, ref.hour, ref.minute, ref.second)
    if (year, month, day, hms[0], hms[1], hms[2]) > cutoff:
        year -= 100
    elif (year + 100, month, day, hms[0], hms[1], hms[2]) <= cutoff:
        year += 100
    return year


def parse_http_date(text: str, reference: Optional[int] = None) -> Optional[int]:
    """Parse an RFC 9110 §5.6.7 HTTP-date (IMF-fixdate, rfc850-date, or asctime-date) into Unix seconds."""
    text = text.strip(" \t")
    parts = text.split(" ")
    if len(parts) == 6 and parts[5] == "GMT" and parts[0][-1:] == "," and parts[0][:-1] in DAYS:
        day = _num(parts[1], 2)
        year = _num(parts[3], 4)
        hms = _clock(parts[4])
        if day is None or year is None or hms is None:
            return None
        return _build_date(year, parts[2], day, hms, parts[0][:-1], DAYS)
    if len(parts) == 4 and parts[3] == "GMT" and parts[0][-1:] == "," and parts[0][:-1] in DAYS_LONG:
        dmy = parts[1].split("-")
        if len(dmy) != 3 or dmy[1] not in MONTHS:
            return None
        day = _num(dmy[0], 2)
        yy = _num(dmy[2], 2)
        hms = _clock(parts[2])
        if day is None or yy is None or hms is None:
            return None
        month = MONTHS.index(dmy[1]) + 1
        year = _resolve_two_digit_year(yy, month, day, hms, reference)
        if year is None:
            return None
        return _build_date(year, dmy[1], day, hms, parts[0][:-1], DAYS_LONG)
    if len(parts) == 6 and parts[0] in DAYS and parts[2] == "":
        day = _num(parts[3], 1)
        hms = _clock(parts[4])
        year = _num(parts[5], 4)
        if day is None or year is None or hms is None:
            return None
        return _build_date(year, parts[1], day, hms, parts[0], DAYS)
    if len(parts) == 5 and parts[0] in DAYS:
        day = _num(parts[2], 2)
        hms = _clock(parts[3])
        year = _num(parts[4], 4)
        if day is None or year is None or hms is None:
            return None
        return _build_date(year, parts[1], day, hms, parts[0], DAYS)
    return None
