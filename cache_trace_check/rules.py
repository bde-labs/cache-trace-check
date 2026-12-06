"""HTTP date parsing, header helpers and the fixed lists the checks use."""
import calendar
from datetime import datetime
from typing import List, Optional

from .model import Headers

HEURISTIC_STATUSES = (200, 203, 204, 206, 300, 301, 308, 404, 405, 410, 414, 501)
STALE_ERRORS = (500, 502, 503, 504)
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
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


def parse_http_date(text: str) -> Optional[int]:
    """Parse an IMF-fixdate such as 'Sun, 06 Nov 1994 08:49:37 GMT' into Unix seconds, else None."""
    parts = text.split(" ")
    if len(parts) != 6 or parts[5] != "GMT" or parts[0][-1:] != "," or parts[0][:-1] not in DAYS:
        return None
    day = _num(parts[1], 2)
    year = _num(parts[3], 4)
    clock = parts[4].split(":")
    if day is None or year is None or parts[2] not in MONTHS or len(clock) != 3:
        return None
    hms: List[Optional[int]] = [_num(c, 2) for c in clock]
    if hms[0] is None or hms[1] is None or hms[2] is None:
        return None
    try:
        moment = datetime(year, MONTHS.index(parts[2]) + 1, day, hms[0], hms[1], hms[2])
    except ValueError:
        return None
    if DAYS[moment.weekday()] != parts[0][:-1]:
        return None
    return calendar.timegm(moment.timetuple())
