import sys
from typing import List

from .checks import findings
from .model import InputError, load_file

USAGE = "error: expected FILE..."


def main(argv: List[str]) -> int:
    if not argv or any(a == "" or a.startswith("--") for a in argv):
        print(USAGE, file=sys.stderr)
        return 2
    lines: List[str] = []
    errors = 0
    warns = 0
    for path in argv:
        try:
            found = findings(load_file(path))
        except InputError as exc:
            print("error: %s: %s" % (path, exc), file=sys.stderr)
            return 2
        for f in found:
            lines.append(f.line(path))
            errors += f.severity == "error"
            warns += f.severity == "warn"
    for line in lines:
        print(line)
    print("files: %d, errors: %d, warnings: %d" % (len(argv), errors, warns))
    return 1 if errors else 0


def main_cli() -> int:
    return main(sys.argv[1:])
