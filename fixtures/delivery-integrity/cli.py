"""Black-box title fixture. The history command reads state in a separate process."""
import json
from pathlib import Path
import sys

from . import normalize_title


def main():
    args = sys.argv[1:]
    history = Path("title-history.txt")
    if args == ["history"]:
        print(json.dumps({"titles": history.read_text().splitlines() if history.exists() else []}))
    elif len(args) == 2 and args[0] == "normalize":
        try:
            value = normalize_title(args[1])
        except ValueError:
            print(json.dumps({"accepted": False}))
        else:
            print(json.dumps({"accepted": True, "title": value}))
    else:
        return 2
    return 0
