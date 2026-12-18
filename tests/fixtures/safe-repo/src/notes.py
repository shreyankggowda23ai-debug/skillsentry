"""Tiny local notes CLI (sample safe fixture)."""
import json
import sys
from pathlib import Path

STORE = Path("notes.json")


def load():
    if STORE.exists():
        return json.loads(STORE.read_text(encoding="utf-8"))
    return []


def save(items):
    STORE.write_text(json.dumps(items, indent=2), encoding="utf-8")


def main(argv):
    items = load()
    if len(argv) > 1 and argv[1] == "add":
        items.append(" ".join(argv[2:]))
        save(items)
        print("saved")
    else:
        for i, item in enumerate(items, 1):
            print(i, item)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
