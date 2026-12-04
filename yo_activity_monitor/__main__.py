"""Allow running via `python3 -m yo_activity_monitor`."""

import sys

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
