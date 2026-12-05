#!/usr/bin/env python3
"""SIPX entry point.

Run ``python sipx.py`` for the interactive console, or ``python sipx.py --help``.
Authorized lab use only.
"""

import sys

from sipx.cli import main

if __name__ == "__main__":
    sys.exit(main())
