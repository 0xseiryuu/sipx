"""Allow ``python -m sipx`` as an alias for ``python sipx.py``."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())