"""Run the CLI with ``python -m us_proxy`` on any platform.

This is the Windows-friendly entry point; the ``us-proxy`` script stays the
POSIX one.
"""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())