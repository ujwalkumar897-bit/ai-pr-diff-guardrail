"""Entrypoint for `python -m guardrail`."""

import sys

from guardrail.cli.main import main

if __name__ == "__main__":
    sys.exit(main())
