"""Allow ``python -m scpipe``."""
import sys

from .cli import main

sys.exit(main())
