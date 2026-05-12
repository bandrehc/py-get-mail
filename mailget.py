#!/usr/bin/env python3
"""Entry point — kept for backward compatibility.

Run directly:   python mailget.py [args]
Or as module:   python -m mailget.cli [args]
"""
import sys
from mailget.cli import main

if __name__ == "__main__":
    sys.exit(main())
