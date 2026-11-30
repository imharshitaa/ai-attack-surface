#!/usr/bin/env python3
"""Standalone CSV-only discovery scan, preserved for continuity with the original scanner.py workflow.

Usage: python scripts/legacy_scan_cli.py [--cloud-discovery] [--cloud-logs] [--include-kubernetes] [--network-scan]

This does not touch the AIvector database — it writes findings.csv directly, exactly like the
original CLI tool. For the full platform (persisted assets/findings, risk scoring, API, UI),
use the backend + frontend instead (see README.md).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engines.discovery.legacy_scanner import main

if __name__ == "__main__":
    main()
