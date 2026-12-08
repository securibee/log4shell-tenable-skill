#!/usr/bin/env python3
"""Render the Log4Shell exposure plan from a run folder.

Usage: python3 render.py <run folder> [--owners owners.csv]

Writes exposure-plan.json, report.csv, report.html, report.pdf and handoffs/ into the run
folder, offline. The last line printed is PLAN=<absolute path to exposure-plan.json>.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from exposure_kit import render  # noqa: E402
from log4shell import rules  # noqa: E402

if __name__ == "__main__":
    sys.exit(render.main(rules))
