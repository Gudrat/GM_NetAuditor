#!/usr/bin/env python3
"""NetAuditor entry point.

Usage:
    python3 run.py [--port 8080] [--db data/netauditor.sqlite]
"""

import argparse
import os

from app import db, server


def main():
    ap = argparse.ArgumentParser(description="NetAuditor — home-network auditor")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--db", default=os.path.join("data", "netauditor.sqlite"))
    args = ap.parse_args()

    db.init_db(args.db)
    server.serve(args.host, args.port)


if __name__ == "__main__":
    main()
