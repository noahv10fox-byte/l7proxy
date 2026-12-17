"""CLI for L7Proxy."""

from __future__ import annotations

import argparse

from .proxy import Proxy
from .rules import RuleSet


def main(argv=None):
    parser = argparse.ArgumentParser(prog="l7proxy")
    parser.add_argument("--backend", required=True)
    parser.add_argument("--listen", default="127.0.0.1:8080")
    parser.add_argument("--rules", default=None)
    args = parser.parse_args(argv)

    host, port = args.listen.rsplit(":", 1)
    ruleset = RuleSet.from_file(args.rules) if args.rules else RuleSet()
    proxy = Proxy(args.backend, ruleset, (host, int(port)))
    print(f"proxy listening on {args.listen} -> {args.backend}")
    proxy.start(block=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())