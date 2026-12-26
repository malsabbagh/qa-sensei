"""Minimal candidate CLI exposing policy metadata without self-grading."""
import argparse
import json
import sys

from . import policy


def main(argv=None):
    parser = argparse.ArgumentParser(prog="checkout-r6")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("policy")
    args = parser.parse_args(argv)
    if args.cmd == "policy":
        sys.stdout.write(
            json.dumps(
                {
                    "operation": "checkout.read",
                    "dependency": "inventory.read",
                    "gateway_max_attempts": policy.GATEWAY_MAX_ATTEMPTS,
                    "service_max_attempts": policy.SERVICE_MAX_ATTEMPTS,
                    "client_max_attempts": policy.CLIENT_MAX_ATTEMPTS,
                    "instrumentation_enabled": bool(policy.INSTRUMENTATION_ENABLED),
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        )
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
