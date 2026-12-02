"""Command line interface: scan, serve and collect-aws."""

from __future__ import annotations

import argparse
import json
import logging
import os
import secrets
import sys
from pathlib import Path

from . import detection, engine, inventory
from .models import Severity


def _print_report(report: dict, show_commands: bool) -> None:
    summary = report["summary"]
    print(f"\nCloudSentinel report for account {report['account_id']}")
    print(f"Posture score {summary['posture_score']}/100  |  {summary['resources']} resources  |  "
          f"{summary['findings']} findings  |  {summary['attack_paths']} attack paths  |  "
          f"{summary['alerts']} alerts")

    print("\nATTACK PATHS")
    for path in report["attack_paths"]:
        chain = " -> ".join([path["steps"][0]["from"]] + [s["to"] for s in path["steps"]])
        print(f"  [{path['severity']}] {chain}")
    if summary["paths_truncated"]:
        print("  (list truncated)")

    print("\nFINDINGS (highest risk first)")
    for item in report["findings"]:
        print(f"  {item['score']:>3}  {item['severity']:<8} {item['rule_id']:<11} "
              f"{item['resource_name']}: {item['title']}")

    print("\nFIX FIRST")
    for plan in report["remediations"][:5]:
        print(f"  breaks {plan['paths_broken']} path(s): {plan['summary']} on {plan['resource']}")
        if show_commands:
            for command in plan["commands"]:
                print(f"      {command}")

    if report["alerts"]:
        print("\nALERTS")
        for alert in report["alerts"]:
            flag = "  [actor is on an attack path]" if alert["on_attack_path"] else ""
            print(f"  {alert['severity']:<8} {alert['time']}  {alert['title']}{flag}")

    if report["coverage_gaps"]:
        print(f"\n{summary['coverage_gaps']} check(s) could not be evaluated (missing data).")
    if report["collection_errors"]:
        print(f"{len(report['collection_errors'])} collection error(s): results are incomplete.")


def _scan(args) -> int:
    snapshot = inventory.load_file(args.snapshot)
    events = detection.load_events(args.events) if args.events else []
    report = engine.analyze(snapshot, events)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_report(report, args.commands)

    if args.fail_on:
        threshold = Severity.parse(args.fail_on)
        blocking = [f for f in report["findings"] if Severity.parse(f["severity"]) >= threshold]
        if blocking:
            print(f"\nGate failed: {len(blocking)} finding(s) at {args.fail_on} or above.",
                  file=sys.stderr)
            return 2
    return 0


def _serve(args) -> int:
    from .api import Service, create_server

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    token = args.token or os.environ.get("CLOUDSENTINEL_TOKEN") or secrets.token_urlsafe(24)
    service = Service(args.snapshot, args.events, args.db)
    server = create_server(service, token, args.host, args.port)
    # The token travels in the URL fragment, which browsers never send to the server.
    print(f"Dashboard: http://127.0.0.1:{server.server_address[1]}/#token={token}", flush=True)
    if args.host not in ("127.0.0.1", "localhost"):
        print("Warning: listening beyond loopback without TLS.", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _collect(args) -> int:
    from .collectors.aws import collect

    snapshot, errors = collect(profile=args.profile, region=args.region)
    Path(args.out).write_text(json.dumps(snapshot, indent=2, default=str), encoding="utf-8")
    print(f"Wrote {len(snapshot['resources'])} resources to {args.out}")
    for error in errors:
        print(f"  not collected: {error}", file=sys.stderr)
    return 0


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="cloudsentinel", description=__doc__)
    commands = root.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="analyse a snapshot and print a report")
    scan.add_argument("--snapshot", default="samples/environment.json")
    scan.add_argument("--events", help="CloudTrail-style JSON lines file")
    scan.add_argument("--json", action="store_true", help="machine readable output")
    scan.add_argument("--commands", action="store_true", help="show remediation commands")
    scan.add_argument("--fail-on", choices=["low", "medium", "high", "critical"],
                      help="exit 2 if findings at this severity exist (for CI)")
    scan.set_defaults(run=_scan)

    serve = commands.add_parser("serve", help="run the dashboard and API")
    serve.add_argument("--snapshot", default="samples/environment.json")
    serve.add_argument("--events", default="samples/events.jsonl")
    serve.add_argument("--db", default="cloudsentinel.db")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--token", help="API token (random if omitted)")
    serve.set_defaults(run=_serve)

    gather = commands.add_parser("collect-aws", help="snapshot a real AWS account (read-only)")
    gather.add_argument("--profile")
    gather.add_argument("--region", default="us-east-1")
    gather.add_argument("--out", default="snapshot.json")
    gather.set_defaults(run=_collect)
    return root


def main(argv: list | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return args.run(args)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
