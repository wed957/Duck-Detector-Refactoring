#!/usr/bin/env python3
"""Inspect an opt-in Duck diagnostic build over an already authorized ADB connection."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time

from duck_adb_client import DuckAdbClient, find_adb, validate_detector_id


def detector_id(value: str) -> str:
    try:
        return validate_detector_id(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Use a detector ID from status, or all.") from exc


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default=find_adb())
    parser.add_argument("--serial")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status", help="List detector IDs and current state as JSON.")
    snap = sub.add_parser("snapshot", help="Read full structured JSON snapshot with reports.")
    snap.add_argument("--anomalies-only", action="store_true")
    sub.add_parser("launch", help="Launch Duck Detector and wait for provider attachment.")
    scan = sub.add_parser("scan", help="Queue a rescan in the active app session.")
    scan.add_argument("detector", nargs="?", default="all", type=detector_id)
    scan.add_argument("--wait", action="store_true", help="Wait for scan completion.")
    scan.add_argument("--timeout", type=float, default=90.0)
    report = sub.add_parser("report", help="Read the complete latest detector report.")
    report.add_argument("detector", nargs="?", default="all", type=detector_id)
    report.add_argument("--output", type=Path)
    watch = sub.add_parser("watch", help="Follow scan events without instrumenting syscall loops.")
    watch.add_argument("--detector", type=detector_id)
    watch.add_argument("--details", action="store_true")
    watch.add_argument("--json", action="store_true")
    watch.add_argument("--interval", type=float, default=0.5)
    watch.add_argument("--duration", type=float, default=0, help="Seconds; zero follows until Ctrl+C.")
    args = parser.parse_args()
    client = DuckAdbClient(adb_path=args.adb, serial=args.serial)

    if args.command == "status":
        print(json.dumps(client.status(), ensure_ascii=False, indent=2))
    elif args.command == "snapshot":
        print(json.dumps(client.snapshot(anomalies_only=args.anomalies_only), ensure_ascii=False, indent=2))
    elif args.command == "launch":
        print(json.dumps(client.launch(), ensure_ascii=False, indent=2))
    elif args.command == "scan":
        result = client.scan(args.detector, wait=args.wait, timeout=args.timeout)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if not args.wait and result.get("status") != "QUEUED":
            return 2
    elif args.command == "report":
        text = client.report(args.detector)
        if args.output:
            args.output.write_text(text, encoding="utf-8")
            print(str(args.output.resolve()))
        else:
            print(text, end="")
    else:
        if args.interval < 0.25 or args.duration < 0:
            parser.error("interval must be at least 0.25 seconds; duration cannot be negative.")
        after = 0
        instance = None
        started = time.monotonic()
        while args.duration == 0 or time.monotonic() - started < args.duration:
            batch = client.events(after=after)
            cursor = batch["cursor"]
            if cursor.get("gap"):
                print("Event history gap: older events were evicted; report retains full latest results.", file=sys.stderr)
            if instance is not None and instance != cursor.get("instance"):
                print("App process restarted; following its new event sequence.", file=sys.stderr)
            instance = cursor.get("instance")
            for event in batch["events"]:
                if args.detector and event.get("id") != args.detector:
                    continue
                if args.json:
                    print(json.dumps({"instance": instance, **event}, ensure_ascii=False), flush=True)
                else:
                    print(
                        f"#{event['sequence']} {event.get('id', 'app')} {event['type']} "
                        f"{event.get('severity', '')} {event.get('elapsed_ms', '-')} ms",
                        flush=True,
                    )
                    if args.details and event.get("report"):
                        print(event["report"], flush=True)
                        if event.get("report_truncated"):
                            print(f"Preview truncated; use report {event['id']} for the full result.", flush=True)
            after = int(cursor["newest_sequence"])
            if args.duration and time.monotonic() - started >= args.duration:
                break
            time.sleep(args.interval)
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(0)
    except (OSError, RuntimeError, ValueError) as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1)
