#!/usr/bin/env python3
"""Zero-dependency MCP (Model Context Protocol) stdio server for Duck Detector via ADB."""

from __future__ import annotations

import json
import sys
from typing import Any

from duck_adb_client import DuckAdbClient

SERVER_NAME = "duck-detector-adb"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "duck_status",
        "description": "Read real-time Duck Detector session status, app version, anomaly count, and all detector headlines over ADB.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "serial": {"type": "string", "description": "Optional ADB device serial."},
            },
        },
    },
    {
        "name": "duck_snapshot",
        "description": "Read real-time structured JSON snapshot including full un-truncated reports for all detectors (or anomalies only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "serial": {"type": "string", "description": "Optional ADB device serial."},
                "anomalies_only": {
                    "type": "boolean",
                    "description": "If true, return only detectors with WARNING/DANGER anomalies.",
                    "default": False,
                },
            },
        },
    },
    {
        "name": "duck_report",
        "description": "Read the full plain-text diagnostic report for one detector ID or 'all'.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "detector": {"type": "string", "default": "all", "description": "Detector ID or 'all'."},
                "serial": {"type": "string", "description": "Optional ADB device serial."},
            },
        },
    },
    {
        "name": "duck_scan",
        "description": "Trigger a real-time rescan of one detector or 'all' in the active Duck Detector session. Set wait=true to block until complete and return the fresh snapshot.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "detector": {"type": "string", "default": "all", "description": "Detector ID or 'all'."},
                "wait": {"type": "boolean", "default": True, "description": "Wait for scan completion and return snapshot."},
                "timeout": {"type": "number", "default": 90, "description": "Max seconds to wait."},
                "serial": {"type": "string", "description": "Optional ADB device serial."},
            },
        },
    },
    {
        "name": "duck_watch_events",
        "description": "Read incremental real-time scan lifecycle events (cursor + NDJSON records) after a sequence number.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "after": {"type": "integer", "default": 0, "description": "Sequence cursor to read after."},
                "serial": {"type": "string", "description": "Optional ADB device serial."},
            },
        },
    },
    {
        "name": "duck_launch",
        "description": "Launch Duck Detector on the connected phone via ADB and wait until the diagnostic provider attaches.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "wait_attached": {"type": "boolean", "default": True},
                "timeout": {"type": "number", "default": 25},
                "serial": {"type": "string", "description": "Optional ADB device serial."},
            },
        },
    },
    {
        "name": "chunqiu_read_report",
        "description": "Read installed version and visible UI check items from Chunqiu Native Check (com.chunqiunativecheck) via ADB.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "launch": {"type": "boolean", "default": False, "description": "Bring Chunqiu Native Check to foreground first."},
                "wait_sec": {"type": "number", "default": 4.0, "description": "Seconds to wait after launch before dumping UI."},
                "serial": {"type": "string", "description": "Optional ADB device serial."},
            },
        },
    },
]

RESOURCES: list[dict[str, Any]] = [
    {
        "uri": "duck://status",
        "name": "Duck Detector Live Status",
        "mimeType": "application/json",
        "description": "Current Duck Detector attachment state, version, and detector headlines.",
    },
    {
        "uri": "duck://snapshot",
        "name": "Duck Detector Full Snapshot",
        "mimeType": "application/json",
        "description": "Complete structured snapshot with all detector reports.",
    },
    {
        "uri": "duck://anomalies",
        "name": "Duck Detector Active Anomalies",
        "mimeType": "application/json",
        "description": "Filtered structured snapshot containing only WARNING/DANGER findings.",
    },
]


def _client(args: dict[str, Any]) -> DuckAdbClient:
    return DuckAdbClient(serial=args.get("serial"))


def dispatch_tool(name: str, args: dict[str, Any], client_factory=_client) -> Any:
    cli = client_factory(args)
    if name == "duck_status":
        return cli.status()
    if name == "duck_snapshot":
        return cli.snapshot(anomalies_only=bool(args.get("anomalies_only", False)))
    if name == "duck_report":
        return cli.report(detector=str(args.get("detector", "all")))
    if name == "duck_scan":
        return cli.scan(
            detector=str(args.get("detector", "all")),
            wait=bool(args.get("wait", True)),
            timeout=float(args.get("timeout", 90.0)),
        )
    if name == "duck_watch_events":
        return cli.events(after=int(args.get("after", 0)))
    if name == "duck_launch":
        return cli.launch(
            wait_attached=bool(args.get("wait_attached", True)),
            timeout=float(args.get("timeout", 25.0)),
        )
    if name == "chunqiu_read_report":
        return cli.chunqiu_read_report(
            launch=bool(args.get("launch", False)),
            wait_sec=float(args.get("wait_sec", 4.0)),
        )
    raise ValueError(f"Unknown tool: {name}")


def dispatch_resource(uri: str, client_factory=_client) -> str:
    cli = client_factory({})
    if uri == "duck://status":
        return json.dumps(cli.status(), ensure_ascii=False, indent=2)
    if uri == "duck://snapshot":
        return json.dumps(cli.snapshot(anomalies_only=False), ensure_ascii=False, indent=2)
    if uri == "duck://anomalies":
        return json.dumps(cli.snapshot(anomalies_only=True), ensure_ascii=False, indent=2)
    raise ValueError(f"Unknown resource URI: {uri}")


def handle_message(msg: dict[str, Any], client_factory=_client) -> dict[str, Any] | None:
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}
    if req_id is None:
        return None  # Notification; do not reply.
    try:
        if method == "initialize":
            client_proto = params.get("protocolVersion") or PROTOCOL_VERSION
            result = {
                "protocolVersion": client_proto,
                "capabilities": {"tools": {"listChanged": False}, "resources": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            payload = dispatch_tool(params.get("name", ""), params.get("arguments") or {}, client_factory)
            text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False, indent=2)
            result = {"content": [{"type": "text", "text": text}], "isError": False}
        elif method == "resources/list":
            result = {"resources": RESOURCES}
        elif method == "resources/read":
            uri = str(params.get("uri", ""))
            text = dispatch_resource(uri, client_factory)
            result = {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]}
        else:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
        return {"jsonrpc": "2.0", "id": req_id, "result": result}
    except Exception as exc:
        if method == "tools/call":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": f"Error: {exc}"}], "isError": True},
            }
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}


def serve_stdio() -> int:
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    while True:
        raw = stdin.readline()
        if not raw:
            return 0
        line = raw.strip()
        if not line:
            continue
        if line.lower().startswith(b"content-length:"):
            length = int(line.split(b":", 1)[1].strip())
            while True:
                hdr = stdin.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stdin.read(length)
            msg = json.loads(body.decode("utf-8"))
        else:
            msg = json.loads(line.decode("utf-8"))
        reply = handle_message(msg)
        if reply is not None:
            encoded = (json.dumps(reply, ensure_ascii=False) + "\n").encode("utf-8")
            stdout.write(encoded)
            stdout.flush()


if __name__ == "__main__":
    raise SystemExit(serve_stdio())
