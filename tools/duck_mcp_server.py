#!/usr/bin/env python3
"""Zero-dependency MCP (Model Context Protocol) stdio server for Duck Detector via ADB."""

from __future__ import annotations

import json
import math
import sys
from typing import Any, BinaryIO

from duck_adb_client import DuckAdbClient

SERVER_NAME = "duck-detector-adb"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2024-11-05"
MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MiB safety cap for framed JSON-RPC messages
MAX_HEADER_LINES = 64
MAX_LINE_BYTES = 16 * 1024 * 1024
MAX_HEADER_LINE_BYTES = 8192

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


def _validated_number(args: dict[str, Any], key: str, default: float, upper: float) -> float:
    value = args.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f"{key} must be a finite number")
    if value < 0 or value > upper:
        raise ValueError(f"{key} must be between 0 and {upper}")
    return float(value)


def _validated_int(args: dict[str, Any], key: str, default: int, minimum: int = 0) -> int:
    value = args.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{key} must be an integer")
    if value < minimum:
        raise ValueError(f"{key} must be >= {minimum}")
    return value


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
            timeout=_validated_number(args, "timeout", 90.0, 300.0),
        )
    if name == "duck_watch_events":
        return cli.events(after=_validated_int(args, "after", 0, minimum=0))
    if name == "duck_launch":
        return cli.launch(
            wait_attached=bool(args.get("wait_attached", True)),
            timeout=_validated_number(args, "timeout", 25.0, 300.0),
        )
    if name == "chunqiu_read_report":
        return cli.chunqiu_read_report(
            launch=bool(args.get("launch", False)),
            wait_sec=_validated_number(args, "wait_sec", 4.0, 30.0),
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
    if req_id is None:
        return None  # Notification; do not reply.
    raw_params = msg.get("params")
    if raw_params is None:
        params: dict[str, Any] = {}
    elif isinstance(raw_params, dict):
        params = raw_params
    else:
        return _jsonrpc_error(-32602, "params must be an object", req_id)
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
            raw_arguments = params.get("arguments")
            if raw_arguments is None:
                arguments: dict[str, Any] = {}
            elif isinstance(raw_arguments, dict):
                arguments = raw_arguments
            else:
                return _jsonrpc_error(-32602, "arguments must be an object", req_id)
            payload = dispatch_tool(params.get("name", ""), arguments, client_factory)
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


def _write_reply(stdout: BinaryIO, reply: dict[str, Any]) -> None:
    encoded = (json.dumps(reply, ensure_ascii=False) + "\n").encode("utf-8")
    stdout.write(encoded)
    stdout.flush()


def _jsonrpc_error(code: int, message: str, req_id: Any = None) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _read_exact(stdin: BinaryIO, length: int) -> bytes | None:
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = stdin.read(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _drain_frame_headers(stdin: BinaryIO, current: bytes | None = None) -> None:
    """Discard the remainder of a malformed header block through its blank line."""
    line = current
    while True:
        if line is None:
            line = stdin.readline(MAX_HEADER_LINE_BYTES + 1)
            if not line:
                return
        if not line.endswith((b"\n", b"\r")):
            while line and not line.endswith((b"\n", b"\r")):
                line = stdin.readline(MAX_HEADER_LINE_BYTES + 1)
                if not line:
                    return
        if line in (b"\r\n", b"\n"):
            return
        line = None


def _read_framed_body(stdin: BinaryIO, first_header: bytes) -> tuple[bytes | None, str | None, bool]:
    """Read a Content-Length framed payload. Returns (body, error_msg, eof)."""
    if len(first_header) > MAX_HEADER_LINE_BYTES:
        _drain_frame_headers(stdin, first_header)
        return None, "Header line exceeds maximum allowed size", False
    raw_len = first_header.split(b":", 1)[1].strip()
    try:
        length = int(raw_len)
    except ValueError:
        _drain_frame_headers(stdin, first_header)
        return None, "Invalid Content-Length header", False

    header_count = 1
    while True:
        hdr = stdin.readline(MAX_HEADER_LINE_BYTES + 1)
        if not hdr:
            return None, None, True
        if len(hdr) > MAX_HEADER_LINE_BYTES:
            _drain_frame_headers(stdin, hdr)
            return None, "Header line exceeds maximum allowed size", False
        if hdr in (b"\r\n", b"\n"):
            break
        header_count += 1
        if header_count > MAX_HEADER_LINES:
            _drain_frame_headers(stdin)
            return None, "Too many headers in MCP frame", False

    if length <= 0 or length > MAX_CONTENT_LENGTH:
        return None, f"Content-Length out of bounds: {length}", False

    body = _read_exact(stdin, length)
    if body is None:
        return None, None, True
    return body, None, False



def _reject_json_constant(value: str) -> Any:
    raise ValueError(f"Invalid JSON constant: {value}")


def serve_stream(stdin: BinaryIO, stdout: BinaryIO, client_factory=_client) -> int:
    while True:
        raw = stdin.readline(MAX_LINE_BYTES + 1)
        if not raw:
            return 0
        if len(raw) > MAX_LINE_BYTES:
            _write_reply(stdout, _jsonrpc_error(-32700, "Message line exceeds maximum allowed size"))
            while raw and not raw.endswith(b"\n"):
                raw = stdin.readline(MAX_LINE_BYTES)
            continue
        line = raw.strip()
        if not line:
            continue

        if line.lower().startswith(b"content-length:"):
            payload_bytes, frame_err, eof = _read_framed_body(stdin, line)
            if eof:
                return 0
            if frame_err is not None or payload_bytes is None:
                _write_reply(stdout, _jsonrpc_error(-32700, frame_err or "Malformed MCP frame"))
                continue
        else:
            payload_bytes = line

        try:
            msg = json.loads(payload_bytes.decode("utf-8"), parse_constant=_reject_json_constant)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            _write_reply(stdout, _jsonrpc_error(-32700, f"Parse error: {exc}"))
            continue

        if not isinstance(msg, dict):
            _write_reply(stdout, _jsonrpc_error(-32600, "Invalid Request: JSON-RPC message must be an object"))
            continue

        reply = handle_message(msg, client_factory=client_factory)
        if reply is not None:
            _write_reply(stdout, reply)


def serve_stdio() -> int:
    return serve_stream(sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    raise SystemExit(serve_stdio())
