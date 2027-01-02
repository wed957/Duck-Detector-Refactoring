#!/usr/bin/env python3
"""Offline unit tests for the Duck Detector ADB client and MCP stdio server."""

from __future__ import annotations

import io
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from duck_adb_client import DuckAdbClient, parse_bundle_output, validate_detector_id  # noqa: E402
from duck_mcp_server import MAX_CONTENT_LENGTH, dispatch_tool, handle_message, serve_stream  # noqa: E402


class FakeClient:
    def status(self):
        return {
            "attached": True,
            "anomaly_count": 1,
            "anomaly_ids": ["selinux"],
            "detectors": [
                {"id": "selinux", "ready": True, "severity": "DANGER", "anomaly": True, "headline": "SELinux hook"},
                {"id": "mount", "ready": True, "severity": "ALL_CLEAR", "anomaly": False, "headline": "Clean"},
            ],
        }

    def snapshot(self, anomalies_only: bool = False):
        data = self.status()
        for det in data["detectors"]:
            det["report"] = f"full report for {det['id']}"
        if anomalies_only:
            data["detectors"] = [d for d in data["detectors"] if d["anomaly"]]
        return data

    def report(self, detector: str = "all"):
        return f"TEXT:{detector}"

    def scan(self, detector: str = "all", wait: bool = False, timeout: float = 90.0):
        return {"status": "QUEUED", "detector": detector, "wait": wait}

    def events(self, after: int = 0):
        return {"cursor": {"newest_sequence": after + 1}, "events": []}

    def launch(self, wait_attached: bool = True, timeout: float = 25.0):
        return {"attached": wait_attached}

    def chunqiu_read_report(self, launch: bool = False, wait_sec: float = 4.0):
        return {"package": "com.chunqiunativecheck", "version_name": "4.6.6", "visible_texts": ["正常"]}


class DuckMcpTests(unittest.TestCase):
    def test_validate_detector_id(self):
        self.assertEqual("selinux", validate_detector_id("selinux"))
        with self.assertRaises(ValueError):
            validate_detector_id("../selinux")

    def test_parse_bundle_output(self):
        sample = "Result: Bundle[{status=QUEUED, request_id=3, message=Accepted, detectors=[selinux, mount]}]"
        parsed = parse_bundle_output(sample)
        self.assertEqual("QUEUED", parsed["status"])
        self.assertEqual(3, parsed["request_id"])
        self.assertEqual(["selinux", "mount"], parsed["detectors"])

    def test_mcp_initialize_and_list(self):
        init = handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            lambda _: FakeClient(),
        )
        self.assertEqual("2024-11-05", init["result"]["protocolVersion"])
        tools = handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, lambda _: FakeClient())
        names = {t["name"] for t in tools["result"]["tools"]}
        self.assertIn("duck_snapshot", names)
        self.assertIn("duck_scan", names)
        self.assertIn("chunqiu_read_report", names)

    def test_mcp_snapshot_anomalies_only(self):
        resp = handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "duck_snapshot", "arguments": {"anomalies_only": True}},
            },
            lambda _: FakeClient(),
        )
        self.assertFalse(resp["result"]["isError"])
        payload = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(["selinux"], [d["id"] for d in payload["detectors"]])

    def test_mcp_resource_read(self):
        resp = handle_message(
            {"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": "duck://anomalies"}},
            lambda _: FakeClient(),
        )
        payload = json.loads(resp["result"]["contents"][0]["text"])
        self.assertEqual(1, len(payload["detectors"]))

    def test_mcp_notification_returns_none(self):
        self.assertIsNone(handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}))

    def test_content_wakes_and_retries_on_empty_or_provider_error(self):
        client = DuckAdbClient(adb_path="adb")
        calls: list[list[str]] = []
        responses = iter(["Error while accessing provider:x", "", '{"attached":true}'])

        def fake_run(args: list[str], timeout: float = 30.0) -> str:
            calls.append(args)
            return next(responses)

        client._run = fake_run  # type: ignore[method-assign]
        self.assertEqual('{"attached":true}', client._content("read", "--uri", "content://test"))
        self.assertEqual(["shell", "input", "keyevent", "224"], calls[1])

        client2 = DuckAdbClient(adb_path="adb")
        responses2 = iter(["", "", ""])
        client2._run = lambda args, timeout=30.0: next(responses2)  # type: ignore[method-assign]
        with self.assertRaises(RuntimeError):
            client2._content("read", "--uri", "content://test")

    def test_chunqiu_handles_uiautomator_null_root_gracefully(self):
        client = DuckAdbClient(adb_path="adb")
        responses = iter([
            "versionCode=79 minSdk=26\nversionName=4.6.6",
            "",
            "ERROR: null root node returned by UiTestAutomationBridge.",
            "",
        ])
        client._run = lambda args, timeout=30.0: next(responses)  # type: ignore[method-assign]
        rep = client.chunqiu_read_report(launch=False)
        self.assertEqual("4.6.6", rep["version_name"])
        self.assertEqual("79", rep["version_code"])
        self.assertEqual([], rep["visible_texts"])
        self.assertIn("null root node", rep["uiautomator_error"])

    def test_serve_stream_framing_bounds_and_malformed_recovery(self):
        ping_bytes = json.dumps({"jsonrpc": "2.0", "id": 9, "method": "ping"}).encode("utf-8")
        stream_data = (
            b"not-json\n"
            b"[1, 2, 3]\n"
            + f"Content-Length: {MAX_CONTENT_LENGTH + 1}\r\n\r\n".encode("ascii")
            + f"Content-Length: {len(ping_bytes)}\r\n\r\n".encode("ascii")
            + ping_bytes
            + b"Content-Length: 999\r\n\r\ntruncated"
        )
        stdout = io.BytesIO()
        rc = serve_stream(io.BytesIO(stream_data), stdout, client_factory=lambda _: FakeClient())
        self.assertEqual(0, rc)
        replies = [json.loads(line) for line in stdout.getvalue().decode("utf-8").splitlines() if line.strip()]
        self.assertEqual(4, len(replies))
        self.assertEqual(-32700, replies[0]["error"]["code"])
        self.assertEqual(-32600, replies[1]["error"]["code"])
        self.assertEqual(-32700, replies[2]["error"]["code"])
        self.assertEqual(9, replies[3]["id"])
        self.assertEqual({}, replies[3]["result"])


    def test_invalid_content_length_drains_and_recovers_next_frame(self):
        ping = json.dumps({"jsonrpc": "2.0", "id": 10, "method": "ping"}).encode()
        crlf = bytes([13, 10])
        stream = b"Content-Length: nope" + crlf + b"X-Test: 1" + crlf + crlf + f"Content-Length: {len(ping)}".encode() + crlf + crlf + ping
        out = io.BytesIO()
        serve_stream(io.BytesIO(stream), out, client_factory=lambda _: FakeClient())
        replies = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual(-32700, replies[0]["error"]["code"])
        self.assertEqual(10, replies[1]["id"])

    def test_overlong_header_drains_and_recovers_next_frame(self):
        ping = json.dumps({"jsonrpc": "2.0", "id": 11, "method": "ping"}).encode()
        crlf = bytes([13, 10])
        stream = b"Content-Length: 1 " + b"x" * 9000 + crlf + crlf + f"Content-Length: {len(ping)}".encode() + crlf + crlf + ping
        out = io.BytesIO()
        serve_stream(io.BytesIO(stream), out, client_factory=lambda _: FakeClient())
        replies = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual(-32700, replies[0]["error"]["code"])
        self.assertEqual(11, replies[1]["id"])

    def test_json_nonfinite_constants_are_rejected(self):
        out = io.BytesIO()
        serve_stream(io.BytesIO(b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":NaN}}\n'), out)
        self.assertEqual(-32700, json.loads(out.getvalue())["error"]["code"])

    def test_serial_and_wait_limits(self):
        for serial in ("bad serial", "-serial"):
            with self.assertRaises(ValueError):
                DuckAdbClient(adb_path="adb", serial=serial)
        client = DuckAdbClient(adb_path="adb")
        with self.assertRaises(ValueError):
            client.chunqiu_read_report(wait_sec=31)
        with self.assertRaises(ValueError):
            client.chunqiu_read_report(wait_sec=float("nan"))
        factory = lambda _: FakeClient()
        for key, value, name in (("timeout", 301, "duck_scan"), ("timeout", float("inf"), "duck_launch"), ("wait_sec", 31, "chunqiu_read_report")):
            with self.assertRaises(ValueError):
                dispatch_tool(name, {key: value}, factory)

    def test_after_validation_and_non_dict_rpc_params_fail_closed(self):
        factory = lambda _: FakeClient()
        for bad_after in (True, False, -1, "1", 1.5):
            with self.assertRaises(ValueError):
                dispatch_tool("duck_watch_events", {"after": bad_after}, factory)
        self.assertEqual({"cursor": {"newest_sequence": 1}, "events": []}, dispatch_tool("duck_watch_events", {"after": 0}, factory))

        bad_params = handle_message({"jsonrpc": "2.0", "id": 21, "method": "tools/call", "params": ["not-a-dict"]}, factory)
        self.assertEqual(-32602, bad_params["error"]["code"])
        bad_args = handle_message(
            {"jsonrpc": "2.0", "id": 22, "method": "tools/call", "params": {"name": "duck_status", "arguments": ["bad"]}},
            factory,
        )
        self.assertEqual(-32602, bad_args["error"]["code"])

    def test_chunqiu_malformed_xml_degrades_to_uiautomator_error(self):
        client = DuckAdbClient(adb_path="adb")
        responses = iter([
            "versionCode=79 minSdk=26\nversionName=4.6.6",
            "",
            "UI hierchary dumped to: /data/local/tmp/.cq_ui_dump.xml",
            "<hierarchy><node text='unclosed'",
            "",
        ])
        client._run = lambda args, timeout=30.0: next(responses)  # type: ignore[method-assign]
        rep = client.chunqiu_read_report(launch=False)
        self.assertEqual([], rep["visible_texts"])
        self.assertIn("uiautomator_error", rep)
        self.assertTrue(rep["uiautomator_error"])

    def test_scan_wait_ignores_stale_ready_until_sequence_advances(self):
        client = DuckAdbClient(adb_path="adb")
        seq_calls = iter([
            {"cursor": {"newest_sequence": 10}, "events": []},
            {"cursor": {"newest_sequence": 10}, "events": []},
            {"cursor": {"newest_sequence": 11}, "events": [{"seq": 11}]},
        ])
        status_calls = iter([
            {"attached": True, "detectors": [{"id": "selinux", "ready": True, "updated_at": 100}]},
            {"attached": True, "detectors": [{"id": "selinux", "ready": True, "updated_at": 100}]},
            {"attached": True, "detectors": [{"id": "selinux", "ready": True, "updated_at": 200}]},
        ])
        client.events = lambda after=0: next(seq_calls)  # type: ignore[method-assign]
        client.status = lambda: next(status_calls)  # type: ignore[method-assign]
        client._content = lambda *args, **kwargs: "Result: Bundle[{status=QUEUED, request_id=9, detectors=[selinux]}]"  # type: ignore[method-assign]
        client.snapshot = lambda anomalies_only=False: {"detectors": [{"id": "selinux", "ready": True, "updated_at": 200}]}  # type: ignore[method-assign]

        snap = client.scan(detector="selinux", wait=True, timeout=5.0, poll_interval=0.01)
        self.assertEqual(200, snap["detectors"][0]["updated_at"])
        self.assertEqual(9, snap["scan_request"]["request_id"])


if __name__ == "__main__":
    unittest.main()
