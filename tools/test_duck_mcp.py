#!/usr/bin/env python3
"""Offline unit tests for the Duck Detector ADB client and MCP stdio server."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from duck_adb_client import parse_bundle_output, validate_detector_id  # noqa: E402
from duck_mcp_server import handle_message  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()
