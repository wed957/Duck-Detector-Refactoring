#!/usr/bin/env python3
"""ADB bridge client for Duck Detector diagnostics and Chunqiu Native Check."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from typing import Any

AUTHORITY = "content://com.eltavine.duckdetector.diagnostics"
DUCK_PACKAGE = "com.eltavine.duckdetector"
CHUNQIU_PACKAGE = "com.chunqiunativecheck"
VALID_ID_RE = re.compile(r"^[a-zA-Z0-9_.-]+$")


def find_adb() -> str:
    env_adb = os.environ.get("DUCK_ADB_PATH")
    if env_adb and Path(env_adb).exists():
        return env_adb
    command = shutil.which("adb")
    if command:
        return command
    sdk = Path(os.environ.get("ANDROID_HOME", Path.home() / ".android-sdk"))
    return str(sdk / "platform-tools" / ("adb.exe" if os.name == "nt" else "adb"))


def validate_detector_id(value: str) -> str:
    if not VALID_ID_RE.fullmatch(value):
        raise ValueError(f"Invalid detector id: {value!r}")
    return value


def parse_bundle_output(raw: str) -> dict[str, Any]:
    """Parse `adb shell content call` text output into a structured dictionary."""
    result: dict[str, Any] = {"raw": raw.strip()}
    match = re.search(r"Bundle\[\{(.*)\}\]", raw, flags=re.DOTALL)
    if not match:
        return result
    body = match.group(1)
    for key in ("status", "message", "request_id"):
        m = re.search(rf"(?:^|,\s*){key}=([^,\]]+)", body)
        if m:
            val = m.group(1).strip()
            result[key] = int(val) if key == "request_id" and val.isdigit() else val
    det_m = re.search(r"detectors=\[([^\]]*)\]", body)
    if det_m:
        items = [x.strip() for x in det_m.group(1).split(",") if x.strip()]
        result["detectors"] = items
    return result


class DuckAdbClient:
    def __init__(self, adb_path: str | None = None, serial: str | None = None) -> None:
        self.adb_path = adb_path or find_adb()
        selected_serial = serial if serial is not None else os.environ.get("DUCK_ADB_SERIAL")
        if selected_serial == "":
            selected_serial = None
        if selected_serial is not None:
            if not isinstance(selected_serial, str) or any(ch.isspace() for ch in selected_serial) or selected_serial.startswith("-"):
                raise ValueError("serial must not contain whitespace or start with '-'")
        self.serial = selected_serial

    def _base_cmd(self) -> list[str]:
        cmd = [self.adb_path]
        if self.serial:
            cmd += ["-s", self.serial]
        return cmd

    def _run(self, args: list[str], timeout: float = 30.0) -> str:
        proc = subprocess.run(self._base_cmd() + args, capture_output=True, timeout=timeout)
        output = proc.stdout.decode("utf-8", errors="replace").replace("\r\n", "\n")
        stderr = "\n".join(
            line for line in proc.stderr.decode("utf-8", errors="replace").splitlines()
            if not line.startswith(("* daemon not running;", "* daemon started successfully"))
        ).strip()
        if proc.returncode != 0:
            raise RuntimeError(stderr or output or f"adb failed (exit {proc.returncode})")
        return output

    def _wake_screen(self) -> None:
        try:
            self._run(["shell", "input", "keyevent", "224"], timeout=8.0)
        except RuntimeError:
            pass

    def _content(self, *args: str, timeout: float = 30.0, allow_empty: bool = False) -> str:
        last_error = ""
        for attempt in range(2):
            output = self._run(["shell", "content", *args], timeout=timeout)
            failed = output.startswith(("Error", "Exception")) or (not allow_empty and not output.strip())
            if not failed:
                return output
            last_error = output.strip() or (
                "Empty response from Duck Detector provider (device may be sleeping or app frozen)"
            )
            if attempt == 0:
                self._wake_screen()
                time.sleep(0.5)
        raise RuntimeError(last_error)

    def devices(self) -> list[dict[str, str]]:
        out = self._run(["devices", "-l"], timeout=10.0)
        items: list[dict[str, str]] = []
        for line in out.splitlines()[1:]:
            parts = line.strip().split()
            if len(parts) >= 2:
                entry = {"serial": parts[0], "state": parts[1]}
                for token in parts[2:]:
                    if ":" in token:
                        k, v = token.split(":", 1)
                        entry[k] = v
                items.append(entry)
        return items

    def status(self) -> dict[str, Any]:
        return json.loads(self._content("read", "--uri", f"{AUTHORITY}/status"))

    def snapshot(self, anomalies_only: bool = False) -> dict[str, Any]:
        data = json.loads(self._content("read", "--uri", f"{AUTHORITY}/snapshot"))
        if anomalies_only:
            data["detectors"] = [
                d for d in data.get("detectors", [])
                if d.get("anomaly") or d.get("severity") in ("WARNING", "DANGER")
            ]
        return data

    def report(self, detector: str = "all") -> str:
        det = validate_detector_id(detector)
        return self._content("read", "--uri", f"{AUTHORITY}/report/{det}")

    def events(self, after: int = 0) -> dict[str, Any]:
        if after < 0:
            raise ValueError("after must be non-negative")
        raw = self._content("read", "--uri", f"{AUTHORITY}/events?after={after}")
        records = [json.loads(line) for line in raw.splitlines() if line.strip()]
        if not records or records[0].get("type") != "cursor":
            raise RuntimeError("Missing diagnostic event cursor.")
        return {"cursor": records[0], "events": records[1:]}

    def launch(self, wait_attached: bool = True, timeout: float = 25.0) -> dict[str, Any]:
        self._run([
            "shell", "monkey", "-p", DUCK_PACKAGE,
            "-c", "android.intent.category.LAUNCHER", "1",
        ], timeout=15.0)
        if not wait_attached:
            return {"launched": True}
        deadline = time.monotonic() + timeout
        last_error = ""
        while time.monotonic() < deadline:
            try:
                st = self.status()
                if st.get("attached"):
                    return st
            except RuntimeError as exc:
                last_error = str(exc)
            time.sleep(0.6)
        raise RuntimeError(f"Duck Detector did not attach within {timeout}s. {last_error}".strip())

    def scan(
        self,
        detector: str = "all",
        wait: bool = False,
        timeout: float = 90.0,
        poll_interval: float = 0.7,
    ) -> dict[str, Any]:
        det = validate_detector_id(detector)
        initial_seq: int | None = None
        initial_stamps: dict[str, Any] = {}
        if wait:
            try:
                ev = self.events(after=0)
                seq = (ev.get("cursor") or {}).get("newest_sequence")
                if isinstance(seq, int) and not isinstance(seq, bool):
                    initial_seq = seq
            except RuntimeError:
                pass
            try:
                pre_st = self.status()
                for d in pre_st.get("detectors", []):
                    did = d.get("id")
                    if did:
                        initial_stamps[did] = (
                            d.get("updated_at")
                            or d.get("timestamp")
                            or d.get("last_updated_ms")
                            or d.get("seq")
                            or d.get("sequence")
                        )
            except RuntimeError:
                pass
        raw = self._content("call", "--uri", AUTHORITY, "--method", "scan", "--arg", det)
        parsed = parse_bundle_output(raw)
        if not wait or parsed.get("status") != "QUEUED":
            return parsed
        deadline = time.monotonic() + timeout
        target_ids = set(parsed.get("detectors") or [])
        saw_progress = False
        while time.monotonic() < deadline:
            st = self.status()
            detectors = st.get("detectors", [])
            relevant = [d for d in detectors if not target_ids or d.get("id") in target_ids]
            if not relevant:
                time.sleep(max(0.3, poll_interval))
                continue
            if any(not d.get("ready") for d in relevant):
                saw_progress = True
            if not saw_progress and initial_seq is not None:
                try:
                    ev_now = self.events(after=initial_seq)
                    cur_seq = (ev_now.get("cursor") or {}).get("newest_sequence")
                    if (
                        isinstance(cur_seq, int)
                        and not isinstance(cur_seq, bool)
                        and cur_seq > initial_seq
                    ) or ev_now.get("events"):
                        saw_progress = True
                except RuntimeError:
                    pass
            if not saw_progress and initial_stamps:
                for d in relevant:
                    did = d.get("id")
                    if did in initial_stamps:
                        cur_stamp = (
                            d.get("updated_at")
                            or d.get("timestamp")
                            or d.get("last_updated_ms")
                            or d.get("seq")
                            or d.get("sequence")
                        )
                        if cur_stamp is not None and cur_stamp != initial_stamps[did]:
                            saw_progress = True
                            break
            if all(d.get("ready") for d in relevant) and (
                saw_progress or (initial_seq is None and not initial_stamps)
            ):
                snap = self.snapshot()
                snap["scan_request"] = parsed
                return snap
            time.sleep(max(0.3, poll_interval))
        raise RuntimeError(f"Timed out waiting for scan ({det}) after {timeout}s.")

    def chunqiu_read_report(self, launch: bool = False, wait_sec: float = 4.0) -> dict[str, Any]:
        """Inspect Chunqiu Native Check version and visible UI check items via ADB."""
        if isinstance(wait_sec, bool) or not isinstance(wait_sec, (int, float)) or not math.isfinite(wait_sec) or wait_sec < 0 or wait_sec > 30:
            raise ValueError("wait_sec must be a finite number between 0 and 30")
        ver_raw = self._run(["shell", "dumpsys", "package", CHUNQIU_PACKAGE], timeout=15.0)
        version_name = ""
        version_code = ""
        for line in ver_raw.splitlines():
            s = line.strip()
            if s.startswith("versionName="):
                version_name = s.split("=", 1)[1]
            elif s.startswith("versionCode="):
                version_code = s.split()[0].split("=", 1)[1]
        self._wake_screen()
        if launch:
            self._run([
                "shell", "monkey", "-p", CHUNQIU_PACKAGE,
                "-c", "android.intent.category.LAUNCHER", "1",
            ], timeout=15.0)
            remaining = max(0.5, float(wait_sec))
            while remaining > 0:
                step = min(0.25, remaining)
                time.sleep(step)
                remaining -= step
        dump_path = "/data/local/tmp/.cq_ui_dump.xml"
        texts: list[str] = []
        uiautomator_error = ""
        try:
            dump_out = self._run(["shell", "uiautomator", "dump", dump_path], timeout=20.0)
            if "ERROR:" in dump_out:
                uiautomator_error = dump_out.strip()
            else:
                xml_text = self._run(["shell", "cat", dump_path], timeout=15.0)
                seen: set[str] = set()
                if xml_text.strip().startswith("<"):
                    root = ET.fromstring(xml_text)
                    for node in root.iter("node"):
                        for attr in ("text", "content-desc"):
                            val = (node.attrib.get(attr) or "").strip()
                            if val and val not in seen:
                                seen.add(val)
                                texts.append(val)
        except (RuntimeError, ET.ParseError) as exc:
            uiautomator_error = str(exc).strip()
        finally:
            try:
                self._run(["shell", "rm", "-f", dump_path], timeout=10.0)
            except RuntimeError:
                pass
        result: dict[str, Any] = {
            "package": CHUNQIU_PACKAGE,
            "version_name": version_name,
            "version_code": version_code,
            "visible_texts": texts,
        }
        if uiautomator_error:
            result["uiautomator_error"] = uiautomator_error
        return result
