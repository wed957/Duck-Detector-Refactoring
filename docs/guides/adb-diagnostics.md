# ADB Diagnostics & MCP Interface

Build the opt-in ADB diagnostics APK with:

```sh
./gradlew :app:assembleRelease -Pduckdetector.adbDiagnostics=true
```

The APK has the version suffix `-adb`, keeps Release R8 / resource shrinking, does not enable JDWP, and exposes a read-only `ContentProvider` (`content://com.eltavine.duckdetector.diagnostics`) restricted to the app UID, root (UID 0), and ADB shell (UID 2000).

## Endpoints

- `content://com.eltavine.duckdetector.diagnostics/status` — JSON summary and anomaly list.
- `content://com.eltavine.duckdetector.diagnostics/snapshot` — Structured JSON including full reports.
- `content://com.eltavine.duckdetector.diagnostics/events?after=0` — NDJSON event stream.
- `content://com.eltavine.duckdetector.diagnostics/report/<id|all>` — Full plain-text report.
- `call --method scan --arg <id|all>` — Queue a serialized rescan in the active app session.

## CLI & MCP Server

```sh
python3 tools/duck-debug.py status
python3 tools/duck-debug.py snapshot --anomalies-only
python3 tools/duck-debug.py scan all --wait
python3 tools/duck-debug.py report selinux
```

Run `tools/duck_mcp_server.py` as a standard stdio MCP server so any MCP client on the host PC can query real-time Duck Detector reports over ADB.
