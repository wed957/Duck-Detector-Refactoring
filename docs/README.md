# DuckDetector Documentation Index

Start with [`README.md`](../README.md) (English) or [`README_ZH.md`](../README_ZH.md) (简体中文). For engineering principles and detector evidence standards, read [`AGENTS.md`](../AGENTS.md) and [`CODING_STANDARDS.md`](../CODING_STANDARDS.md).

## Architecture & Core Specs

| Document | Purpose |
| :--- | :--- |
| [`architecture/README.md`](architecture/README.md) | System architecture overview and module boundaries |
| [`architecture/follow-ups.md`](architecture/follow-ups.md) | Tracked architecture follow-up items |
| [`../Duck Detector Solution.md`](../Duck%20Detector%20Solution.md) | Reference solution and detection design notes |

## Developer & Integration Guides

| Document | Purpose |
| :--- | :--- |
| [`guides/adding-a-detector.md`](guides/adding-a-detector.md) | Step-by-step guide to adding a modular detector with evidence |
| [`guides/sdk-integration.md`](guides/sdk-integration.md) | Integrating the headless SDK AAR |
| [`guides/adb-diagnostics.md`](guides/adb-diagnostics.md) | Opt-in `-adb` diagnostics `ContentProvider`, CLI (`tools/duck-debug.py`) & MCP server (`tools/duck_mcp_server.py`) |

## Research & Evidence

| Document | Purpose |
| :--- | :--- |
| [`research/duck-app-zygote-preload-recovery-2026-10-28.md`](research/duck-app-zygote-preload-recovery-2026-10-28.md) | App zygote preload recovery research note |
| [`research/installer-permission-canary.md`](research/installer-permission-canary.md) | Installer permission canary research note |
| `capability/*/EVIDENCE.md` & `feature/*/EVIDENCE.md` | Per-capability and per-detector technical evidence records |
