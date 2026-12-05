
# VPS Threat Monitor
<img width="1456" height="720" alt="image" src="https://github.com/user-attachments/assets/ba366a90-c6eb-4d69-b4e9-378e335c3265" />

A lightweight, zero-dependency, self-hosted SIEM and real-time threat map for monitoring **Caddy (mTLS)**, **OpenSSH**, and **Fail2ban** telemetry with offline **MaxMind GeoLite2** IP enrichment.

![VPS Threat Monitor Preview](docs/threat-map-preview.png)

## Features
- **Real-Time Telemetry:** Streams `Failed Auth`, `mTLS Success`, `Missing Certificate`, `IP Banned`, `Allowed Events`, and `Countries Detected` over WebSockets.
- **Zero External SaaS:** 100% local GeoIP lookups via `GeoLite2-City.mmdb` and API-key-free vector maps via OpenFreeMap.
- **Multi-Theme & Multi-Map UI:** Switch live between **4 UI themes** (Obsidian Cyber, Emerald Matrix, Crimson Red-Team, Arctic Light) and **5 MapLibre vector maps** (Dark Ops, Fiord Navy, Positron, Liberty, Bright).
- **Zero-Trust Ready:** Hardened `systemd` agent + Caddy mTLS protection for the dashboard and ingest API.
<img width="1200" height="896" alt="image" src="https://github.com/user-attachments/assets/437c10f0-475d-4327-a831-d2bd5c8330b2" />

## Quick Start

### 1. Backend
```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

uvicorn main:app --host 127.0.0.1 --port 8000


cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

uvicorn main:app --host 127.0.0.1 --port 8000
