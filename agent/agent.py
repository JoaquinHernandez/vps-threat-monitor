import asyncio
import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import geoip2.database
import httpx

INGEST_URL = os.getenv("INGEST_URL", "http://127.0.0.1:8000/api/v1/ingest")
INGEST_TOKEN = os.getenv("INGEST_TOKEN", "dev-token-change-me")
NODE_ID = os.getenv("NODE_ID", "vps-node-01")
CADDY_LOG = os.getenv("CADDY_LOG", "/var/log/caddy/access.log")
FAIL2BAN_LOG = os.getenv("FAIL2BAN_LOG", "/var/log/fail2ban.log")
GEOIP_DB = os.getenv("GEOIP_DB", "/opt/threat-monitor/GeoLite2-City.mmdb")

SSH_FAIL_RE = re.compile(r"(Failed password|Invalid user).*from\s+([0-9a-fA-F:.]+)")
F2B_BAN_RE = re.compile(r"\[([^\]]+)\]\s+Ban\s+([0-9a-fA-F:.]+)")

event_queue: asyncio.Queue = asyncio.Queue(maxsize=2000)
recent_dedup: dict[tuple, float] = {}


class GeoEnricher:
    def __init__(self, db_path: str):
        self.reader = geoip2.database.Reader(db_path) if Path(db_path).exists() else None

    def lookup(self, ip: str) -> dict:
        if not self.reader:
            return {"country": "UNK", "lat": None, "lon": None}
        try:
            res = self.reader.city(ip)
            return {
                "country": res.country.iso_code or "UNK",
                "lat": res.location.latitude,
                "lon": res.location.longitude,
            }
        except Exception:
            return {"country": "UNK", "lat": None, "lon": None}


geo = GeoEnricher(GEOIP_DB)


def enqueue_event(source: str, event_type: str, src_ip: str, meta: dict) -> None:
    now = time.monotonic()
    dedup_key = (source, event_type, src_ip)
    if now - recent_dedup.get(dedup_key, 0.0) < 1.0:
        return
    recent_dedup[dedup_key] = now

    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "node_id": NODE_ID,
        "source": source,
        "event_type": event_type,
        "src_ip": src_ip,
        "geo": geo.lookup(src_ip),
        "meta": meta,
    }
    try:
        event_queue.put_nowait(payload)
    except asyncio.QueueFull:
        pass


async def tail_file(path: str, handler) -> None:
    while not Path(path).exists():
        await asyncio.sleep(2)
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                await asyncio.sleep(0.2)
                continue
            handler(line.strip())


def parse_caddy(line: str) -> None:
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return
    req = data.get("request", {})
    ip = req.get("client_ip") or req.get("remote_ip", "").split(":")[0]
    if not ip:
        return
    msg = str(data.get("msg", "")).lower()
    err = str(data.get("error", "")).lower()
    tls = req.get("tls", {})

    if "certificate" in err or "client didn't provide" in err:
        enqueue_event("caddy", "missing_cert", ip, {"target_host": req.get("host", ""), "reason": err[:120]})
    elif tls.get("client_subject"):
        enqueue_event("caddy", "mtls_success", ip, {"target_host": req.get("host", "")})
    elif data.get("status", 0) in (401, 403):
        enqueue_event("caddy", "failed_auth", ip, {"target_host": req.get("host", ""), "reason": f"HTTP {data.get('status')}"})
    elif data.get("status", 0) < 400 and "handled request" in msg:
        enqueue_event("caddy", "allowed", ip, {"target_host": req.get("host", "")})


def parse_fail2ban(line: str) -> None:
    match = F2B_BAN_RE.search(line)
    if match:
        jail, ip = match.group(1), match.group(2)
        enqueue_event("fail2ban", "ip_banned", ip, {"jail": jail, "reason": "fail2ban ban"})


async def stream_ssh_journal() -> None:
    proc = await asyncio.create_subprocess_exec(
        "journalctl", "-u", "ssh", "-u", "sshd", "-f", "-n", "0", "-o", "cat",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    assert proc.stdout is not None
    async for raw in proc.stdout:
        line = raw.decode("utf-8", errors="ignore")
        match = SSH_FAIL_RE.search(line)
        if match:
            enqueue_event("ssh", "failed_auth", match.group(2), {"jail": "sshd", "reason": match.group(1)})


async def batch_sender() -> None:
    headers = {"Authorization": f"Bearer {INGEST_TOKEN}"}
    async with httpx.AsyncClient(timeout=5.0) as client:
        while True:
            batch = []
            try:
                first = await asyncio.wait_for(event_queue.get(), timeout=1.0)
                batch.append(first)
                while len(batch) < 50 and not event_queue.empty():
                    batch.append(event_queue.get_nowait())
            except asyncio.TimeoutError:
                continue

            for attempt in range(3):
                try:
                    r = await client.post(INGEST_URL, json={"events": batch}, headers=headers)
                    if r.status_code == 200:
                        break
                except Exception:
                    await asyncio.sleep(1.5 * (attempt + 1))


async def main() -> None:
    await asyncio.gather(
        tail_file(CADDY_LOG, parse_caddy),
        tail_file(FAIL2BAN_LOG, parse_fail2ban),
        stream_ssh_journal(),
        batch_sender(),
    )


if __name__ == "__main__":
    asyncio.run(main())
