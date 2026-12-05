import asyncio
import json
import os
import random
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

DB_PATH = os.getenv("DB_PATH", "threatmon.db")
INGEST_TOKEN = os.getenv("INGEST_TOKEN", "dev-token-change-me")
DEMO_MODE = os.getenv("DEMO_MODE", "true").lower() == "true"

app = FastAPI(title="VPS Threat Monitor API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class GeoData(BaseModel):
    country: str = "UNK"
    lat: Optional[float] = None
    lon: Optional[float] = None


class ThreatEvent(BaseModel):
    timestamp: str
    node_id: str
    source: str
    event_type: str
    src_ip: str
    geo: GeoData
    meta: dict = {}


class IngestBatch(BaseModel):
    events: List[ThreatEvent]


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    return conn


db = get_db()
db.execute("""
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    node_id TEXT NOT NULL,
    source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    country TEXT,
    lat REAL,
    lon REAL,
    meta TEXT
);
""")
db.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);")
db.execute("CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);")
db.commit()


class ConnectionManager:
    def __init__(self):
        self.active: List[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket):
        if ws in self.active:
            self.active.remove(ws)

    async def broadcast(self, message: dict):
        dead = []
        for ws in self.active:
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


manager = ConnectionManager()


def verify_token(authorization: str = Header(...)):
    if authorization != f"Bearer {INGEST_TOKEN}":
        raise HTTPException(status_code=401, detail="Invalid token")


def get_summary() -> dict:
    counts = {
        "total": 0,
        "failed_auth": 0,
        "mtls_success": 0,
        "missing_cert": 0,
        "ip_banned": 0,
        "allowed": 0,
        "countries": 0,
    }
    for row in db.execute("SELECT event_type, COUNT(*) as c FROM events GROUP BY event_type"):
        if row["event_type"] in counts:
            counts[row["event_type"]] = row["c"]
        counts["total"] += row["c"]
    counts["countries"] = db.execute(
        "SELECT COUNT(DISTINCT country) FROM events WHERE country IS NOT NULL AND country != 'UNK'"
    ).fetchone()[0]
    recent = [
        dict(r)
        for r in db.execute(
            "SELECT timestamp, node_id, source, event_type, src_ip, country, lat, lon, meta "
            "FROM events ORDER BY id DESC LIMIT 100"
        )
    ]
    return {"stats": counts, "recent": recent}


@app.post("/api/v1/ingest", dependencies=[Depends(verify_token)])
async def ingest(batch: IngestBatch):
    rows = [
        (
            e.timestamp, e.node_id, e.source, e.event_type, e.src_ip,
            e.geo.country, e.geo.lat, e.geo.lon, json.dumps(e.meta),
        )
        for e in batch.events
    ]
    db.executemany(
        "INSERT INTO events (timestamp, node_id, source, event_type, src_ip, country, lat, lon, meta) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    db.commit()
    for e in batch.events:
        await manager.broadcast({"type": "event", "data": e.model_dump()})
    return {"accepted": len(rows)}


@app.get("/api/v1/snapshot")
async def snapshot():
    return get_summary()


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await manager.connect(ws)
    await ws.send_json({"type": "snapshot", "data": get_summary()})
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(ws)


async def retention_and_demo_loop():
    sample_geos = [
        ("DE", 50.11, 8.68), ("CN", 39.90, 116.40), ("RU", 55.75, 37.61),
        ("BR", -23.55, -46.63), ("US", 37.77, -122.41), ("SG", 1.35, 103.81),
        ("NL", 52.36, 4.90), ("IN", 19.07, 72.87),
    ]
    types = ["failed_auth", "missing_cert", "ip_banned", "mtls_success", "allowed"]
    while True:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        db.execute("DELETE FROM events WHERE timestamp < ?", (cutoff,))
        db.commit()
        if DEMO_MODE:
            country, lat, lon = random.choice(sample_geos)
            ev = ThreatEvent(
                timestamp=datetime.now(timezone.utc).isoformat(),
                node_id="vps-node-01",
                source=random.choice(["caddy", "ssh", "fail2ban"]),
                event_type=random.choice(types),
                src_ip=f"{random.randint(11, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}",
                geo=GeoData(country=country, lat=lat, lon=lon),
                meta={"reason": "simulated telemetry"},
            )
            db.execute(
                "INSERT INTO events (timestamp, node_id, source, event_type, src_ip, country, lat, lon, meta) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (ev.timestamp, ev.node_id, ev.source, ev.event_type, ev.src_ip,
                 ev.geo.country, ev.geo.lat, ev.geo.lon, json.dumps(ev.meta)),
            )
            db.commit()
            await manager.broadcast({"type": "event", "data": ev.model_dump()})
        await asyncio.sleep(2.5)


@app.on_event("startup")
async def startup():
    asyncio.create_task(retention_and_demo_loop())
