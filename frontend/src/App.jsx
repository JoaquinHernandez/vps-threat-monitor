import React, { useEffect, useRef, useState } from "react";
import maplibregl from "maplibre-gl";
import { Shield, KeyRound, Lock, Globe, Palette, Map as MapIcon, Activity } from "lucide-react";
import { UI_THEMES, MAP_STYLES } from "./themes";

const VPS_COORDS = [-96.82, 33.15]; // Change to your VPS [lon, lat]
const WS_URL = import.meta.env.VITE_WS_URL || "ws://127.0.0.1:8000/ws";

export default function App() {
  const [themeKey, setThemeKey] = useState("obsidian");
  const [mapKey, setMapKey] = useState("dark");
  const [stats, setStats] = useState({
    total: 0, failed_auth: 0, mtls_success: 0, missing_cert: 0,
    ip_banned: 0, allowed: 0, countries: 0,
  });
  const [events, setEvents] = useState([]);

  const mapContainerRef = useRef(null);
  const mapRef = useRef(null);
  const markersRef = useRef([]);
  const theme = UI_THEMES[themeKey];

  // Initialize MapLibre GL map
  useEffect(() => {
    const map = new maplibregl.Map({
      container: mapContainerRef.current,
      style: MAP_STYLES[mapKey].url,
      center: [10, 22],
      zoom: 1.5,
      attributionControl: true,
    });
    map.addControl(new maplibregl.NavigationControl(), "top-left");

    // Protected VPS Node Marker
    const vpsEl = document.createElement("div");
    vpsEl.style.cssText = `
      width: 16px; height: 16px; border-radius: 50%;
      background: ${theme.vpsColor}; border: 3px solid #fff;
      box-shadow: 0 0 18px ${theme.vpsColor};
    `;
    new maplibregl.Marker({ element: vpsEl })
      .setLngLat(VPS_COORDS)
      .setPopup(new maplibregl.Popup().setText("Protected VPS Node"))
      .addTo(map);

    mapRef.current = map;
    return () => map.remove();
  }, []);

  // Switch Map Style dynamically
  useEffect(() => {
    if (mapRef.current) {
      mapRef.current.setStyle(MAP_STYLES[mapKey].url);
    }
  }, [mapKey]);

  // Plot incoming event pin on the map
  const plotEvent = (ev) => {
    if (!mapRef.current || ev.lat == null || ev.lon == null) return;
    const isSafe = ev.event_type === "mtls_success" || ev.event_type === "allowed";
    const color = isSafe ? theme.successColor : theme.attackColor;

    const el = document.createElement("div");
    el.style.cssText = `
      width: 10px; height: 10px; border-radius: 50%;
      background: ${color}; box-shadow: 0 0 12px ${color};
      cursor: pointer;
    `;
    // XSS-safe popup using .setText()
    const popup = new maplibregl.Popup({ offset: 12 }).setText(
      `${ev.event_type.toUpperCase()} | ${ev.src_ip} (${ev.country || "UNK"})`
    );
    const marker = new maplibregl.Marker({ element: el })
      .setLngLat([ev.lon, ev.lat])
      .setPopup(popup)
      .addTo(mapRef.current);

    markersRef.current.push(marker);
    if (markersRef.current.length > 80) {
      markersRef.current.shift().remove();
    }
  };

  // WebSocket live connection
  useEffect(() => {
    const ws = new WebSocket(WS_URL);
    ws.onmessage = (msg) => {
      const payload = JSON.parse(msg.data);
      if (payload.type === "snapshot") {
        setStats(payload.data.stats);
        setEvents(payload.data.recent);
        payload.data.recent.slice(0, 30).forEach(plotEvent);
      } else if (payload.type === "event") {
        const e = payload.data;
        const flat = { ...e, country: e.geo?.country, lat: e.geo?.lat, lon: e.geo?.lon };
        setEvents((prev) => [flat, ...prev].slice(0, 50));
        setStats((prev) => ({
          ...prev,
          total: prev.total + 1,
          [e.event_type]: (prev[e.event_type] || 0) + 1,
        }));
        plotEvent(flat);
      }
    };
    return () => ws.close();
  }, [themeKey]);

  const kpis = [
    { label: "Total Events", val: stats.total, color: "text-sky-400", icon: Activity },
    { label: "IP Banned", val: stats.ip_banned, color: "text-rose-500", icon: Shield },
    { label: "Failed Auth", val: stats.failed_auth, color: "text-amber-400", icon: KeyRound },
    { label: "mTLS Success", val: stats.mtls_success, color: "text-emerald-400", icon: Shield },
    { label: "Missing Certificate", val: stats.missing_cert, color: "text-pink-500", icon: Lock },
  ];

  return (
    <div className={`min-h-screen p-4 md:p-6 transition-colors ${theme.bg}`}>
      {/* Header & Theme/Map Controls */}
      <div className="max-w-7xl mx-auto flex flex-wrap items-center justify-between gap-4 mb-6">
        <div>
          <h1 className="text-2xl font-bold tracking-tight flex items-center gap-2">
            <Shield className={`w-6 h-6 ${theme.accent}`} /> VPS Threat Monitor
          </h1>
          <p className="text-xs opacity-70">Real-Time Caddy mTLS · SSH · Fail2ban Telemetry</p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className={`flex items-center gap-2 px-3 py-1.5 rounded-lg border text-sm ${theme.card}`}>
            <Palette className="w-4 h-4 opacity-70" />
            <select
              value={themeKey}
              onChange={(e) => setThemeKey(e.target.value)}
              className="bg-transparent outline-none cursor-pointer"
            >
              {Object.entries(UI_THEMES).map(([k, v]) => (
                <option key={k} value={k} className="text-black">{v.name}</option>
              ))}
            </select>
          </div>

          <div className={`flex items-center gap-2 px-3 py-1.5 rounded-lg border text-sm ${theme.card}`}>
            <MapIcon className="w-4 h-4 opacity-70" />
            <select
              value={mapKey}
              onChange={(e) => setMapKey(e.target.value)}
              className="bg-transparent outline-none cursor-pointer"
            >
              {Object.entries(MAP_STYLES).map(([k, v]) => (
                <option key={k} value={k} className="text-black">{v.name}</option>
              ))}
            </select>
          </div>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="max-w-7xl mx-auto grid grid-cols-2 md:grid-cols-5 gap-4 mb-4">
        {kpis.map(({ label, val, color, icon: Icon }) => (
          <div key={label} className={`p-4 rounded-xl border ${theme.card}`}>
            <div className="flex items-center justify-between text-xs opacity-70 mb-2">
              <span>{label}</span>
              <Icon className={`w-4 h-4 ${color}`} />
            </div>
            <div className={`text-2xl font-mono font-bold ${color}`}>{val.toLocaleString()}</div>
          </div>
        ))}
      </div>

      {/* Summary Strip */}
      <div className={`max-w-7xl mx-auto px-4 py-2.5 rounded-xl border mb-4 flex justify-between text-sm ${theme.card}`}>
        <span>Allowed Events: <strong className="text-emerald-400 font-mono">{stats.allowed.toLocaleString()}</strong></span>
        <span className="flex items-center gap-1.5">
          <Globe className="w-4 h-4 text-sky-400" />
          Countries Detected: <strong className="text-sky-400 font-mono">{stats.countries}</strong>
        </span>
      </div>

      {/* Threat Map & Live Feed */}
      <div className="max-w-7xl mx-auto grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className={`lg:col-span-2 rounded-xl border overflow-hidden ${theme.card}`}>
          <div className="px-4 py-3 border-b border-inherit flex justify-between items-center text-sm font-medium">
            <span>Real-Time Global Threat Map</span>
            <span className="text-xs opacity-70">1 Protected VPS Node · {MAP_STYLES[mapKey].name}</span>
          </div>
          <div ref={mapContainerRef} className="w-full h-[460px]" />
        </div>

        <div className={`rounded-xl border flex flex-col h-[508px] ${theme.card}`}>
          <div className="px-4 py-3 border-b border-inherit text-sm font-medium">Live Event Stream</div>
          <div className="overflow-y-auto p-3 space-y-2 text-xs font-mono">
            {events.map((ev, i) => (
              <div key={`${ev.timestamp}-${i}`} className="p-2 rounded-lg bg-black/20 border border-white/5 flex justify-between">
                <div>
                  <span className="font-bold uppercase">{ev.event_type}</span>
                  <div className="opacity-70">{ev.src_ip} · {ev.country || "UNK"}</div>
                </div>
                <span className="opacity-50">{ev.source}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
