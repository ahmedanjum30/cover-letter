#!/usr/bin/env python3
"""Tiny cookie-free visitor stats for the cover page (Python stdlib + SQLite only).

  POST /hit     JSON beacon from the page: {t: "view"|"click", p, r, src, tz, w, label, url}
  GET  /stats   password-protected dashboard (HTTP basic auth, user "ahmad", STATS_PASSWORD env)

No cookies and no IP addresses are stored: a visitor is a hash of (daily salt + IP + user agent),
and the salt changes every day, so visitors can't be followed from one day to the next.

Local test:  set STATS_PASSWORD=test  &&  python stats_server.py --site ..   ->  http://127.0.0.1:8090/cover-letter
Production:  Caddy reverse-proxies /hit and /stats to 127.0.0.1:8090 (no --site; Caddy serves the page).
"""
import argparse
import base64
import datetime as dt
import hashlib
import hmac
import html
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

BOTS = re.compile(r"bot|crawl|spider|slurp|preview|facebookexternalhit|headless|curl|wget|python|http", re.I)
LOCK = threading.Lock()
LOCAL = dt.timezone(dt.timedelta(hours=float(os.environ.get("STATS_TZ_HOURS", "5"))), "PKT")


def local_now():
    return dt.datetime.now(dt.timezone.utc).astimezone(LOCAL)


def local_ts(ts, fmt="%Y-%m-%d %H:%M"):
    """Stored timestamps are UTC ISO strings; show them in local time."""
    try:
        return dt.datetime.fromisoformat(ts).astimezone(LOCAL).strftime(fmt)
    except (TypeError, ValueError):
        return ts or ""


def db(path):
    con = sqlite3.connect(path, check_same_thread=False)
    con.execute("""CREATE TABLE IF NOT EXISTS hits(
        ts TEXT, day TEXT, kind TEXT, visitor TEXT, path TEXT, source TEXT, src TEXT,
        tz TEXT, device TEXT, label TEXT, url TEXT)""")
    con.execute("CREATE TABLE IF NOT EXISTS salt(day TEXT PRIMARY KEY, value TEXT)")
    con.execute("CREATE INDEX IF NOT EXISTS hits_day ON hits(day)")
    cols = {r[1] for r in con.execute("PRAGMA table_info(hits)")}
    for col, typ in (("pv", "TEXT"), ("ms", "INTEGER"), ("ua", "TEXT"), ("net", "TEXT")):
        if col not in cols:
            con.execute(f"ALTER TABLE hits ADD COLUMN {col} {typ}")
    con.commit()
    return con


def salt_for(con, day):
    row = con.execute("SELECT value FROM salt WHERE day=?", (day,)).fetchone()
    if row:
        return row[0]
    value = secrets.token_hex(16)
    con.execute("DELETE FROM salt WHERE day < ?", (day,))  # old salts are thrown away
    con.execute("INSERT INTO salt VALUES(?,?)", (day, value))
    return value


def source_of(referrer, own_host):
    if not referrer:
        return "direct"
    host = urlparse(referrer).hostname or ""
    host = host.removeprefix("www.").removeprefix("m.").removeprefix("l.").removeprefix("lm.")
    if not host or host == own_host:
        return "direct"
    for name in ("linkedin", "google", "github", "facebook", "twitter", "x.com", "bing", "reddit", "indeed", "rozee"):
        if name in host:
            return name.replace(".com", "")
    return host


class Handler(BaseHTTPRequestHandler):
    server_version = "stats"

    def log_message(self, *a):  # keep the console quiet
        pass

    def client_ip(self):
        return (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[0].strip()

    # ---- beacon ----------------------------------------------------------------------------
    def do_POST(self):
        if self.path != "/hit":
            return self.send_error(404)
        try:
            n = min(int(self.headers.get("Content-Length", 0)), 4096)
            d = json.loads(self.rfile.read(n) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return self.send_error(400)
        ua = self.headers.get("User-Agent", "")
        if not BOTS.search(ua):
            now = dt.datetime.now(dt.timezone.utc)
            day = now.astimezone(LOCAL).date().isoformat()
            clip = lambda v, k=200: str(v or "")[:k]
            host = (self.headers.get("Host") or "").split(":")[0]
            with LOCK:
                con = self.server.con
                visitor = hashlib.sha256(f"{salt_for(con, day)}|{self.client_ip()}|{ua}".encode()).hexdigest()[:16]
                device = "phone" if re.search(r"Mobi|Android|iPhone", ua) else "desktop"
                kind = d.get("t") if d.get("t") in ("view", "click", "section", "leave") else "view"
                try:
                    ms = max(0, min(int(d.get("ms") or 0), 6 * 3600 * 1000))
                except (TypeError, ValueError):
                    ms = 0
                ip = self.client_ip()
                net = re.sub(r"\.\d+$", ".x", ip) if "." in ip else ":".join(ip.split(":")[:4]) + ":x"
                con.execute("INSERT INTO hits (ts, day, kind, visitor, path, source, src, tz, device, label, url, pv, ms, ua, net)"
                            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
                    now.isoformat(timespec="seconds"), day, kind,
                    visitor, clip(d.get("p"), 120), source_of(clip(d.get("r"), 300), host),
                    "", clip(d.get("tz"), 60), device,
                    clip(d.get("label"), 60), clip(d.get("url"), 200), clip(d.get("pv"), 24), ms, clip(ua, 300), net))
                con.commit()
        self.send_response(204)
        self.end_headers()

    # the GitHub Pages copy of the site shows this dashboard after asking for the password
    ALLOWED_ORIGINS = ("https://ahmedanjum30.github.io",)

    def cors(self):
        origin = self.headers.get("Origin", "")
        if origin in self.ALLOWED_ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            return True
        return False

    def do_OPTIONS(self):
        if urlparse(self.path).path != "/stats":
            return self.send_error(404)
        self.send_response(204)
        if self.cors():
            self.send_header("Access-Control-Allow-Methods", "GET")
            self.send_header("Access-Control-Allow-Headers", "Authorization")
            self.send_header("Access-Control-Max-Age", "600")
        self.end_headers()

    # ---- dashboard + (local mode) static files -----------------------------------------------
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/stats":
            return self.dashboard()
        site = self.server.site
        if not site:
            return self.send_error(404)
        rel = {"/": "index.html", "/cover-letter": "index.html"}.get(path, path.lstrip("/"))
        f = (site / rel).resolve()
        if site not in f.parents and f != site / "index.html" or not f.is_file():
            return self.send_error(404)
        body = f.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mimetypes.guess_type(f.name)[0] or "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def authorized(self):
        want = os.environ.get("STATS_PASSWORD", "")
        got = self.headers.get("Authorization", "")
        if not want or not got.startswith("Basic "):
            return False
        try:
            user, _, pw = base64.b64decode(got[6:]).decode().partition(":")
        except Exception:
            return False
        return user == "ahmad" and hmac.compare_digest(pw, want)

    def dashboard(self):
        if not self.authorized():
            self.send_response(401)
            if not self.cors():  # no browser login pop-up for the GitHub page; it has its own form
                self.send_header("WWW-Authenticate", 'Basic realm="stats"')
            self.end_headers()
            return
        con = self.server.con
        since = (local_now().date() - dt.timedelta(days=29)).isoformat()
        q = lambda sql, *a: con.execute(sql, (since, *a)).fetchall()
        views, uniques = con.execute(
            "SELECT COUNT(*), COUNT(DISTINCT day||visitor) FROM hits WHERE kind='view' AND day>=?", (since,)).fetchone()
        per_day = dict(q("SELECT day, COUNT(DISTINCT visitor) FROM hits WHERE kind='view' AND day>=? GROUP BY day"))
        days = [(local_now().date() - dt.timedelta(days=i)).isoformat() for i in range(29, -1, -1)]
        top = max([1, *per_day.values()])
        bars = "".join(
            f'<div class="bar" title="{d}: {per_day.get(d, 0)} visitors"><b style="height:{per_day.get(d, 0) / top * 100:.0f}%"></b>'
            f'<span>{d[8:] if d[8:] in ("01", "10", "20") or d == days[-1] else ""}</span></div>' for d in days)

        def table(title, rows, empty="nothing yet"):
            body = "".join(f"<tr><td>{html.escape(str(k) or '(none)')}</td><td>{v}</td></tr>" for k, v in rows) or \
                f'<tr><td colspan="2" class="muted">{empty}</td></tr>'
            return f"<section><h2>{title}</h2><table>{body}</table></section>"

        sources = q("SELECT source, COUNT(DISTINCT day||visitor) n FROM hits WHERE kind='view' AND day>=? GROUP BY source ORDER BY n DESC LIMIT 12")
        clicks = q("SELECT label, COUNT(*) n FROM hits WHERE kind='click' AND day>=? GROUP BY label ORDER BY n DESC LIMIT 15")
        devices = q("SELECT device, COUNT(DISTINCT day||visitor) n FROM hits WHERE kind='view' AND day>=? GROUP BY device ORDER BY n DESC")
        zones = q("SELECT tz, COUNT(DISTINCT day||visitor) n FROM hits WHERE kind='view' AND day>=? GROUP BY tz ORDER BY n DESC LIMIT 12")
        SECTIONS = ["impact", "work", "projects", "stack", "contact"]
        total_pv = con.execute("SELECT COUNT(DISTINCT pv) FROM hits WHERE kind='view' AND pv<>'' AND day>=?",
                               (since,)).fetchone()[0]
        reached = dict(q("SELECT label, COUNT(DISTINCT pv) FROM hits WHERE kind='section' AND day>=? GROUP BY label"))
        funnel = [(name.title(), f"{reached.get(name, 0)} of {total_pv}"
                   + (f" ({reached.get(name, 0) * 100 // total_pv}%)" if total_pv else "")) for name in SECTIONS]
        times = sorted(r[0] for r in q("SELECT MAX(ms) FROM hits WHERE kind='leave' AND day>=? GROUP BY pv"))
        fmt = lambda ms: f"{ms // 60000}m {ms // 1000 % 60:02d}s" if ms >= 60000 else f"{ms // 1000}s"
        median = fmt(times[len(times) // 2]) if times else "–"
        visits = con.execute("""
            SELECT v.ts, v.source, v.tz, v.device,
                   CASE WHEN IFNULL(v.pv,'')='' THEN NULL ELSE IFNULL((SELECT GROUP_CONCAT(label, '|') FROM hits s WHERE s.pv=v.pv AND s.kind='section'), '') END,
                   (SELECT MAX(ms) FROM hits l WHERE v.pv<>'' AND l.pv=v.pv AND l.kind='leave'),
                   (SELECT GROUP_CONCAT(label, ', ') FROM hits c WHERE c.kind='click' AND ((v.pv<>'' AND c.pv=v.pv) OR (IFNULL(v.pv,'')='' AND IFNULL(c.pv,'')='' AND c.visitor=v.visitor AND c.ts >= v.ts AND c.ts <= strftime('%Y-%m-%dT%H:%M:%S+00:00', v.ts, '+30 minutes'))))
            FROM hits v WHERE v.kind='view' ORDER BY v.ts DESC LIMIT 30""").fetchall()

        def deepest(labels):
            if labels is None:
                return "not tracked"
            got = labels.split("|")
            seen = [x for x in SECTIONS if x in got]
            return seen[-1].title() if seen else "top only"

        rec = "".join(
            "<tr>" + "".join(f"<td>{html.escape(str(c))}</td>" for c in (
                local_ts(ts), src, tz or "", dev, deepest(secs), fmt(ms) if ms else "–", clicks or "")) + "</tr>"
            for ts, src, tz, dev, secs, ms, clicks in visits) or '<tr><td colspan="7" class="muted">nothing yet</td></tr>'

        # visitor journeys: one visitor = same IP + browser on the same day (the hashed id)
        groups = con.execute(
            "SELECT day, visitor FROM hits WHERE day>=? GROUP BY day, visitor ORDER BY MAX(ts) DESC LIMIT 15",
            (since,)).fetchall()
        journeys = []
        for day, visitor in groups:
            events = con.execute(
                "SELECT ts, kind, source, tz, device, label, pv, ms FROM hits WHERE day=? AND visitor=? ORDER BY ts",
                (day, visitor)).fetchall()
            first = next((e for e in events if e[1] == "view"), events[0])
            steps, views, stay = [], 0, {}
            for ts, kind, source, _tz, _dev, label, pv, ms in events:
                t = html.escape(local_ts(ts, "%H:%M"))
                if kind == "view":
                    views += 1
                    steps.append(f"<b>{t}</b> opened" if views == 1 else f"<b>{t}</b> reloaded")
                elif kind == "section":
                    steps.append(html.escape(label.title()))
                elif kind == "click":
                    steps.append(f"<i>clicked {html.escape(label)}</i>")
                elif kind == "leave":
                    stay[pv] = max(stay.get(pv, 0), ms or 0)
            total = sum(stay.values())
            head = (f"<b>Visitor {visitor[:6]}</b> · {html.escape(first[4] or '')} · {html.escape(first[3] or '')}"
                    f" · from {html.escape(first[2] or 'direct')} · {day}")
            tail = f" · <b>stayed {fmt(total)}</b>" if total else ""
            ua, net = con.execute("SELECT ua, net FROM hits WHERE day=? AND visitor=? AND IFNULL(ua,'')<>'' LIMIT 1",
                                  (day, visitor)).fetchone() or ("", "")
            if ua or net:
                tail += f'<div class="ua">network {html.escape(net or "?")} · {html.escape(ua or "")}</div>'
            journeys.append(f'<div class="journey"><div>{head}</div><div class="path">{" → ".join(steps)}{tail}</div></div>')
        journeys_html = "".join(journeys) or '<p class="muted">nothing yet</p>'

        page = f"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cover page stats</title><style>
body{{font:15px/1.45 system-ui,sans-serif;background:#F8FAFC;color:#0b0b0b;margin:0;padding:20px}}
h1{{font-size:28px;margin:0 0 14px}} h2{{font-size:13px;text-transform:uppercase;letter-spacing:.06em;margin:0 0 8px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px}}
section,.kpi{{border:3px solid #0b0b0b;background:#fff;box-shadow:5px 5px 0 #0b0b0b;padding:14px}}
.kpis{{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:16px}} .kpi b{{display:block;font-size:40px;color:#2563EB}}
table{{width:100%;border-collapse:collapse}} td{{border-top:1px solid #ddd;padding:5px 4px;font-size:14px}} td:last-child{{text-align:right}}
.muted{{color:#64748b}} .chart{{display:flex;align-items:flex-end;gap:3px;height:140px;margin-bottom:16px}}
.bar{{flex:1;height:100%;display:flex;flex-direction:column;justify-content:flex-end;position:relative}}
.bar b{{background:#2563EB;border:1px solid #0b0b0b;min-height:1px}} .bar span{{font-size:11px;text-align:center;height:14px}}
.wide{{grid-column:1/-1;overflow-x:auto}} .journey{{border-top:1px solid #ddd;padding:8px 2px}} .journey:first-of-type{{border-top:0}} .path{{color:#334155;margin-top:3px;font-size:14px}} .path i{{color:#EA580C;font-style:normal}} .ua{{color:#64748b;font-size:12px;margin-top:2px;word-break:break-all}} .wide td:last-child{{text-align:left}}
</style></head><body>
<h1>Cover page · last 30 days</h1><p class="muted">Times in Pakistan time (PKT, UTC+5) · now {local_now():%a %d %b, %H:%M}</p>
<div class="kpis"><div class="kpi">Visitors today<b>{per_day.get(days[-1], 0)}</b></div><div class="kpi">Visitors (30 days)<b>{uniques}</b></div><div class="kpi">Page views<b>{views}</b></div>
<div class="kpi">Median time on page<b>{median}</b></div><div class="kpi">CV downloads<b>{con.execute("SELECT COUNT(*) FROM hits WHERE kind='click' AND label='Download CV' AND day>=?", (since,)).fetchone()[0]}</b></div></div>
<section><h2>Visitors per day</h2><div class="chart">{bars}</div></section><br>
<div class="grid">
{table("Where they came from", sources)}
{table("Sections reached", funnel)}
{table("What they clicked", clicks)}
{table("Device", devices)}
{table("Timezone (rough location)", zones)}
<section class="wide"><h2>Visitor journeys (Pakistan time, one visitor = same IP + browser that day)</h2>{journeys_html}</section>
<section class="wide"><h2>Latest visits (Pakistan time)</h2><table>
<tr class="muted"><td>time</td><td>source</td><td>timezone</td><td>device</td><td>scrolled to</td><td>time on page</td><td>clicked</td></tr>{rec}</table></section>
</div></body></html>"""
        body = page.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.cors()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8090)
    ap.add_argument("--db", default=str(Path(__file__).with_name("stats.db")))
    ap.add_argument("--site", help="serve the cover page from this folder too (local testing)")
    a = ap.parse_args()
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    srv.con = db(a.db)
    srv.site = Path(a.site).resolve() if a.site else None
    print(f"stats on http://127.0.0.1:{a.port}/stats" + (f" · page on http://127.0.0.1:{a.port}/cover-letter" if a.site else ""))
    srv.serve_forever()


if __name__ == "__main__":
    main()
