#!/usr/bin/env python3
"""
ipcheck web server - mobile-friendly HTTP front-end for the ipcheck CLI.
Zero third-party dependencies: stdlib http.server only.
Reuses ipcheck's geo/DNSBL/threat-assessment logic directly (no subprocess).
"""

import sys, os, json, socket, threading, ipaddress, datetime, uuid, zipfile, io, importlib.util, importlib.machinery
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
GOODIP_PATH = os.path.join(BASE_DIR, "goodip.txt")
BLOCKED_PATH = os.path.join(BASE_DIR, "blocked.txt")
HISTORY_PATH = os.path.join(BASE_DIR, "history.json")
HISTORY_MAX = 300
MAX_CONFIG_BYTES = 2 * 1024 * 1024
SOURCE_FILES = ["ipcheck", "server.py", os.path.join("static", "index.html"), "README.md"]

# ── Load ipcheck (no .py extension) as a module ─────────────────────────────
def _load_ipcheck():
    path = os.path.join(BASE_DIR, "ipcheck")
    loader = importlib.machinery.SourceFileLoader("ipcheck_core", path)
    spec = importlib.util.spec_from_loader("ipcheck_core", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod

ic = _load_ipcheck()

# DNSBL lookups can hang on some networks; cap per-lookup wait.
socket.setdefaulttimeout(5)

MAX_IPS_PER_REQUEST = 30
POOL = ThreadPoolExecutor(max_workers=8)

# ── Whitelist / blocked list (shared with the CLI's goodip.txt / blocked.txt) ─
LISTS_LOCK = threading.Lock()
WHITELIST_NETS = []
DONE_SET = set()

def reload_lists():
    global WHITELIST_NETS, DONE_SET
    nets, _ = ic.load_whitelist(GOODIP_PATH)
    done, _ = ic.load_done_list(BLOCKED_PATH)
    with LISTS_LOCK:
        WHITELIST_NETS = nets or []
        DONE_SET = done or set()

reload_lists()

# ── History persistence ──────────────────────────────────────────────────────
HISTORY_LOCK = threading.RLock()

def _write_history(entries):
    with open(HISTORY_PATH, "w", encoding="utf-8") as f:
        json.dump(entries, f, ensure_ascii=False)

def load_history():
    with HISTORY_LOCK:
        try:
            with open(HISTORY_PATH, encoding="utf-8") as f:
                entries = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            return []
        migrated = False
        for e in entries:
            if "id" not in e:
                e["id"] = uuid.uuid4().hex[:10]
                migrated = True
            if "tally" not in e:
                e["tally"] = 0
                migrated = True
        if migrated:
            _write_history(entries)
        return entries

def append_history(records):
    if not records:
        return
    with HISTORY_LOCK:
        for r in records:
            r["id"] = uuid.uuid4().hex[:10]
            r.setdefault("tally", 0)
        entries = records + load_history()  # newest first
        entries = entries[:HISTORY_MAX]
        _write_history(entries)

def clear_history():
    with HISTORY_LOCK:
        _write_history([])

def delete_history_entry(entry_id):
    with HISTORY_LOCK:
        entries = load_history()
        remaining = [e for e in entries if e.get("id") != entry_id]
        if len(remaining) != len(entries):
            _write_history(remaining)
            return True
        return False

def update_tally(entry_id, op):
    """+1 (op='inc') or reset to 0 (op='reset') a history entry's fun little tally counter."""
    with HISTORY_LOCK:
        entries = load_history()
        for e in entries:
            if e.get("id") == entry_id:
                e["tally"] = 0 if op == "reset" else e.get("tally", 0) + 1
                _write_history(entries)
                return e["tally"]
        return None

# ── Per-IP check, mirrors ipcheck main()'s per-IP logic ─────────────────────
def check_one(ip, force=False, history_map=None):
    ip = ip.strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return {"ip": ip, "ok": False, "error": "不是合法的 IP 地址"}

    with LISTS_LOCK:
        nets, done = WHITELIST_NETS, DONE_SET
    whitelisted = ic.ip_in_whitelist(ip, nets) if nets else False
    blocked = ic.ip_in_done(ip, done) if done else False

    # Already resolved by the whitelist/blocked list — skip the slow geo +
    # DNSBL network round-trips unless the caller explicitly wants full detail.
    if not force and (whitelisted or blocked):
        return {"ip": ip, "ok": True, "brief": True, "whitelisted": whitelisted, "blocked": blocked}

    # Already checked before (in query history) — same idea: skip the slow
    # part and just point back at what we found last time.
    prior = (history_map or {}).get(ip)
    if not force and prior:
        return {
            "ip": ip, "ok": True, "brief": True, "fromHistory": True,
            "whitelisted": whitelisted, "blocked": blocked,
            "priorLocation": prior.get("location"), "priorLabel": prior.get("label"),
            "priorLevel": prior.get("level"), "priorTs": prior.get("ts"),
        }

    geo, err = ic.geo_lookup(ip)

    if not geo and err and any(k in err.lower() for k in ("private", "reserved", "bogon")):
        return {
            "ip": ip, "ok": True, "location": "?", "level": "unknown",
            "label": ic.THREAT_LABELS["unknown"][1], "score": 0,
            "reasons": ["private/bogon IP range — no public geo data"],
            "geo": None, "hits": [], "whitelisted": whitelisted, "blocked": blocked,
        }

    if not geo:
        return {"ip": ip, "ok": False, "error": err or "geo lookup failed"}

    hits = ic.dnsbl_check(ip)
    level, score, reasons = ic.assess(geo, hits)
    loc = ic.location_label(geo)
    _, label = ic.THREAT_LABELS.get(level, ic.THREAT_LABELS["unknown"])

    return {
        "ip": ip, "ok": True, "location": loc, "level": level, "label": label,
        "score": score, "reasons": reasons, "hits": hits,
        "whitelisted": whitelisted, "blocked": blocked,
        "geo": {
            "country": geo.get("country"), "regionName": geo.get("regionName"),
            "city": geo.get("city"), "isp": geo.get("isp"), "org": geo.get("org"),
            "as": geo.get("as"),
        },
    }

def parse_ips(raw):
    seen, out = set(), []
    for line in raw.replace(",", "\n").splitlines():
        tok = line.strip()
        if not tok or tok in seen:
            continue
        seen.add(tok)
        out.append(tok)
    return out[:MAX_IPS_PER_REQUEST]

def build_source_zip():
    """Bundle just the tool's own code (not the whitelist/blocklist/history data files)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel in SOURCE_FILES:
            path = os.path.join(BASE_DIR, rel)
            if os.path.exists(path):
                zf.write(path, arcname=os.path.join("ipcheck-tool", rel))
    return buf.getvalue()

# ── HTTP handler ─────────────────────────────────────────────────────────────
class Handler(BaseHTTPRequestHandler):
    server_version = "ipcheck-web/1.1"

    def log_message(self, fmt, *args):
        pass  # keep stdout quiet

    def _send(self, code, body, ctype="application/json; charset=utf-8", extra_headers=None):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False))

    def _read_json_body(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8") if length else "{}"
        return json.loads(raw) if raw.strip() else {}

    # ── GET routes ───────────────────────────────────────────────────────────
    def do_GET(self):
        if self.path in ("/", "/index.html"):
            try:
                with open(os.path.join(BASE_DIR, "static", "index.html"), "rb") as f:
                    self._send(200, f.read(), "text/html; charset=utf-8")
            except FileNotFoundError:
                self._send(404, "not found", "text/plain; charset=utf-8")
        elif self.path == "/healthz":
            self._json(200, {"ok": True})
        elif self.path == "/api/history":
            self._json(200, {"entries": load_history()})
        elif self.path == "/api/whitelist":
            self._read_config(GOODIP_PATH)
        elif self.path == "/api/blocklist":
            self._read_config(BLOCKED_PATH)
        elif self.path == "/api/download-source":
            data = build_source_zip()
            self._send(200, data, "application/zip",
                       {"Content-Disposition": 'attachment; filename="ipcheck-tool-source.zip"'})
        else:
            self._json(404, {"error": "not found"})

    def _file_mtime(self, path):
        try:
            return datetime.datetime.fromtimestamp(os.path.getmtime(path)).strftime("%Y-%m-%d %H:%M:%S")
        except FileNotFoundError:
            return None

    def _read_config(self, path):
        try:
            with open(path, encoding="utf-8") as f:
                content = f.read()
        except FileNotFoundError:
            content = ""
        self._json(200, {"content": content, "mtime": self._file_mtime(path)})

    def _write_config(self, path):
        try:
            payload = self._read_json_body()
        except Exception:
            self._json(400, {"error": "invalid request body"})
            return
        content = payload.get("content")
        if content is None:
            self._json(400, {"error": "missing content"})
            return
        if len(content.encode("utf-8")) > MAX_CONFIG_BYTES:
            self._json(400, {"error": "文件太大"})
            return
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        reload_lists()
        lines = len([l for l in content.splitlines() if l.strip()])
        self._json(200, {"ok": True, "lines": lines, "mtime": self._file_mtime(path)})

    # ── POST routes ──────────────────────────────────────────────────────────
    def do_POST(self):
        if self.path == "/api/check":
            self._handle_check()
        elif self.path == "/api/history/clear":
            clear_history()
            self._json(200, {"ok": True})
        elif self.path == "/api/history/delete":
            try:
                payload = self._read_json_body()
            except Exception:
                self._json(400, {"error": "invalid request body"})
                return
            entry_id = payload.get("id")
            if not entry_id:
                self._json(400, {"error": "missing id"})
                return
            removed = delete_history_entry(entry_id)
            self._json(200 if removed else 404, {"ok": removed})
        elif self.path == "/api/history/tally":
            try:
                payload = self._read_json_body()
            except Exception:
                self._json(400, {"error": "invalid request body"})
                return
            entry_id = payload.get("id")
            op = payload.get("op")
            if not entry_id or op not in ("inc", "reset"):
                self._json(400, {"error": "missing id or invalid op"})
                return
            tally = update_tally(entry_id, op)
            if tally is None:
                self._json(404, {"error": "not found"})
                return
            self._json(200, {"ok": True, "tally": tally})
        elif self.path == "/api/whitelist":
            self._write_config(GOODIP_PATH)
        elif self.path == "/api/blocklist":
            self._write_config(BLOCKED_PATH)
        else:
            self._json(404, {"error": "not found"})

    def _handle_check(self):
        try:
            payload = self._read_json_body()
        except Exception:
            self._json(400, {"error": "invalid request body"})
            return

        ips = parse_ips(payload.get("ips") or "")
        if not ips:
            self._json(400, {"error": "请输入至少一个 IP"})
            return

        force = bool(payload.get("force"))
        history_map = {}
        if not force:
            for e in load_history():
                if e["ip"] not in history_map:
                    history_map[e["ip"]] = e
        results = list(POOL.map(lambda ip: check_one(ip, force=force, history_map=history_map), ips))

        records = []
        for r in results:
            if not r.get("ok") or r.get("fromHistory"):
                continue  # already represented by the history entry it matched
            if r.get("brief"):
                records.append({
                    "ip": r["ip"], "location": "-", "level": "unknown", "label": "跳过检测",
                    "score": 0, "whitelisted": r.get("whitelisted", False),
                    "blocked": r.get("blocked", False), "ts": None,
                    "geo": None, "reasons": [], "hits": [],
                })
            else:
                records.append({
                    "ip": r["ip"], "location": r.get("location", "?"), "level": r.get("level", "unknown"),
                    "label": r.get("label", "未知"), "score": r.get("score", 0),
                    "whitelisted": r.get("whitelisted", False), "blocked": r.get("blocked", False),
                    "ts": None,
                    "geo": r.get("geo"), "reasons": r.get("reasons", []), "hits": r.get("hits", []),
                })
        # server-side timestamp (avoid trusting client clocks)
        now = datetime.datetime.now().isoformat(timespec="seconds")
        for rec in records:
            rec["ts"] = now
        append_history(records)

        self._json(200, {"results": results})

def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8787
    httpd = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"ipcheck web running on http://0.0.0.0:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()
