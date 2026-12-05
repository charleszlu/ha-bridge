#!/usr/bin/env python3
"""Home Assistant WebSocket bridge for Muse.

Holds a Home Assistant long-lived access token (entered by Charles only,
through the setup page) and keeps an authenticated WebSocket connection to
Home Assistant on the LAN. Exposes a small HTTPS-friendly HTTP API on
127.0.0.1:8766 (reached by Muse through a Tailscale Funnel) that translates
JSON requests into WebSocket commands. Muse authenticates with a separate
bridge API token, generated here and shown once on the setup page for
Charles to enter into Muse's Secure Vault.

Pure Python standard library: no packages to install.

Data dir (next to this file): data/
  ha_token   - Home Assistant long-lived token (mode 600)
  api_token  - bridge API token for Muse (mode 600)
"""
import base64, json, os, secrets, socket, struct, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
HA_HOST = os.environ.get("HA_HOST", "homeassistant.local")
HA_PORT = int(os.environ.get("HA_PORT", "80"))
HA_PATH = "/api/websocket"
API_BIND, API_PORT = os.environ.get("API_BIND", "127.0.0.1"), int(os.environ.get("API_PORT", "8766"))
ADMIN_PORT = int(os.environ.get("ADMIN_PORT", "8767"))
ADMIN_BINDS = os.environ.get("ADMIN_BINDS", "127.0.0.1").split(",")
MAX_EVENTS = 1000

def read_secret(name):
    try:
        with open(os.path.join(DATA_DIR, name)) as f:
            return f.read().strip()
    except OSError:
        return ""

def write_secret(name, value):
    os.makedirs(DATA_DIR, exist_ok=True)
    path = os.path.join(DATA_DIR, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(value.strip())
    os.chmod(path, 0o600)

# ---------------- WebSocket client (stdlib) ----------------

class WSClient:
    def __init__(self):
        self.sock = None
        self.rbuf = b""
        self.send_lock = threading.Lock()
        self.state_lock = threading.Lock()
        self.connected = False
        self.auth_state = "pending"  # pending | ok | failed
        self.next_id = 1
        self.id_lock = threading.Lock()
        self.pending = {}            # id -> [threading.Event, holder dict]
        self.events = []             # [{seq, id, event}]
        self.event_seq = 0
        self.events_lock = threading.Lock()

    # -- framing --
    def _read(self, n):
        while len(self.rbuf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("ws closed")
            self.rbuf += chunk
        out, self.rbuf = self.rbuf[:n], self.rbuf[n:]
        return out

    def _read_msg(self):
        payload = b""
        while True:
            h = self._read(2)
            fin, op = h[0] & 0x80, h[0] & 0x0F
            ln = h[1] & 0x7F
            if ln == 126:
                ln = struct.unpack(">H", self._read(2))[0]
            elif ln == 127:
                ln = struct.unpack(">Q", self._read(8))[0]
            if h[1] & 0x80:
                mk = self._read(4)
                data = bytes(b ^ mk[i % 4] for i, b in enumerate(self._read(ln)))
            else:
                data = self._read(ln)
            if op == 9:
                self._send_frame(10, data)
                continue
            if op == 8:
                raise ConnectionError("ws close frame")
            if op in (0, 1, 2):
                payload += data
                if fin:
                    return payload.decode("utf-8", errors="replace")

    def _send_frame(self, op, data):
        if isinstance(data, str):
            data = data.encode()
        mask = os.urandom(4)
        header = bytearray([0x80 | op])
        n = len(data)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126); header += struct.pack(">H", n)
        else:
            header.append(0x80 | 127); header += struct.pack(">Q", n)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        with self.send_lock:
            self.sock.sendall(bytes(header) + mask + masked)

    def send_json(self, obj):
        self._send_frame(1, json.dumps(obj))

    # -- lifecycle --
    def connect_once(self):
        token = read_secret("ha_token")
        if not token:
            raise ConnectionError("no ha_token configured")
        raw = socket.create_connection((HA_HOST, HA_PORT), timeout=15)
        raw.settimeout(30)
        key = base64.b64encode(os.urandom(16)).decode()
        raw.sendall((f"GET {HA_PATH} HTTP/1.1\r\nHost: {HA_HOST}:{HA_PORT}\r\n"
                     "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                     f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = raw.recv(4096)
            if not chunk:
                raise ConnectionError("handshake closed")
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        if b"101" not in head.split(b"\r\n")[0]:
            raise ConnectionError("handshake refused: " + head.split(b"\r\n")[0].decode(errors="replace"))
        self.sock = raw
        self.rbuf = rest
        msg = json.loads(self._read_msg())
        if msg.get("type") != "auth_required":
            raise ConnectionError("unexpected first message: " + str(msg.get("type")))
        self.send_json({"type": "auth", "access_token": token})
        msg = json.loads(self._read_msg())
        if msg.get("type") == "auth_invalid":
            with self.state_lock:
                self.auth_state = "failed"
            raise ConnectionError("ha auth_invalid")
        if msg.get("type") != "auth_ok":
            raise ConnectionError("unexpected auth reply: " + str(msg.get("type")))
        with self.state_lock:
            self.connected = True
            self.auth_state = "ok"
        raw.settimeout(None)

    def run_forever(self):
        backoff = 2
        while True:
            try:
                self.connect_once()
                backoff = 2
                while True:
                    msg = json.loads(self._read_msg())
                    self.dispatch(msg)
            except Exception as e:
                print(f"[bridge] ws loop: {e}", flush=True)
            with self.state_lock:
                self.connected = False
                if self.auth_state == "ok":
                    self.auth_state = "pending"
            for ev, holder in list(self.pending.values()):
                holder["error"] = "ha websocket disconnected"
                ev.set()
            self.pending.clear()
            try:
                if self.sock:
                    self.sock.close()
            except OSError:
                pass
            self.sock = None
            time.sleep(backoff)
            backoff = min(backoff * 2, 30)

    def dispatch(self, msg):
        mid = msg.get("id")
        if msg.get("type") == "event" and mid is not None:
            with self.events_lock:
                self.event_seq += 1
                self.events.append({"seq": self.event_seq, "id": mid, "event": msg.get("event")})
                if len(self.events) > MAX_EVENTS:
                    self.events = self.events[-MAX_EVENTS:]
            return
        if mid is not None and mid in self.pending:
            ev, holder = self.pending.pop(mid)
            holder["result"] = msg
            ev.set()

    def command(self, payload, timeout=30):
        deadline = time.time() + 10
        while True:
            with self.state_lock:
                ok = self.connected and self.auth_state == "ok"
            if ok:
                break
            if time.time() > deadline:
                raise ConnectionError("ha websocket not connected")
            time.sleep(0.25)
        with self.id_lock:
            cid = self.next_id
            self.next_id += 1
        ev = threading.Event()
        holder = {}
        self.pending[cid] = (ev, holder)
        body = dict(payload)
        body["id"] = cid
        try:
            self.send_json(body)
        except Exception:
            self.pending.pop(cid, None)
            raise
        if not ev.wait(timeout):
            self.pending.pop(cid, None)
            raise TimeoutError("ha command timed out")
        if "error" in holder:
            raise ConnectionError(holder["error"])
        return holder["result"]

WS = WSClient()

# ---------------- HTTP API ----------------

def api_authed(handler):
    token = read_secret("api_token")
    if not token:
        return False
    given = handler.headers.get("Authorization", "")
    return secrets.compare_digest(given, f"Bearer {token}")

class APIHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        print("[api] " + (fmt % args), flush=True)

    def _json(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/health":
            return self._json(200, {"status": "up"})
        if not api_authed(self):
            return self._json(401, {"error": "unauthorized"})
        if path == "/status":
            with WS.state_lock:
                st = {"ha_connected": WS.connected, "ha_auth": WS.auth_state}
            return self._json(200, st)
        if path == "/events":
            qs = parse_qs(urlparse(self.path).query)
            since = int(qs.get("since", ["0"])[0] or 0)
            with WS.events_lock:
                evs = [e for e in WS.events if e["seq"] > since]
                latest = WS.event_seq
            return self._json(200, {"events": evs, "latest": latest})
        return self._json(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        if path != "/command":
            return self._json(404, {"error": "not found"})
        if not api_authed(self):
            return self._json(401, {"error": "unauthorized"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if n > 5_000_000:
                return self._json(413, {"error": "body too large"})
            payload = json.loads(self.rfile.read(n) or b"{}")
            if not isinstance(payload, dict) or "type" not in payload:
                return self._json(400, {"error": "body must be a JSON object with a type"})
            result = WS.command(payload)
            return self._json(200, result)
        except TimeoutError:
            return self._json(504, {"error": "ha command timed out"})
        except ConnectionError as e:
            return self._json(502, {"error": str(e)})
        except Exception as e:
            return self._json(500, {"error": f"{type(e).__name__}: {e}"})

# ---------------- Setup page (tailnet/LAN only, self-disabling) ----------------

SETUP_HTML = """<!doctype html><title>HA Bridge setup</title>
<body style="font-family:sans-serif;max-width:640px;margin:40px auto;padding:0 16px">
<h2>Home Assistant bridge setup</h2>
<p>Paste a Home Assistant long-lived access token (Profile &gt; Security &gt;
Long-Lived Access Tokens). It is stored only on this machine and used only to
connect to Home Assistant on the local network.</p>
<form method="post" action="/setup">
<textarea name="ha_token" rows="4" style="width:100%" required></textarea>
<p><button type="submit" style="padding:8px 16px">Save and connect</button></p>
</form>
<p id="msg">__MSG__</p>
</body>"""

DONE_HTML = """<!doctype html><title>HA Bridge setup</title>
<body style="font-family:sans-serif;max-width:640px;margin:40px auto;padding:0 16px">
<h2>Connected</h2>
<p>Home Assistant authentication succeeded. This setup page is now disabled.</p>
<p>Bridge API token (enter this into the Secure Vault card Muse sent you):</p>
<pre style="background:#eee;padding:12px;white-space:pre-wrap;word-break:break-all">__APITOKEN__</pre>
</body>"""

class AdminHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print("[admin] " + (fmt % args), flush=True)

    def _html(self, code, text):
        data = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if urlparse(self.path).path != "/":
            self._html(404, "not found")
            return
        with WS.state_lock:
            auth = WS.auth_state
        if read_secret("ha_token") and auth == "ok":
            self._html(200, DONE_HTML.replace("__APITOKEN__", read_secret("api_token")))
        else:
            msg = "Waiting for a token." if not read_secret("ha_token") else f"Home Assistant auth: {auth}. Re-enter the token if it failed."
            self._html(200, SETUP_HTML.replace("__MSG__", msg))

    def do_POST(self):
        if urlparse(self.path).path != "/setup":
            self._html(404, "not found")
            return
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n).decode(errors="replace")
        form = parse_qs(body)
        token = (form.get("ha_token") or [""])[0].strip()
        if token:
            write_secret("ha_token", token)
            if not read_secret("api_token"):
                write_secret("api_token", secrets.token_urlsafe(32))
            # Force a reconnect so the saved token is re-tested and the
            # connection state is re-evaluated by the ws loop. (Previously
            # this reset auth_state to "pending" in place, which stuck
            # forever when the connection was already live.)
            try:
                if WS.sock:
                    WS.sock.close()
            except OSError:
                pass
        self._html(200, SETUP_HTML.replace("__MSG__", "Saved. Checking the connection, reload this page in a few seconds."))

def setup_complete():
    with WS.state_lock:
        return bool(read_secret("ha_token")) and WS.auth_state == "ok"

def admin_thread(bind):
    srv = None
    while not setup_complete():
        try:
            srv = ThreadingHTTPServer((bind, ADMIN_PORT), AdminHandler)
            break
        except OSError:
            time.sleep(5)
    if srv is None:
        return
    print(f"[admin] setup page on {bind}:{ADMIN_PORT}", flush=True)
    while not setup_complete():
        srv.handle_request()
    srv.server_close()
    print(f"[admin] setup complete, admin listener on {bind} closed", flush=True)

def main():
    os.makedirs(DATA_DIR, exist_ok=True)
    threading.Thread(target=WS.run_forever, daemon=True).start()
    for bind in ADMIN_BINDS:
        threading.Thread(target=admin_thread, args=(bind,), daemon=True).start()
    print(f"[api] listening on {API_BIND}:{API_PORT}", flush=True)
    ThreadingHTTPServer((API_BIND, API_PORT), APIHandler).serve_forever()

if __name__ == "__main__":
    main()
