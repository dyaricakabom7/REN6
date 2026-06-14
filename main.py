import asyncio
import json
import os
import hashlib
import secrets
import time
from datetime import datetime
from urllib.parse import quote
from collections import deque, defaultdict

from fastapi import FastAPI, Request, HTTPException, WebSocket, WebSocketDisconnect, Depends
from fastapi.responses import Response, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
import uvicorn
import httpx
import logging
import psutil

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("REN-Gateway")

app = FastAPI(title="REN Gateway", docs_url=None, redoc_url=None)

CONFIG = {
    "port": int(os.environ.get("PORT", 8000)),
    "secret": os.environ.get("SECRET_KEY", secrets.token_urlsafe(32)),
}

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

connections: dict = {}
connection_sockets: dict = {}
stats = {"total_bytes": 0, "total_requests": 0, "total_errors": 0, "start_time": time.time()}
error_logs: deque = deque(maxlen=50)
hourly_traffic: dict = defaultdict(int)
http_client: httpx.AsyncClient | None = None

LINKS: dict = {}
LINKS_LOCK = asyncio.Lock()

SESSION_COOKIE = "ren_session"
SESSION_TTL = 60 * 60 * 24 * 7

def hash_password(pw: str) -> str:
    return hashlib.sha256(f"{pw}{CONFIG['secret']}".encode()).hexdigest()

AUTH = {"password_hash": hash_password(os.environ.get("ADMIN_PASSWORD", "admin"))}
SESSIONS: dict = {}
SESSIONS_LOCK = asyncio.Lock()

async def create_session() -> str:
    token = secrets.token_urlsafe(32)
    async with SESSIONS_LOCK:
        SESSIONS[token] = time.time() + SESSION_TTL
    return token

async def is_valid_session(token: str | None) -> bool:
    if not token:
        return False
    async with SESSIONS_LOCK:
        exp = SESSIONS.get(token)
        if exp is None or exp < time.time():
            SESSIONS.pop(token, None)
            return False
        return True

async def destroy_session(token: str | None):
    if token:
        async with SESSIONS_LOCK:
            SESSIONS.pop(token, None)

async def require_auth(request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    if not await is_valid_session(token):
        raise HTTPException(status_code=401, detail="unauthorized")
    return token

async def keep_alive():
    while True:
        await asyncio.sleep(600)
        try:
            domain = get_domain()
            if domain and domain != "localhost":
                async with httpx.AsyncClient(timeout=10.0) as client:
                    await client.get(f"https://{domain}/health")
                logger.info("Keep-alive ping sent")
        except Exception:
            pass

@app.on_event("startup")
async def startup():
    global http_client
    limits = httpx.Limits(max_connections=500, max_keepalive_connections=100)
    timeout = httpx.Timeout(30.0, connect=10.0)
    http_client = httpx.AsyncClient(limits=limits, timeout=timeout, follow_redirects=True)
    logger.info(f"REN Gateway started on port {CONFIG['port']}")
    asyncio.create_task(keep_alive())

@app.on_event("shutdown")
async def shutdown():
    if http_client:
        await http_client.aclose()

def get_domain() -> str:
    return os.environ.get("RENDER_EXTERNAL_URL", os.environ.get("RAILWAY_PUBLIC_DOMAIN", "localhost")).replace("https://", "").replace("http://", "")

def generate_uuid(seed: str | None = None) -> str:
    if seed is None:
        return str(secrets.token_hex(16))[:8] + "-" + secrets.token_hex(2) + "-" + secrets.token_hex(2) + "-" + secrets.token_hex(2) + "-" + secrets.token_hex(6)
    h = hashlib.sha256(f"{seed}{CONFIG['secret']}".encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"

def generate_vless_link(uuid: str, remark: str = "REN") -> str:
    domain = get_domain()
    path = f"/ws/{uuid}"
    params = {
        "encryption": "none",
        "security": "tls",
        "type": "ws",
        "host": domain,
        "path": path,
        "sni": domain,
        "fp": "chrome",
        "alpn": "http/1.1",
    }
    query = "&".join(f"{k}={quote(str(v))}" for k, v in params.items())
    return f"vless://{uuid}@{domain}:443?{query}#{quote(remark)}"

def uptime() -> str:
    secs = int(time.time() - stats["start_time"])
    h, m, s = secs // 3600, (secs % 3600) // 60, secs % 60
    return f"{h:02d}:{m:02d}:{s:02d}"

def parse_size_to_bytes(value: float, unit: str) -> int:
    unit = unit.upper()
    if unit == "GB": return int(value * 1024 * 1024 * 1024)
    if unit == "MB": return int(value * 1024 * 1024)
    if unit == "KB": return int(value * 1024)
    return int(value)

async def ensure_default_link():
    async with LINKS_LOCK:
        if not LINKS:
            uid = generate_uuid("default")
            LINKS[uid] = {"label": "Default", "limit_bytes": 0, "used_bytes": 0, "created_at": datetime.now().isoformat(), "active": True}

async def close_connections_for_link(uid: str):
    to_close = [cid for cid, info in connections.items() if info.get("uuid") == uid]
    for cid in to_close:
        ws = connection_sockets.get(cid)
        if ws:
            try:
                await ws.close(code=1000, reason="link deleted")
            except Exception:
                pass
        connections.pop(cid, None)
        connection_sockets.pop(cid, None)

@app.get("/")
async def root():
    return {"service": "REN Gateway", "version": "1.0", "status": "active", "domain": get_domain()}

@app.get("/health")
async def health():
    return {"status": "ok", "connections": len(connections), "uptime": uptime()}

@app.post("/api/login")
async def api_login(request: Request):
    body = await request.json()
    password = str(body.get("password") or "")
    if hash_password(password) != AUTH["password_hash"]:
        raise HTTPException(status_code=401, detail="Invalid password")
    token = await create_session()
    resp = JSONResponse({"ok": True})
    resp.set_cookie(key=SESSION_COOKIE, value=token, max_age=SESSION_TTL, httponly=True, samesite="lax", path="/")
    return resp

@app.post("/api/logout")
async def api_logout(request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    await destroy_session(token)
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return resp

@app.get("/api/me")
async def api_me(request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    return {"authenticated": await is_valid_session(token)}

@app.post("/api/change-password")
async def api_change_password(request: Request, _=Depends(require_auth)):
    body = await request.json()
    current = str(body.get("current_password") or "")
    new = str(body.get("new_password") or "")
    if hash_password(current) != AUTH["password_hash"]:
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    if len(new) < 4:
        raise HTTPException(status_code=400, detail="Password must be at least 4 characters")
    AUTH["password_hash"] = hash_password(new)
    current_token = request.cookies.get(SESSION_COOKIE)
    async with SESSIONS_LOCK:
        SESSIONS.clear()
        if current_token:
            SESSIONS[current_token] = time.time() + SESSION_TTL
    return {"ok": True}

@app.get("/stats")
async def get_stats(_=Depends(require_auth)):
    return {
        "active_connections": len(connections),
        "total_traffic_mb": round(stats["total_bytes"] / (1024 * 1024), 2),
        "total_requests": stats["total_requests"],
        "total_errors": stats["total_errors"],
        "uptime": uptime(),
        "timestamp": datetime.now().isoformat(),
        "recent_errors": list(error_logs)[-10:],
        "links_count": len(LINKS),
        "domain": get_domain(),
        "cpu_percent": psutil.cpu_percent(interval=0.1),
        "memory_percent": psutil.virtual_memory().percent,
    }

@app.post("/api/links")
async def create_link(request: Request, _=Depends(require_auth)):
    body = await request.json()
    label = (body.get("label") or "New Link").strip()[:60]
    limit_value = float(body.get("limit_value") or 0)
    limit_unit = body.get("limit_unit") or "GB"
    limit_bytes = 0 if limit_value <= 0 else parse_size_to_bytes(limit_value, limit_unit)
    uid = generate_uuid()
    async with LINKS_LOCK:
        LINKS[uid] = {"label": label, "limit_bytes": limit_bytes, "used_bytes": 0, "created_at": datetime.now().isoformat(), "active": True}
    return {"uuid": uid, "label": label, "limit_bytes": limit_bytes, "used_bytes": 0, "active": True, "created_at": LINKS[uid]["created_at"], "vless_link": generate_vless_link(uid, remark=f"REN-{label}")}

@app.get("/api/links")
async def list_links(_=Depends(require_auth)):
    result = []
    async with LINKS_LOCK:
        for uid, data in LINKS.items():
            result.append({"uuid": uid, "label": data["label"], "limit_bytes": data["limit_bytes"], "used_bytes": data["used_bytes"], "active": data["active"], "created_at": data["created_at"], "vless_link": generate_vless_link(uid, remark=f"REN-{data['label']}")})
    result.sort(key=lambda x: x["created_at"], reverse=True)
    return {"links": result}

@app.patch("/api/links/{uid}")
async def toggle_link(uid: str, request: Request, _=Depends(require_auth)):
    body = await request.json()
    async with LINKS_LOCK:
        if uid not in LINKS:
            raise HTTPException(status_code=404, detail="link not found")
        if "active" in body:
            LINKS[uid]["active"] = bool(body["active"])
        if "limit_value" in body:
            limit_value = float(body.get("limit_value") or 0)
            limit_unit = body.get("limit_unit") or "GB"
            LINKS[uid]["limit_bytes"] = 0 if limit_value <= 0 else parse_size_to_bytes(limit_value, limit_unit)
        if "reset_usage" in body and body["reset_usage"]:
            LINKS[uid]["used_bytes"] = 0
        if "label" in body:
            LINKS[uid]["label"] = str(body["label"])[:60]
    return {"ok": True}

@app.delete("/api/links/{uid}")
async def delete_link(uid: str, _=Depends(require_auth)):
    async with LINKS_LOCK:
        LINKS.pop(uid, None)
    await close_connections_for_link(uid)
    return {"ok": True}

RELAY_BUF = 64 * 1024

async def parse_vless_header(first_chunk: bytes):
    if len(first_chunk) < 24:
        raise ValueError("chunk too small")
    pos = 0
    pos += 1; pos += 16
    addon_len = first_chunk[pos]; pos += 1; pos += addon_len
    command = first_chunk[pos]; pos += 1
    port = int.from_bytes(first_chunk[pos:pos + 2], "big"); pos += 2
    addr_type = first_chunk[pos]; pos += 1
    if addr_type == 1:
        addr_bytes = first_chunk[pos:pos + 4]; pos += 4
        address = ".".join(str(b) for b in addr_bytes)
    elif addr_type == 2:
        domain_len = first_chunk[pos]; pos += 1
        address = first_chunk[pos:pos + domain_len].decode("utf-8", errors="ignore"); pos += domain_len
    elif addr_type == 3:
        addr_bytes = first_chunk[pos:pos + 16]; pos += 16
        address = ":".join(f"{addr_bytes[i]:02x}{addr_bytes[i+1]:02x}" for i in range(0, 16, 2))
    else:
        raise ValueError(f"unknown address type: {addr_type}")
    return command, address, port, first_chunk[pos:]

async def check_quota(uid: str, extra_bytes: int) -> bool:
    async with LINKS_LOCK:
        link = LINKS.get(uid)
        if link is None: return False
        if not link["active"]: return False
        if link["limit_bytes"] == 0: return True
        return (link["used_bytes"] + extra_bytes) <= link["limit_bytes"]

async def add_usage(uid: str, n: int):
    async with LINKS_LOCK:
        if uid in LINKS:
            LINKS[uid]["used_bytes"] += n

async def ws_to_tcp(websocket: WebSocket, writer: asyncio.StreamWriter, conn_id: str, link_uid: str):
    try:
        while True:
            msg = await websocket.receive()
            if msg["type"] == "websocket.disconnect": break
            data = msg.get("bytes") or (msg.get("text") or "").encode()
            if not data: continue
            size = len(data)
            if not await check_quota(link_uid, size):
                await websocket.close(code=1008, reason="quota exceeded"); break
            stats["total_bytes"] += size; stats["total_requests"] += 1
            connections[conn_id]["bytes"] += size
            hourly_traffic[datetime.now().strftime("%H:00")] += size
            await add_usage(link_uid, size)
            writer.write(data); await writer.drain()
    except WebSocketDisconnect: pass
    finally:
        try: writer.write_eof()
        except: pass

async def tcp_to_ws(websocket: WebSocket, reader: asyncio.StreamReader, conn_id: str, link_uid: str):
    first = True
    try:
        while True:
            data = await reader.read(RELAY_BUF)
            if not data: break
            size = len(data)
            if not await check_quota(link_uid, size):
                await websocket.close(code=1008, reason="quota exceeded"); break
            stats["total_bytes"] += size
            connections[conn_id]["bytes"] += size
            hourly_traffic[datetime.now().strftime("%H:00")] += size
            await add_usage(link_uid, size)
            await websocket.send_bytes((b"\x00\x00" + data) if first else data)
            first = False
    except: pass

@app.websocket("/ws/{uuid}")
async def websocket_tunnel(websocket: WebSocket, uuid: str):
    await ensure_default_link()
    await websocket.accept()
    conn_id = secrets.token_urlsafe(8)
    connections[conn_id] = {"uuid": uuid, "connected_at": datetime.now().isoformat(), "bytes": 0}
    connection_sockets[conn_id] = websocket
    writer = None
    try:
        if not await check_quota(uuid, 0):
            await websocket.close(code=1008, reason="quota exceeded or link deleted"); return
        first_msg = await asyncio.wait_for(websocket.receive(), timeout=15.0)
        if first_msg["type"] == "websocket.disconnect": return
        first_chunk = first_msg.get("bytes") or (first_msg.get("text") or "").encode()
        if not first_chunk: return
        command, address, port, initial_payload = await parse_vless_header(first_chunk)
        size = len(first_chunk)
        stats["total_bytes"] += size; stats["total_requests"] += 1
        connections[conn_id]["bytes"] += size
        hourly_traffic[datetime.now().strftime("%H:00")] += size
        await add_usage(uuid, size)
        reader, writer = await asyncio.wait_for(asyncio.open_connection(address, port), timeout=10.0)
        if initial_payload:
            p_size = len(initial_payload)
            stats["total_bytes"] += p_size
            connections[conn_id]["bytes"] += p_size
            hourly_traffic[datetime.now().strftime("%H:00")] += p_size
            await add_usage(uuid, p_size)
            writer.write(initial_payload); await writer.drain()
        task_up = asyncio.create_task(ws_to_tcp(websocket, writer, conn_id, uuid))
        task_down = asyncio.create_task(tcp_to_ws(websocket, reader, conn_id, uuid))
        done, pending = await asyncio.wait({task_up, task_down}, return_when=asyncio.FIRST_COMPLETED)
        for t in pending: t.cancel()
    except WebSocketDisconnect: pass
    except Exception as exc:
        stats["total_errors"] += 1
        error_logs.append({"error": str(exc), "time": datetime.now().isoformat()})
    finally:
        if writer:
            try: writer.close()
            except: pass
        connections.pop(conn_id, None)
        connection_sockets.pop(conn_id, None)


LOGIN_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>REN Gateway</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
:root{--bg:#0d1117;--bg2:#161b22;--bg3:#21262d;--border:#30363d;--text:#e6edf3;--text2:#8b949e;--primary:#3b82f6;--primary2:#60a5fa;--red:#f85149;--radius:12px}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center;background:var(--bg);color:var(--text)}
.login-page{width:100%;max-width:400px;padding:0 20px}
.login-card{background:var(--bg2);border:1px solid var(--border);border-radius:20px;padding:40px 32px 32px;position:relative;overflow:hidden}
.login-card::before{content:'';position:absolute;top:0;left:0;right:0;height:3px;background:linear-gradient(90deg,var(--primary),#a855f7,var(--primary))}
.brand{text-align:center;margin-bottom:32px}
.brand-icon{width:56px;height:56px;background:linear-gradient(135deg,var(--primary),#a855f7);border-radius:16px;display:inline-flex;align-items:center;justify-content:center;font-size:24px;font-weight:800;color:#fff;margin-bottom:16px;box-shadow:0 8px 24px rgba(59,130,246,0.3)}
.brand h1{font-size:22px;font-weight:700;color:var(--text)}
.brand p{font-size:13px;color:var(--text2);margin-top:4px}
.form-group{margin-bottom:20px}
.form-group label{display:block;font-size:13px;font-weight:600;color:var(--text2);margin-bottom:8px}
.form-group input{width:100%;padding:12px 16px;background:var(--bg);border:1px solid var(--border);border-radius:var(--radius);color:var(--text);font-size:14px;font-family:inherit;outline:none;transition:border-color .2s}
.form-group input:focus{border-color:var(--primary)}
.form-group input::placeholder{color:#484f58}
.login-btn{width:100%;padding:12px;background:var(--primary);border:none;border-radius:var(--radius);color:#fff;font-size:14px;font-weight:600;font-family:inherit;cursor:pointer;transition:opacity .2s}
.login-btn:hover{opacity:.9}
.error-msg{background:rgba(248,81,73,0.1);border:1px solid rgba(248,81,73,0.3);color:#f85149;padding:12px;border-radius:var(--radius);font-size:13px;display:none;margin-bottom:20px;text-align:center}
.error-msg.show{display:block}
.lang-switch{position:fixed;top:16px;right:16px;display:flex;gap:2px;background:var(--bg2);border:1px solid var(--border);border-radius:8px;padding:3px}
.lang-btn{padding:6px 14px;border:none;border-radius:6px;font-family:inherit;font-size:12px;font-weight:600;cursor:pointer;background:transparent;color:var(--text2);transition:all .2s}
.lang-btn.active{background:var(--primary);color:#fff}
</style>
</head>
<body>
<div class="lang-switch">
  <button class="lang-btn active" onclick="setLang('en')">EN</button>
  <button class="lang-btn" onclick="setLang('fa')">FA</button>
</div>
<div class="login-page">
  <div class="login-card">
    <div class="brand">
      <div class="brand-icon">R</div>
      <h1>REN Gateway</h1>
      <p>v1.0</p>
    </div>
    <div class="error-msg" id="err-box"></div>
    <form id="login-form">
      <div class="form-group">
        <label data-en="Password" data-fa="رمز عبور">Password</label>
        <input type="password" id="password" placeholder="Enter password..." autofocus>
      </div>
      <button type="submit" class="login-btn" data-en="Sign In" data-fa="ورود">Sign In</button>
    </form>
  </div>
</div>
<script>
let lang='en';
function setLang(l){lang=l;document.querySelectorAll('.lang-btn').forEach(b=>b.classList.toggle('active',b.textContent.trim()===l.toUpperCase()));document.querySelectorAll('[data-en]').forEach(el=>{const v=el.getAttribute('data-'+l);if(v)el.textContent=v})}
document.getElementById('login-form').addEventListener('submit',async e=>{
  e.preventDefault();const err=document.getElementById('err-box');err.classList.remove('show');
  try{
    const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:document.getElementById('password').value})});
    if(!r.ok){const d=await r.json().catch(()=>({}));throw new Error(d.detail||'Failed');}
    location.href='/dashboard';
  }catch(e){err.textContent=e.message;err.classList.add('show')}
});
</script>
</body>
</html>"""


DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>REN Gateway</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.js"></script>
<style>
*{margin:0;padding:0;box-sizing:border-box}
:root{--bg:#1a1b1f;--bg2:#23252b;--bg3:#2d2f37;--bg4:#353740;--border:rgba(255,255,255,0.08);--border2:rgba(255,255,255,0.12);--text:rgba(255,255,255,0.92);--text2:rgba(255,255,255,0.55);--text3:rgba(255,255,255,0.35);--primary:#3b82f6;--primary2:#60a5fa;--primary-dim:rgba(59,130,246,0.12);--green:#22c55e;--green-dim:rgba(34,197,94,0.12);--red:#ef4444;--red-dim:rgba(239,68,68,0.12);--yellow:#eab308;--radius:12px;--radius-sm:8px}
html,body{height:100%}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif;background:var(--bg);color:var(--text);min-height:100vh;display:flex}
::-webkit-scrollbar{width:6px}::-webkit-scrollbar-track{background:transparent}::-webkit-scrollbar-thumb{background:var(--bg4);border-radius:3px}

.sidebar{width:220px;background:var(--bg);border-right:1px solid var(--border);display:flex;flex-direction:column;position:fixed;left:0;top:0;bottom:0;z-index:100}
.sidebar-brand{padding:16px;border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between}
.sidebar-brand-left{display:flex;align-items:center;gap:12px}
.sidebar-brand-left .icon{width:36px;height:36px;background:linear-gradient(135deg,var(--primary),#a855f7);border-radius:10px;display:flex;align-items:center;justify-content:center;font-weight:800;color:#fff;font-size:16px}
.sidebar-brand-left .name{font-size:16px;font-weight:700;color:var(--text)}
.sidebar-collapse{background:none;border:1px solid var(--border);color:var(--text2);width:28px;height:28px;border-radius:6px;cursor:pointer;display:flex;align-items:center;justify-content:center;font-size:14px;transition:all .2s}
.sidebar-collapse:hover{background:var(--bg3);color:var(--text)}
.sidebar-nav{flex:1;padding:8px;overflow-y:auto}
.nav-section{font-size:11px;font-weight:600;color:var(--text3);text-transform:uppercase;letter-spacing:.06em;padding:16px 12px 6px}
.nav-item{display:flex;align-items:center;gap:12px;padding:10px 12px;margin:1px 0;border-radius:var(--radius-sm);color:var(--text2);font-size:13px;font-weight:500;cursor:pointer;transition:all .15s;text-decoration:none}
.nav-item:hover{background:color-mix(in srgb,var(--primary) 10%,transparent);color:var(--text)}
.nav-item.active{background:color-mix(in srgb,var(--primary) 20%,transparent);color:var(--primary2)}
.nav-icon{width:20px;text-align:center;font-size:15px;flex-shrink:0}
.nav-badge{margin-left:auto;background:var(--bg4);color:var(--text3);font-size:11px;padding:2px 8px;border-radius:10px;font-weight:600}
.sidebar-footer{padding:12px;border-top:1px solid var(--border)}
.sidebar-footer .logout-btn{width:100%;padding:8px;background:none;border:1px solid var(--border);border-radius:var(--radius-sm);color:var(--text2);font-family:inherit;font-size:12px;font-weight:500;cursor:pointer;transition:all .2s;display:flex;align-items:center;justify-content:center;gap:6px}
.sidebar-footer .logout-btn:hover{background:var(--red-dim);border-color:rgba(239,68,68,0.3);color:#f87171}
.sidebar-footer .lang-toggle{display:flex;gap:2px;background:var(--bg2);border-radius:var(--radius-sm);padding:3px;margin-bottom:8px;border:1px solid var(--border)}
.sidebar-footer .lang-btn{flex:1;padding:6px;border:none;border-radius:6px;font-family:inherit;font-size:11px;font-weight:600;cursor:pointer;background:transparent;color:var(--text3);transition:all .2s}
.sidebar-footer .lang-btn.active{background:var(--primary);color:#fff}
.sidebar-footer .version{font-size:11px;color:var(--text3);text-align:center;margin-top:8px}

.main{margin-left:220px;flex:1;padding:20px 24px 40px;min-height:100vh}
.page{display:none}.page.active{display:block;animation:fadeIn .25s ease}
@keyframes fadeIn{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:none}}

.page-header{margin-bottom:20px;display:flex;align-items:center;justify-content:space-between}
.page-title{font-size:20px;font-weight:700;color:var(--text)}
.page-sub{font-size:13px;color:var(--text3);margin-top:4px}

.stats-row{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:20px}
.stat-card{background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius);padding:16px 20px}
.stat-label{font-size:12px;color:var(--text3);font-weight:500;margin-bottom:8px}
.stat-value{font-size:24px;font-weight:700;color:var(--text)}
.stat-unit{font-size:13px;font-weight:400;color:var(--text3)}

.card{background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius);padding:20px;margin-bottom:16px}
.card-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:16px}
.card-title{font-size:14px;font-weight:600;display:flex;align-items:center;gap:8px}

.btn{font-family:inherit;font-size:13px;font-weight:500;border-radius:var(--radius-sm);padding:8px 16px;cursor:pointer;display:inline-flex;align-items:center;gap:6px;border:none;transition:all .2s}
.btn-primary{background:var(--primary);color:#fff}
.btn-primary:hover{opacity:.9}
.btn-secondary{background:var(--bg3);color:var(--text2);border:1px solid var(--border)}
.btn-secondary:hover{background:var(--bg4);color:var(--text)}
.btn-danger{background:var(--red-dim);color:#f87171;border:1px solid rgba(239,68,68,0.2)}
.btn-danger:hover{background:rgba(239,68,68,0.2)}
.btn-sm{padding:5px 10px;font-size:12px}
.btn:disabled{opacity:.5;cursor:not-allowed}

.grid-2{display:grid;grid-template-columns:1fr 1fr;gap:16px}

.table-wrap{overflow-x:auto}
.table{width:100%;border-collapse:collapse;border-radius:var(--radius);overflow:hidden}
.table th{text-align:left;font-size:12px;font-weight:600;color:var(--text3);padding:10px 12px;background:var(--bg3);border-bottom:1px solid var(--border)}
.table td{padding:10px 12px;border-bottom:1px solid var(--border);font-size:13px;vertical-align:middle}
.table tr:last-child td{border-bottom:none}
.table tr:hover td{background:rgba(59,130,246,0.03)}
.uuid-badge{font-family:'SF Mono',Monaco,Consolas,monospace;font-size:11px;color:var(--primary2);background:var(--primary-dim);padding:3px 8px;border-radius:var(--radius-sm)}

.usage-pill{display:flex;align-items:center;gap:8px;padding:3px 10px;border-radius:999px;background:var(--bg3);font-size:12px;color:var(--text2)}
.usage-pill .used{color:var(--text);font-weight:600}
.usage-pill .bar{flex:1;height:4px;background:var(--bg);border-radius:2px;min-width:60px}
.usage-pill .fill{height:100%;border-radius:2px;transition:width .3s}
.usage-pill .limit{color:var(--text3)}

.toggle{width:36px;height:20px;border-radius:12px;background:var(--bg4);position:relative;cursor:pointer;transition:.2s;border:none}
.toggle::after{content:'';position:absolute;width:14px;height:14px;border-radius:50%;background:#fff;top:3px;left:3px;transition:.2s;box-shadow:0 1px 3px rgba(0,0,0,.2)}
.toggle.on{background:var(--green)}.toggle.on::after{left:19px}

.status-item{display:flex;align-items:center;justify-content:space-between;padding:12px 0;border-bottom:1px solid var(--border)}
.status-item:last-child{border-bottom:none}
.status-key{color:var(--text2);font-size:13px;display:flex;align-items:center;gap:8px}
.status-val{color:var(--text);font-weight:600;font-size:13px}

.form-group{display:flex;flex-direction:column;gap:6px;margin-bottom:14px}
.form-label{font-size:12px;font-weight:500;color:var(--text2)}
.form-input,.form-select{padding:8px 12px;border-radius:var(--radius-sm);border:1px solid var(--border);font-family:inherit;font-size:13px;outline:none;color:var(--text);background:var(--bg);transition:border-color .2s}
.form-input:focus,.form-select:focus{border-color:var(--primary)}
.form-select option{background:var(--bg2);color:var(--text)}

.form-row{display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end}
.form-row .form-group{margin-bottom:0;flex:1;min-width:120px}

.empty{text-align:center;padding:40px 16px;color:var(--text3)}
.empty-icon{font-size:36px;margin-bottom:10px;opacity:.4}

.inbounds-toolbar{display:flex;align-items:center;gap:8px;margin-bottom:16px;flex-wrap:wrap}
.search-box{flex:1;min-width:200px;position:relative}
.search-box input{width:100%;padding:8px 12px 8px 34px;background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius-sm);color:var(--text);font-size:13px;font-family:inherit;outline:none;transition:border-color .2s}
.search-box input:focus{border-color:var(--primary)}
.search-box::before{content:'\u2315';position:absolute;left:10px;top:50%;transform:translateY(-50%);color:var(--text3);font-size:14px}
.filter-chips{display:flex;gap:4px;padding:4px 6px;background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius-sm)}
.chip{padding:5px 12px;border-radius:6px;font-size:12px;font-weight:500;color:var(--text3);cursor:pointer;border:none;background:none;transition:all .2s;font-family:inherit}
.chip.active{background:var(--primary);color:#fff}
.chip:hover:not(.active){background:var(--bg3);color:var(--text)}

.inbound-cards{display:none;flex-direction:column;gap:8px}
.inbound-card{border:1px solid var(--border);border-radius:var(--radius);padding:12px;background:var(--bg2);display:flex;flex-direction:column;gap:8px}
.inbound-card-header{display:flex;align-items:center;justify-content:space-between}
.inbound-card-id{font-size:11px;color:var(--text3);font-weight:600}
.inbound-card-name{font-size:13px;font-weight:600;color:var(--text)}
.inbound-card-info{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.inbound-card-traffic{font-size:12px;color:var(--text2)}
.inbound-card-actions{display:flex;gap:4px;justify-content:flex-end}

.tag{display:inline-flex;align-items:center;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600;letter-spacing:.02em}
.tag-vless{background:rgba(59,130,246,0.12);color:#60a5fa;border:1px solid rgba(59,130,246,0.2)}
.tag-active{background:rgba(34,197,94,0.1);color:#22c55e;border:1px solid rgba(34,197,94,0.2)}
.tag-disabled{background:var(--red-dim);color:#f87171;border:1px solid rgba(239,68,68,0.2)}

.detail-modal{max-width:600px}
.detail-section{margin-bottom:16px}
.detail-label{font-size:11px;font-weight:600;color:var(--text3);text-transform:uppercase;letter-spacing:.04em;margin-bottom:6px}
.detail-value{padding:10px 12px;background:var(--bg);border:1px solid var(--border);border-radius:var(--radius-sm);font-size:12px;color:var(--text2);word-break:break-all;font-family:'SF Mono',Monaco,Consolas,monospace;line-height:1.6}
.detail-row{display:flex;gap:16px;margin-bottom:10px}
.detail-row .detail-col{flex:1}
.detail-col .detail-label{margin-bottom:4px}
.detail-col .detail-value{padding:8px 10px;font-size:12px}
.detail-actions{display:flex;gap:6px;flex-wrap:wrap}

.sys-bar{height:6px;background:var(--bg);border-radius:3px;overflow:hidden;margin-top:6px}
.sys-bar-fill{height:100%;border-radius:3px;transition:width .4s}
.sys-bar-label{display:flex;justify-content:space-between;font-size:11px;color:var(--text3);margin-top:4px}

@media(max-width:768px){
  .inbounds-toolbar{flex-direction:column;align-items:stretch}
  .search-box{min-width:unset}
  .filter-chips{justify-content:center}
  .table-wrap{display:none}
  .inbound-cards{display:flex}
}
@media(min-width:769px){
  .inbound-cards{display:none}
}

.toast{position:fixed;bottom:20px;left:50%;transform:translateX(-50%) translateY(20px);background:var(--bg2);color:var(--text);border:1px solid var(--border);border-radius:var(--radius);padding:10px 20px;font-size:13px;opacity:0;transition:all .25s;z-index:999;display:flex;align-items:center;gap:8px;box-shadow:0 8px 24px rgba(0,0,0,0.4)}
.toast.show{opacity:1;transform:translateX(-50%) translateY(0)}
.toast.error{border-color:rgba(239,68,68,0.3);color:#f87171}

.modal-overlay{position:fixed;inset:0;background:rgba(0,0,0,0.6);z-index:200;display:none;align-items:center;justify-content:center;backdrop-filter:blur(4px)}
.modal-overlay.show{display:flex}
.modal{background:var(--bg2);border:1px solid var(--border);border-radius:16px;padding:28px;width:100%;max-width:480px;position:relative}
.modal-title{font-size:16px;font-weight:700;margin-bottom:20px}
.modal-close{position:absolute;top:12px;left:12px;background:var(--bg3);border:1px solid var(--border);color:var(--text2);width:30px;height:30px;border-radius:var(--radius-sm);cursor:pointer;font-size:14px;display:flex;align-items:center;justify-content:center}
.qr-box{text-align:center;padding:20px;background:var(--bg);border-radius:var(--radius);margin-top:12px;border:1px solid var(--border)}
.qr-box img{max-width:200px;border-radius:var(--radius-sm)}

.vless-link-box{background:var(--bg);border:1px solid var(--border);border-radius:var(--radius-sm);padding:12px;font-family:'SF Mono',Monaco,Consolas,monospace;font-size:11px;color:var(--primary2);word-break:break-all;line-height:1.6}
.vless-actions{display:flex;gap:6px;margin-top:12px;flex-wrap:wrap}

.quick-actions{display:flex;gap:6px;margin-bottom:16px;flex-wrap:wrap}
.quick-btn{padding:8px 14px;background:var(--bg3);border:1px solid var(--border);border-radius:var(--radius-sm);color:var(--text2);font-family:inherit;font-size:12px;font-weight:500;cursor:pointer;transition:all .2s;display:flex;align-items:center;gap:6px}
.quick-btn:hover{background:var(--bg4);color:var(--text);border-color:var(--border2)}

.mobile-header{display:none;position:fixed;top:0;left:0;right:0;height:48px;background:var(--bg);border-bottom:1px solid var(--border);z-index:90;align-items:center;justify-content:space-between;padding:0 16px}
.menu-toggle{background:var(--bg3);border:1px solid var(--border);color:var(--text2);width:34px;height:34px;border-radius:var(--radius-sm);display:flex;align-items:center;justify-content:center;cursor:pointer;font-size:16px}
.sidebar-overlay{display:none;position:fixed;inset:0;background:rgba(0,0,0,0.5);z-index:99}
.sidebar-overlay.show{display:block}

@media(max-width:768px){
  .sidebar{transform:translateX(-100%);width:240px}
  .sidebar.open{transform:translateX(0);box-shadow:4px 0 20px rgba(0,0,0,0.5)}
  .main{margin-left:0;padding-top:64px;padding-left:12px;padding-right:12px}
  .mobile-header{display:flex}
  .stats-row{grid-template-columns:1fr 1fr}
  .grid-2{grid-template-columns:1fr}
}
@media(max-width:480px){
  .stats-row{grid-template-columns:1fr}
}
</style>
</head>
<body>

<div class="toast" id="toast"></div>

<div class="mobile-header">
  <span style="font-weight:700;font-size:14px">REN Gateway</span>
  <button class="menu-toggle" onclick="document.getElementById('sidebar').classList.toggle('open');document.getElementById('sidebar-overlay').classList.toggle('show')">&#9776;</button>
</div>
<div class="sidebar-overlay" id="sidebar-overlay" onclick="document.getElementById('sidebar').classList.remove('open');this.classList.remove('show')"></div>

<aside class="sidebar" id="sidebar">
  <div class="sidebar-brand">
    <div class="sidebar-brand-left">
      <div class="icon">R</div>
      <div class="name">REN</div>
    </div>
    <button class="sidebar-collapse" onclick="document.getElementById('sidebar').classList.toggle('open');document.getElementById('sidebar-overlay').classList.toggle('show')" style="display:none" id="collapse-btn">&#9776;</button>
  </div>
  <nav class="sidebar-nav">
    <div class="nav-section">Main</div>
    <div class="nav-item active" data-page="dashboard"><span class="nav-icon">&#9632;</span><span data-en="Dashboard" data-fa="داشبورد">Dashboard</span></div>
    <div class="nav-item" data-page="inbounds"><span class="nav-icon">&#128279;</span><span data-en="Inbounds" data-fa="لینک‌ها">Inbounds</span><span class="nav-badge" id="links-badge">0</span></div>
    <div class="nav-item" data-page="traffic"><span class="nav-icon">&#128200;</span><span data-en="Traffic" data-fa="ترافیک">Traffic</span></div>
    <div class="nav-section">System</div>
    <div class="nav-item" data-page="security"><span class="nav-icon">&#128274;</span><span data-en="Security" data-fa="امنیت">Security</span></div>
    <div class="nav-item" data-page="settings"><span class="nav-icon">&#9881;</span><span data-en="Settings" data-fa="تنظیمات">Settings</span></div>
  </nav>
  <div class="sidebar-footer">
    <div class="lang-toggle">
      <button class="lang-btn active" onclick="setLang('en')">EN</button>
      <button class="lang-btn" onclick="setLang('fa')">FA</button>
    </div>
    <button class="logout-btn" onclick="fetch('/api/logout',{method:'POST'}).then(()=>location.href='/login')">&#10132; <span data-en="Logout" data-fa="خروج">Logout</span></button>
    <div class="version">v1.0</div>
  </div>
</aside>

<main class="main">

  <section class="page active" id="page-dashboard">
    <div class="page-header">
      <div>
        <div class="page-title" data-en="Dashboard" data-fa="داشبورد">Dashboard</div>
        <div class="page-sub" id="last-update">Updated: --</div>
      </div>
      <div style="display:flex;gap:6px">
        <button class="quick-btn" onclick="quickCreate(100,'MB')">+ <span data-en="100MB" data-fa="۱۰۰ مگابایت">100MB</span></button>
        <button class="quick-btn" onclick="quickCreate(1,'GB')">+ <span data-en="1GB" data-fa="۱ گیگابایت">1GB</span></button>
      </div>
    </div>
    <div class="stats-row">
      <div class="stat-card">
        <div class="stat-label" data-en="Traffic" data-fa="ترافیک">Traffic</div>
        <div class="stat-value" id="s-traffic">--<span class="stat-unit"> MB</span></div>
      </div>
      <div class="stat-card">
        <div class="stat-label" data-en="Inbounds" data-fa="لینک‌ها">Inbounds</div>
        <div class="stat-value" id="s-links">--</div>
      </div>
      <div class="stat-card">
        <div class="stat-label" data-en="Uptime" data-fa="آپتایم">Uptime</div>
        <div class="stat-value" id="s-uptime" style="font-size:18px">--</div>
      </div>
      <div class="stat-card">
        <div class="stat-label" data-en="Domain" data-fa="دامنه">Domain</div>
        <div class="stat-value" id="s-domain" style="font-size:12px;word-break:break-all">--</div>
      </div>
    </div>
    <div class="grid-2">
      <div class="card">
        <div class="card-header"><div class="card-title">&#9881; <span data-en="CPU Usage" data-fa="مصرف پردازنده">CPU Usage</span></div><span id="s-cpu-val" style="font-size:20px;font-weight:700;color:var(--primary)">--%</span></div>
        <div class="sys-bar"><div class="sys-bar-fill" id="s-cpu-bar" style="width:0%;background:var(--primary)"></div></div>
      </div>
      <div class="card">
        <div class="card-header"><div class="card-title">&#128190; <span data-en="Memory" data-fa="حافظه">Memory</span></div><span id="s-mem-val" style="font-size:20px;font-weight:700;color:var(--green)">--%</span></div>
        <div class="sys-bar"><div class="sys-bar-fill" id="s-mem-bar" style="width:0%;background:var(--green)"></div></div>
      </div>
    </div>
    <div class="card">
      <div class="card-header"><div class="card-title">&#128200; <span data-en="Traffic Chart" data-fa="نمودار ترافیک">Traffic Chart</span></div></div>
      <div style="height:200px"><canvas id="trafficChart"></canvas></div>
    </div>
  </section>

  <section class="page" id="page-inbounds">
    <div class="page-header">
      <div>
        <div class="page-title" data-en="Inbounds" data-fa="لینک‌ها">Inbounds</div>
        <div class="page-sub" data-en="Manage VLESS configs" data-fa="مدیریت کانفیگ‌های VLESS">Manage VLESS configs</div>
      </div>
      <button class="btn btn-primary" onclick="showAddModal()">+ <span data-en="Add" data-fa="افزودن">Add</span></button>
    </div>

    <div class="inbounds-toolbar">
      <div class="search-box"><input id="inbound-search" placeholder="Search..." oninput="filterInbounds()"></div>
      <div class="filter-chips">
        <button class="chip active" onclick="setFilter('all',this)" data-en="All" data-fa="همه">All</button>
        <button class="chip" onclick="setFilter('active',this)" data-en="Active" data-fa="فعال">Active</button>
        <button class="chip" onclick="setFilter('disabled',this)" data-en="Disabled" data-fa="غیرفعال">Disabled</button>
      </div>
    </div>

    <div class="card" style="border-radius:var(--radius);overflow:hidden">
      <div class="table-wrap">
        <table class="table">
          <thead><tr>
            <th style="width:36px">ID</th>
            <th data-en="Remark" data-fa="عنوان">Remark</th>
            <th style="width:60px">Protocol</th>
            <th data-en="Traffic" data-fa="ترافیک">Traffic</th>
            <th data-en="Status" data-fa="وضعیت">Status</th>
            <th style="width:120px" data-en="Actions" data-fa="عملیات">Actions</th>
          </tr></thead>
          <tbody id="links-tbody"></tbody>
        </table>
      </div>
      <div class="inbound-cards" id="inbound-cards"></div>
      <div class="empty" id="links-empty" style="display:none">
        <div class="empty-icon">&#128279;</div>
        <div data-en="No inbounds found" data-fa="لینکی یافت نشد">No inbounds found</div>
      </div>
    </div>
  </section>

  <div class="modal-overlay" id="add-modal" onclick="if(event.target===this)this.classList.remove('show')">
    <div class="modal" style="position:relative">
      <button class="modal-close" onclick="$('#add-modal').classList.remove('show')">&#10005;</button>
      <div class="modal-title" data-en="Add Inbound" data-fa="افزودن لینک">Add Inbound</div>
      <div class="form-group">
        <label class="form-label" data-en="Remark" data-fa="عنوان">Remark</label>
        <input class="form-input" id="new-label" placeholder="e.g. User 1">
      </div>
      <div class="form-row">
        <div class="form-group" style="flex:1">
          <label class="form-label" data-en="Traffic Limit" data-fa="سهمیه">Traffic Limit</label>
          <input class="form-input" id="new-limit" type="number" min="0" step="0.1" placeholder="0 = Unlimited">
        </div>
        <div class="form-group" style="min-width:80px;max-width:100px">
          <label class="form-label" data-en="Unit" data-fa="واحد">Unit</label>
          <select class="form-select" id="new-unit"><option value="GB">GB</option><option value="MB" selected>MB</option></select>
        </div>
      </div>
      <button class="btn btn-primary" onclick="createLink()" style="width:100%;margin-top:8px">+ <span data-en="Create" data-fa="ساخت">Create</span></button>
    </div>
  </div>

  <div class="modal-overlay" id="detail-modal" onclick="if(event.target===this)this.classList.remove('show')">
    <div class="modal detail-modal" style="position:relative">
      <button class="modal-close" onclick="$('#detail-modal').classList.remove('show')">&#10005;</button>
      <div class="modal-title" id="detail-title">Inbound Details</div>
      <div id="detail-content"></div>
    </div>
  </div>

  <section class="page" id="page-traffic">
    <div class="page-header">
      <div>
        <div class="page-title" data-en="Traffic" data-fa="ترافیک">Traffic</div>
        <div class="page-sub" data-en="Traffic statistics" data-fa="آمار ترافیک">Traffic statistics</div>
      </div>
    </div>
    <div class="card">
      <div class="card-header"><div class="card-title">&#128202; <span data-en="Overview" data-fa="نمای کلی">Overview</span></div></div>
      <div class="status-item"><span class="status-key" data-en="Total Traffic" data-fa="کل ترافیک">Total Traffic</span><span class="status-val" id="t-traffic">-- MB</span></div>
      <div class="status-item"><span class="status-key" data-en="Total Requests" data-fa="کل درخواست‌ها">Total Requests</span><span class="status-val" id="t-reqs">--</span></div>
      <div class="status-item"><span class="status-key" data-en="Uptime" data-fa="آپتایم">Uptime</span><span class="status-val" id="t-uptime">--</span></div>
    </div>
  </section>

  <section class="page" id="page-security">
    <div class="page-header">
      <div>
        <div class="page-title" data-en="Security" data-fa="امنیت">Security</div>
        <div class="page-sub" data-en="Change panel password" data-fa="تغییر رمز پنل">Change panel password</div>
      </div>
    </div>
    <div class="card" style="max-width:440px">
      <div class="form-group">
        <label class="form-label" data-en="Current Password" data-fa="رمز فعلی">Current Password</label>
        <input class="form-input" type="password" id="cur-pw" placeholder="Current password">
      </div>
      <div class="form-group">
        <label class="form-label" data-en="New Password" data-fa="رمز جدید">New Password</label>
        <input class="form-input" type="password" id="new-pw" placeholder="Min 4 characters">
      </div>
      <button class="btn btn-primary" onclick="changePassword()" style="margin-top:4px">&#128274; <span data-en="Update" data-fa="بروزرسانی">Update</span></button>
    </div>
  </section>

  <section class="page" id="page-settings">
    <div class="page-header">
      <div>
        <div class="page-title" data-en="Settings" data-fa="تنظیمات">Settings</div>
        <div class="page-sub" data-en="System information" data-fa="اطلاعات سیستم">System information</div>
      </div>
    </div>
    <div class="card" style="max-width:480px">
      <div class="status-item"><span class="status-key" data-en="Version" data-fa="ورژن">Version</span><span class="status-val">1.0</span></div>
      <div class="status-item"><span class="status-key" data-en="Domain" data-fa="دامنه">Domain</span><span class="status-val" id="set-domain">--</span></div>
      <div class="status-item"><span class="status-key" data-en="Port" data-fa="پورت">Port</span><span class="status-val">443</span></div>
      <div class="status-item"><span class="status-key" data-en="Uptime" data-fa="آپتایم">Uptime</span><span class="status-val" id="set-uptime">--</span></div>
      <div class="status-item"><span class="status-key">Keep-Alive</span><span class="status-val" style="color:var(--green)">Every 10 min</span></div>
    </div>
  </section>
</main>

<div class="modal-overlay" id="qr-modal" onclick="if(event.target===this)this.classList.remove('show')">
  <div class="modal" style="position:relative">
    <button class="modal-close" onclick="document.getElementById('qr-modal').classList.remove('show')">&#10005;</button>
    <div class="modal-title" data-en="QR Code" data-fa="کد QR">QR Code</div>
    <div class="qr-box"><img id="qr-img" src="" alt="QR"></div>
    <div style="margin-top:14px;text-align:center"><button class="btn btn-primary" onclick="downloadQR()">Download</button></div>
  </div>
</div>

<script>
let lang='en';
function setLang(l){
  lang=l;
  document.querySelectorAll('.lang-btn').forEach(b=>b.classList.toggle('active',b.textContent.trim()===l.toUpperCase()));
  document.querySelectorAll('[data-en]').forEach(el=>{const v=el.getAttribute('data-'+l);if(v)el.textContent=v});
  localStorage.setItem('ren_lang',l);
}
const $=s=>document.querySelector(s);
const $$=s=>document.querySelectorAll(s);
$$('.nav-item').forEach(el=>el.addEventListener('click',()=>switchPage(el.dataset.page)));
function switchPage(id){
  $$('.page').forEach(p=>p.classList.remove('active'));
  $(`#page-${id}`)?.classList.add('active');
  $$('.nav-item').forEach(n=>n.classList.toggle('active',n.dataset.page===id));
  $('#sidebar').classList.remove('open');$('#sidebar-overlay').classList.remove('show');
}
function toast(msg,err=false){const t=$('#toast');t.textContent=msg;t.className='toast'+(err?' error':'')+' show';setTimeout(()=>t.classList.remove('show'),3000)}

let statsData={};let trafficChart=null;let allLinks=[];let currentFilter='all';

function showAddModal(){$('#add-modal').classList.add('show')}
function setFilter(f,el){currentFilter=f;document.querySelectorAll('.chip').forEach(c=>c.classList.remove('active'));el.classList.add('active');filterInbounds()}
function filterInbounds(){
  const q=($('#inbound-search')?.value||'').toLowerCase();
  let filtered=allLinks;
  if(currentFilter==='active')filtered=filtered.filter(l=>l.active);
  if(currentFilter==='disabled')filtered=filtered.filter(l=>!l.active);
  if(q)filtered=filtered.filter(l=>l.label.toLowerCase().includes(q)||l.uuid.toLowerCase().includes(q));
  renderLinks(filtered);
}

async function loadStats(){
  try{
    const r=await fetch('/stats');if(!r.ok)throw new Error();statsData=await r.json();
    $('#s-traffic').innerHTML=statsData.total_traffic_mb+'<span class="stat-unit"> MB</span>';
    $('#s-links').textContent=statsData.links_count;
    $('#s-uptime').textContent=statsData.uptime;
    $('#s-domain').textContent=statsData.domain;
    $('#links-badge').textContent=statsData.links_count;
    $('#set-domain').textContent=statsData.domain;
    $('#set-uptime').textContent=statsData.uptime;
    $('#last-update').textContent=(lang==='fa'?'آخرین بروزرسانی: ':'Updated: ')+new Date().toLocaleTimeString(lang==='fa'?'fa-IR':'en-US');
    if($('#t-traffic'))$('#t-traffic').textContent=statsData.total_traffic_mb+' MB';
    if($('#t-reqs'))$('#t-reqs').textContent=statsData.total_requests.toLocaleString();
    if($('#t-uptime'))$('#t-uptime').textContent=statsData.uptime;
    if(statsData.cpu_percent!==undefined){
      const cpu=statsData.cpu_percent;const cpuCol=cpu>80?'var(--red)':cpu>50?'var(--yellow)':'var(--primary)';
      $('#s-cpu-val').textContent=cpu.toFixed(1)+'%';$('#s-cpu-val').style.color=cpuCol;
      $('#s-cpu-bar').style.width=cpu+'%';$('#s-cpu-bar').style.background=cpuCol;
    }
    if(statsData.memory_percent!==undefined){
      const mem=statsData.memory_percent;const memCol=mem>80?'var(--red)':mem>50?'var(--yellow)':'var(--green)';
      $('#s-mem-val').textContent=mem.toFixed(1)+'%';$('#s-mem-val').style.color=memCol;
      $('#s-mem-bar').style.width=mem+'%';$('#s-mem-bar').style.background=memCol;
    }
  }catch(e){}
}

function fmtBytes(b){return b>1073741824?(b/1073741824).toFixed(2)+' GB':b>1048576?(b/1048576).toFixed(2)+' MB':(b/1024).toFixed(1)+' KB'}
function fmtLimit(b){return b===0?'Unlimited':b>1073741824?(b/1073741824).toFixed(1)+' GB':(b/1048576).toFixed(0)+' MB'}

function renderLinks(links){
  const tbody=$('#links-tbody');const empty=$('#links-empty');const cards=$('#inbound-cards');
  if(!links.length){tbody.innerHTML='';cards.innerHTML='';empty.style.display='block';return;}
  empty.style.display='none';
  let idx=links.length;
  tbody.innerHTML=links.map(l=>{
    const u=l.used_bytes,lim=l.limit_bytes;
    const uF=fmtBytes(u);const lF=fmtLimit(lim);
    const pct=lim>0?Math.min(100,(u/lim)*100):0;
    const col=pct>90?'var(--red)':pct>70?'var(--yellow)':'var(--primary)';
    return `<tr>
      <td style="color:var(--text3);font-size:11px">${idx--}</td>
      <td style="font-weight:600;font-size:13px">${esc(l.label)}</td>
      <td><span class="tag tag-vless">VLESS</span></td>
      <td><div class="usage-pill"><span class="used">${uF}</span><div class="bar"><div class="fill" style="width:${pct}%;background:${col}"></div></div><span class="limit">${lF}</span></div></td>
      <td><span class="tag ${l.active?'tag-active':'tag-disabled'}">${l.active?'Active':'Disabled'}</span></td>
      <td><div style="display:flex;gap:2px">
        <button class="btn btn-secondary btn-sm" onclick="showDetail('${l.uuid}')" title="Info">&#9432;</button>
        <button class="btn btn-secondary btn-sm" onclick="copyLinkText('${esc(l.vless_link)}')" title="Copy">&#128203;</button>
        <button class="btn btn-secondary btn-sm" onclick="toggleLink('${l.uuid}',${!l.active})" title="${l.active?'Disable':'Enable'}">&#9881;</button>
        <button class="btn btn-danger btn-sm" onclick="deleteLink('${l.uuid}')" title="Delete">&#128465;</button>
      </div></td>
    </tr>`;
  }).join('');

  cards.innerHTML=links.map(l=>{
    const u=l.used_bytes,lim=l.limit_bytes;
    const uF=fmtBytes(u);const lF=fmtLimit(lim);
    const pct=lim>0?Math.min(100,(u/lim)*100):0;
    const col=pct>90?'var(--red)':pct>70?'var(--yellow)':'var(--primary)';
    return `<div class="inbound-card">
      <div class="inbound-card-header">
        <div style="display:flex;align-items:center;gap:8px">
          <span class="inbound-card-id">#${idx--}</span>
          <span class="inbound-card-name">${esc(l.label)}</span>
          <span class="tag tag-vless">VLESS</span>
        </div>
        <button class="toggle ${l.active?'on':''}" onclick="toggleLink('${l.uuid}',${!l.active})"></button>
      </div>
      <div class="inbound-card-info">
        <div class="usage-pill"><span class="used">${uF}</span><div class="bar"><div class="fill" style="width:${pct}%;background:${col}"></div></div><span class="limit">${lF}</span></div>
      </div>
      <div class="inbound-card-actions">
        <button class="btn btn-secondary btn-sm" onclick="showDetail('${l.uuid}')">&#9432;</button>
        <button class="btn btn-secondary btn-sm" onclick="copyLinkText('${esc(l.vless_link)}')">&#128203;</button>
        <button class="btn btn-secondary btn-sm" onclick="resetUsage('${l.uuid}')">&#8635;</button>
        <button class="btn btn-danger btn-sm" onclick="deleteLink('${l.uuid}')">&#128465;</button>
      </div>
    </div>`;
  }).join('');
}

function esc(s){return s.replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;')}

async function loadLinks(){
  try{
    const r=await fetch('/api/links');if(!r.ok)throw new Error();
    const d=await r.json();allLinks=d.links||[];
    filterInbounds();
  }catch(e){}
}

function showDetail(uid){
  const l=allLinks.find(x=>x.uuid===uid);if(!l)return;
  const u=l.used_bytes,lim=l.limit_bytes;
  const uF=fmtBytes(u);const lF=fmtLimit(lim);
  const pct=lim>0?Math.min(100,(u/lim)*100):0;
  const col=pct>90?'var(--red)':pct>70?'var(--yellow)':'var(--primary)';
  const created=l.created_at?new Date(l.created_at).toLocaleString(lang==='fa'?'fa-IR':'en-US'):'--';
  $('#detail-title').textContent=l.label;
  $('#detail-content').innerHTML=`
    <div class="detail-row">
      <div class="detail-col"><div class="detail-label">Protocol</div><div class="detail-value"><span class="tag tag-vless">VLESS</span></div></div>
      <div class="detail-col"><div class="detail-label">Status</div><div class="detail-value"><span class="tag ${l.active?'tag-active':'tag-disabled'}">${l.active?'Active':'Disabled'}</span></div></div>
    </div>
    <div class="detail-section"><div class="detail-label">UUID</div><div class="detail-value">${l.uuid}</div></div>
    <div class="detail-row">
      <div class="detail-col"><div class="detail-label">Used</div><div class="detail-value">${uF}</div></div>
      <div class="detail-col"><div class="detail-label">Limit</div><div class="detail-value">${lF}</div></div>
      <div class="detail-col"><div class="detail-label">Usage</div><div class="detail-value">${pct.toFixed(1)}%</div></div>
    </div>
    <div class="sys-bar" style="margin-bottom:16px"><div class="sys-bar-fill" style="width:${pct}%;background:${col}"></div></div>
    <div class="detail-section"><div class="detail-label">Created</div><div class="detail-value">${created}</div></div>
    <div class="detail-section"><div class="detail-label">VLESS Link</div><div class="detail-value" style="font-size:11px">${esc(l.vless_link)}</div></div>
    <div class="detail-actions" style="margin-top:16px">
      <button class="btn btn-primary btn-sm" onclick="copyLinkText('${esc(l.vless_link)}');$('#detail-modal').classList.remove('show')">&#128203; Copy</button>
      <button class="btn btn-secondary btn-sm" onclick="showQRText('${esc(l.vless_link)}');$('#detail-modal').classList.remove('show')">&#9641; QR Code</button>
      <button class="btn btn-secondary btn-sm" onclick="resetUsage('${l.uuid}');$('#detail-modal').classList.remove('show')">&#8635; Reset</button>
    </div>`;
  $('#detail-modal').classList.add('show');
}

async function quickCreate(limit,unit){
  const names=['Ali','Sara','Reza','Nima','Mina','Arash','Yalda','Dariush','Cyrus','Shirin'];
  const name=names[Math.floor(Math.random()*names.length)]+'-'+Math.floor(Math.random()*100);
  try{
    const r=await fetch('/api/links',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({label:name,limit_value:limit,limit_unit:unit})});
    if(!r.ok)throw new Error();
    toast(lang==='fa'?'ساخته شد':'Created: '+name);
    await loadLinks();await loadStats();
  }catch(e){toast(lang==='fa'?'خطا':'Error',true)}
}

async function createLink(){
  const label=$('#new-label').value.trim()||(lang==='fa'?'لینک جدید':'New Link');
  const val=parseFloat($('#new-limit').value)||0;const unit=$('#new-unit').value;
  try{
    const r=await fetch('/api/links',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({label,limit_value:val,limit_unit:unit})});
    if(!r.ok)throw new Error();
    toast(lang==='fa'?'ساخته شد':'Created');$('#new-label').value='';$('#new-limit').value='';
    await loadLinks();await loadStats();
  }catch(e){toast(lang==='fa'?'خطا':'Error',true)}
}

async function toggleLink(uid,active){try{await fetch(`/api/links/${uid}`,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({active})});await loadLinks();}catch(e){}}
async function resetUsage(uid){try{await fetch(`/api/links/${uid}`,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({reset_usage:true})});toast(lang==='fa'?'ریست شد':'Reset');await loadLinks();}catch(e){}}
async function deleteLink(uid){if(!confirm(lang==='fa'?'حذف شود؟':'Delete?'))return;try{await fetch(`/api/links/${uid}`,{method:'DELETE'});toast(lang==='fa'?'حذف شد':'Deleted');await loadLinks();await loadStats();}catch(e){}}

function copyLinkText(txt){navigator.clipboard.writeText(txt).then(()=>toast(lang==='fa'?'کپی شد':'Copied')).catch(()=>toast('Error',true))}
function showQRText(txt){
  if(!txt)return;
  const url=`https://api.qrserver.com/v1/create-qr-code/?size=300x300&data=${encodeURIComponent(txt)}`;
  $('#qr-img').src=url;$('#qr-modal').classList.add('show');
}
function downloadQR(){const img=$('#qr-img');if(!img.src)return;const a=document.createElement('a');a.href=img.src;a.download='ren-qr.png';a.click()}

async function changePassword(){
  const cur=$('#cur-pw').value;const nw=$('#new-pw').value;
  if(!cur||!nw){toast(lang==='fa'?'فیلدها را پر کنید':'Fill all fields',true);return;}
  try{
    const r=await fetch('/api/change-password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({current_password:cur,new_password:nw})});
    if(!r.ok){const d=await r.json().catch(()=>({}));throw new Error(d.detail||'Error');}
    toast(lang==='fa'?'تغییر کرد':'Updated');$('#cur-pw').value='';$('#new-pw').value='';
  }catch(e){toast(e.message,true)}
}

const saved=localStorage.getItem('ren_lang')||'en';setLang(saved);
loadStats();loadLinks();
setInterval(()=>{loadStats()},10000);
</script>
</body>
</html>"""


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    if await is_valid_session(token):
        return RedirectResponse(url="/dashboard")
    return HTMLResponse(content=LOGIN_HTML)

@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard_page(request: Request):
    token = request.cookies.get(SESSION_COOKIE)
    if not await is_valid_session(token):
        return RedirectResponse(url="/login")
    return HTMLResponse(content=DASHBOARD_HTML)

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=CONFIG["port"])
