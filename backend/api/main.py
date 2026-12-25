import asyncio
import os
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

from backend.defense.soar import soar
from backend.realtime.hub import hub
from .infer import defense, ledger, router as infer_router

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REACT_DIST_DIR = os.path.join(BASE_DIR, "frontend-react", "dist")
FRONTEND_DIR = os.path.join(BASE_DIR, "frontend")

app = FastAPI(
    title="Kavach AI v2 - Autonomous Edge Cyber Defense",
    description="Real-time ONNX Threat Detection, Captum XAI, WebSocket Telemetry, Active SOAR & SHA-256 Forensic Ledger",
    version="2.2.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(infer_router)

if os.path.isdir(os.path.join(REACT_DIST_DIR, "assets")):
    app.mount(
        "/assets",
        StaticFiles(directory=os.path.join(REACT_DIST_DIR, "assets")),
        name="react-assets",
    )

if os.path.isdir(FRONTEND_DIR):
    app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")


@app.websocket("/ws/telemetry")
async def websocket_telemetry(websocket: WebSocket):
    """Real-time push stream for live alerts, deception captures, and posture changes."""
    client = await hub.connect(websocket)
    _, queue = client
    try:
        await websocket.send_json(
            {"type": "connected", "data": {"status": "online", "clients": hub.active_connections()}}
        )
        while True:
            try:
                msg = await asyncio.wait_for(queue.get(), timeout=25.0)
                await websocket.send_json(msg)
            except asyncio.TimeoutError:
                await websocket.send_json({"type": "heartbeat", "data": {"ok": True}})
    except WebSocketDisconnect:
        pass
    finally:
        hub.disconnect(client)


@app.get("/", include_in_schema=False)
@app.get("/console", include_in_schema=False)
def serve_dashboard():
    react_index = os.path.join(REACT_DIST_DIR, "index.html")
    if os.path.exists(react_index):
        return FileResponse(react_index)
    index_path = os.path.join(FRONTEND_DIR, "index.html")
    if os.path.exists(index_path):
        return FileResponse(index_path)
    return {"status": "running", "service": "kavach-ai-v2", "docs": "/docs"}


@app.get("/hero-pan-texture.png", include_in_schema=False)
@app.get("/kavach-elai-engine.png", include_in_schema=False)
@app.get("/kavach-logo.svg", include_in_schema=False)
@app.get("/kavach-mesh-visual.svg", include_in_schema=False)
def serve_public_asset(request: Request):
    asset_name = request.url.path.lstrip("/")
    media_type = "image/svg+xml" if asset_name.endswith(".svg") else "image/png"
    asset_path = os.path.join(REACT_DIST_DIR, asset_name)
    if os.path.exists(asset_path):
        return FileResponse(asset_path, media_type=media_type)
    return HTMLResponse(status_code=404, content="Not found")


@app.get("/decoy-admin", response_class=HTMLResponse, include_in_schema=False)
def decoy_admin_honeypot(request: Request):
    """Defensive honeypot endpoint that logs unauthorized admin portal probes into Deception, Blockchain, WebSocket, and SOAR."""
    client_ip = request.client.host if request.client else "unknown"
    ua = request.headers.get("user-agent", "unknown")
    ev = defense.record_deception_hit(
        trap_id="trap-admin",
        source_ip=client_ip,
        user_agent=ua,
        notes="Unauthorized GET /decoy-admin probe captured",
    )
    ledger.append_block(
        event_type="DECEPTION_CAPTURE",
        payload={"trap": "trap-admin", "source_ip": client_ip, "path": "/decoy-admin"},
    )
    hub.broadcast("deception", ev)
    soar.dispatch_webhook_async(
        "Kavach Honeypot Capture",
        {
            "id": "DECOY-ADMIN",
            "prediction": "Unauthorized Admin Probe",
            "confidence": 1.0,
            "severity": "critical",
            "source_ip": client_ip,
            "dest_port": 8000,
            "defense": {"action": "Captured by /decoy-admin sensor"},
        },
    )
    return HTMLResponse(
        content=(
            "<!DOCTYPE html><html><head><title>System Login</title></head>"
            "<body style='font-family:sans-serif;background:#09090b;color:#a1a1aa;padding:3rem'>"
            "<h2 style='color:#fafafa'>403 Access Monitored</h2>"
            "<p>This administrative endpoint is a Kavach AI Deception Network sensor. "
            "Your probe has been logged to the tamper-evident forensic ledger.</p>"
            "<p><a href='/console' style='color:#e11d48'>Return to Kavach SOC Console</a></p>"
            "</body></html>"
        ),
        status_code=200,
    )
