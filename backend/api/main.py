import os
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

from .infer import defense, ledger, router as infer_router

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REACT_DIST_DIR = os.path.join(BASE_DIR, "frontend-react", "dist")
FRONTEND_DIR = os.path.join(BASE_DIR, "frontend")

app = FastAPI(
    title="Kavach AI v2 - ELAI Decentralized Cyber Defense",
    description="Explainable & Lightweight Hybrid CNN-LSTM+Attention Threat Hunting API with Blockchain Forensics & Deception Network",
    version="2.1.0",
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


@app.get("/", include_in_schema=False)
def serve_dashboard():
    react_index = os.path.join(REACT_DIST_DIR, "index.html")
    if os.path.exists(react_index):
        return FileResponse(react_index)
    index_path = os.path.join(FRONTEND_DIR, "index.html")
    if os.path.exists(index_path):
        return FileResponse(index_path)
    return {"status": "running", "service": "kavach-ai-v2", "docs": "/docs"}


@app.get("/decoy-admin", response_class=HTMLResponse, include_in_schema=False)
def decoy_admin_honeypot(request: Request):
    """Defensive honeypot endpoint that logs unauthorized admin portal probes into Deception & Blockchain."""
    client_ip = request.client.host if request.client else "unknown"
    ua = request.headers.get("user-agent", "unknown")
    defense.record_deception_hit(
        trap_id="trap-admin",
        source_ip=client_ip,
        user_agent=ua,
        notes="Unauthorized GET /decoy-admin probe captured",
    )
    ledger.append_block(
        event_type="DECEPTION_CAPTURE",
        payload={"trap": "trap-admin", "source_ip": client_ip, "path": "/decoy-admin"},
    )
    return HTMLResponse(
        content=(
            "<!DOCTYPE html><html><head><title>System Login</title></head>"
            "<body style='font-family:sans-serif;background:#0b1120;color:#94a3b8;padding:3rem'>"
            "<h2>403 Access Monitored</h2>"
            "<p>This administrative endpoint is a Kavach AI v2 Deception Network sensor. "
            "Your probe has been logged to the tamper-evident forensic ledger.</p>"
            "<p><a href='/' style='color:#38bdf8'>Return to Kavach AI SOC Console</a></p>"
            "</body></html>"
        ),
        status_code=200,
    )
