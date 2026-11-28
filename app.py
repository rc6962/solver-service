#!/usr/bin/env python3
"""
Solver Service — CapMonster / Anti-Captcha / 2Captcha / CapSolver compatible API.
Hosted on 23.230.253.65 (127.0.0.1:8199 behind Caddy allowlisted https://solver.23-230-253-65.sslip.io).

Capabilities:
  1. Exact CapMonster Cloud & Anti-Captcha protocol:
     - POST /createTask
     - POST /getTaskResult
     - POST /getBalance
     - GET  /api/useragent/actual
     - POST /reportIncorrectImageCaptcha
     - POST /reportIncorrectTokenCaptcha
  2. Agent / synchronous convenience & legacy endpoints:
     - POST /solve              (createTask + wait for ready, single HTTP call)
     - GET  /supportedTasks     (task catalog, routing policy, token-IP binding rules)
     - GET|POST /in.php         (2Captcha legacy createTask)
     - GET  /res.php            (2Captcha legacy getTaskResult / getbalance)
  3. Local engines:
     - ImageToTextTask          -> pre-loaded ddddocr ONNX singleton (<20ms CPU)
     - AudioTask / VoiceTask    -> ffmpeg 16kHz + Modulate Velma-2 STT / Groq Whisper
     - ComplexImageTask         -> VLM grid classifier hook + CapMonster fallback
     - Turnstile / Clearance    -> local browser engine hook (127.0.0.1:8191) + fallback
  4. Paid fallback router (CapMonster primary, CapSolver secondary) with:
     - Dialect translation (Anti-Captcha <-> CapSolver task names)
     - Solution caching & in-flight deduplication
     - Per-type daily caps, per-client monthly caps, global daily cap
     - Provider circuit breakers & instant kill-switch (/var/lib/solver/FALLBACK_OFF)
"""

import asyncio
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import tempfile
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Optional

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse

# ------------------------------------------------------------------ config
DB_PATH = os.environ.get("SOLVER_DB", "/var/lib/solver/solver.db")
FALLBACK_OFF_FILE = os.environ.get("SOLVER_KILLSWITCH_FILE", "/var/lib/solver/FALLBACK_OFF")
SEED_BALANCE = float(os.environ.get("SOLVER_SEED_BALANCE", "10000"))
GLOBAL_DAILY_CAP = float(os.environ.get("SOLVER_GLOBAL_DAILY_CAP", "5.0"))

TRAWL_URL = os.environ.get("TRAWL_URL", "http://127.0.0.1:8191")
TRAWL_TIMEOUT_MS = int(os.environ.get("TRAWL_TIMEOUT", "30000"))

CAPMONSTER_KEY = os.environ.get("CAPMONSTER_KEY", "")
CAPMONSTER_URL = os.environ.get("CAPMONSTER_URL", "https://api.capmonster.cloud")

CAPSOLVER_KEY = os.environ.get("CAPSOLVER_KEY", "")
CAPSOLVER_URL = os.environ.get("CAPSOLVER_URL", "https://api.capsolver.com")

MODULATE_API_KEY = os.environ.get("MODULATE_API_KEY", "")
GROQ_API_KEY = os.environ.get("GROQ_API_KEY", "")

VLM_BASE_URL = os.environ.get("VLM_BASE_URL", "")
VLM_API_KEY = os.environ.get("VLM_API_KEY", "")
VLM_MODEL = os.environ.get("VLM_MODEL", "")

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

# Dialect alias normalization -> canonical task type
TASK_ALIASES: dict[str, str] = {
    # Image OCR
    "ImageToTextTask": "ImageToTextTask",
    "ImageToText": "ImageToTextTask",
    # Audio STT
    "AudioTask": "AudioTask",
    "VoiceTask": "AudioTask",
    "RecaptchaAudioTask": "AudioTask",
    # Complex image grids (reCAPTCHA / hCaptcha 3x3, 4x4)
    "ComplexImageTask": "ComplexImageTask",
    "ComplexImageTaskRecaptcha": "ComplexImageTask",
    # Turnstile (widget token — crosses IPs)
    "TurnstileTask": "TurnstileTask",
    "TurnstileTaskProxyless": "TurnstileTask",
    "AntiTurnstileTaskProxyLess": "TurnstileTask",
    # Cloudflare challenge / cf_clearance (cookie — IP+UA bound!)
    "AntiCloudflareTask": "CloudflareChallengeTask",
    "CloudflareChallengeTask": "CloudflareChallengeTask",
    # reCAPTCHA v2
    "RecaptchaV2Task": "RecaptchaV2Task",
    "RecaptchaV2TaskProxyless": "RecaptchaV2TaskProxyless",
    "ReCaptchaV2Task": "RecaptchaV2Task",
    "ReCaptchaV2TaskProxyLess": "RecaptchaV2TaskProxyless",
    "NoCaptchaTask": "RecaptchaV2Task",
    "NoCaptchaTaskProxyless": "RecaptchaV2TaskProxyless",
    "RecaptchaV2EnterpriseTask": "RecaptchaV2EnterpriseTask",
    "RecaptchaV2EnterpriseTaskProxyless": "RecaptchaV2EnterpriseTask",
    "ReCaptchaV2EnterpriseTask": "RecaptchaV2EnterpriseTask",
    "ReCaptchaV2EnterpriseTaskProxyLess": "RecaptchaV2EnterpriseTask",
    # reCAPTCHA v3
    "RecaptchaV3TaskProxyless": "RecaptchaV3TaskProxyless",
    "ReCaptchaV3TaskProxyLess": "RecaptchaV3TaskProxyless",
    "RecaptchaV3EnterpriseTask": "RecaptchaV3EnterpriseTask",
    "ReCaptchaV3EnterpriseTaskProxyLess": "RecaptchaV3EnterpriseTask",
    # hCaptcha
    "HCaptchaTask": "HCaptchaTask",
    "HCaptchaTaskProxyless": "HCaptchaTaskProxyless",
    "HCaptchaTaskProxyLess": "HCaptchaTaskProxyless",
    # GeeTest
    "GeeTestTask": "GeeTestTask",
    "GeeTestTaskProxyless": "GeeTestTaskProxyless",
    "GeeTestTaskProxyLess": "GeeTestTaskProxyless",
    # Custom / DataDome / AWS WAF / FunCaptcha
    "CustomTask": "CustomTask",
    "AntiDataDomeTask": "DataDomeTask",
    "DataDomeTask": "DataDomeTask",
    "DataDomeSliderTask": "DataDomeTask",
    "AmazonTask": "AmazonTask",
    "AmazonTaskProxyless": "AmazonTask",
    "AntiAwsWafTask": "AmazonTask",
    "AntiAwsWafTaskProxyLess": "AmazonTask",
    "FunCaptchaTask": "FunCaptchaTask",
    "FunCaptchaTaskProxyless": "FunCaptchaTask",
}

# Per-type daily paid-fallback spend caps (USD). 0 = never use paid fallback.
DAILY_CAPS: dict[str, float] = {
    "ImageToTextTask": 0.0,
    "AudioTask": 0.0,
    "ComplexImageTask": 1.0,
    "TurnstileTask": 2.0,
    "CloudflareChallengeTask": 2.0,
    "RecaptchaV2Task": 2.0,
    "RecaptchaV2TaskProxyless": 2.0,
    "RecaptchaV2EnterpriseTask": 2.0,
    "RecaptchaV3TaskProxyless": 1.0,
    "RecaptchaV3EnterpriseTask": 1.0,
    "HCaptchaTask": 2.0,
    "HCaptchaTaskProxyless": 2.0,
    "GeeTestTask": 2.0,
    "GeeTestTaskProxyless": 2.0,
    "DataDomeTask": 2.0,
    "AmazonTask": 2.0,
    "CustomTask": 2.0,
    "_default": 1.0,
}

# Local attempts before falling back to paid upstream
LOCAL_ATTEMPTS: dict[str, int] = {
    "ImageToTextTask": 1,
    "AudioTask": 1,
    "ComplexImageTask": 1,
    "TurnstileTask": 1,
    "CloudflareChallengeTask": 1,
    "RecaptchaV2Task": 1,
    "RecaptchaV2TaskProxyless": 1,
    "RecaptchaV3TaskProxyless": 0,
    "HCaptchaTask": 0,
    "HCaptchaTaskProxyless": 0,
    "GeeTestTask": 1,
    "GeeTestTaskProxyless": 1,
    "_default": 0,
}

# Cache TTL (seconds) for reusable widget tokens (0 = do not cache)
CACHE_TTL: dict[str, int] = {
    "TurnstileTask": 240,
    "RecaptchaV2Task": 50,
    "RecaptchaV2TaskProxyless": 50,
    "HCaptchaTask": 50,
    "HCaptchaTaskProxyless": 50,
}

# Synthetic virtual cost when solved locally (so SDK balance checks see realistic numbers)
VIRTUAL_LOCAL_COST: dict[str, float] = {
    "ImageToTextTask": 0.0001,
    "AudioTask": 0.0002,
    "ComplexImageTask": 0.0002,
    "TurnstileTask": 0.0005,
    "CloudflareChallengeTask": 0.0005,
}

# ------------------------------------------------------------------ OCR singleton
_ocr_engine: Any = None


def get_ocr() -> Any:
    global _ocr_engine
    if _ocr_engine is None:
        import ddddocr
        _ocr_engine = ddddocr.DdddOcr(show_ad=False)
    return _ocr_engine


# ------------------------------------------------------------------ SQLite DB
_conn: sqlite3.Connection | None = None
_db_lock = asyncio.Lock()


def db() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        _conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        _conn.execute("PRAGMA journal_mode=WAL")
        _conn.execute("PRAGMA busy_timeout=5000")
        _conn.execute("PRAGMA synchronous=NORMAL")
        _conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS clients (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                key_hash TEXT UNIQUE NOT NULL,
                balance REAL NOT NULL DEFAULT 10000.0,
                monthly_cap REAL NOT NULL DEFAULT 100.0,
                created_at TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_id INTEGER NOT NULL,
                type TEXT NOT NULL,
                raw_type TEXT,
                task_json TEXT NOT NULL,
                cache_key TEXT,
                status TEXT NOT NULL DEFAULT 'queued',
                attempts INTEGER NOT NULL DEFAULT 0,
                local_attempts INTEGER NOT NULL DEFAULT 0,
                handler TEXT,
                upstream_id TEXT,
                upstream_provider TEXT,
                solution TEXT,
                cost REAL NOT NULL DEFAULT 0,
                charged INTEGER NOT NULL DEFAULT 0,
                claimed_at REAL,
                created_at REAL NOT NULL,
                completed_at REAL,
                error_code TEXT
            );
            CREATE TABLE IF NOT EXISTS spend (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_id INTEGER NOT NULL,
                type TEXT NOT NULL,
                provider TEXT NOT NULL,
                amount REAL NOT NULL,
                day TEXT NOT NULL,
                month TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                ip TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
            """
        )
        # migrate older schema if columns missing
        cols = {r["name"] for r in _conn.execute("PRAGMA table_info(tasks)").fetchall()}
        for col, ctype in [
            ("raw_type", "TEXT"),
            ("cache_key", "TEXT"),
            ("handler", "TEXT"),
            ("charged", "INTEGER NOT NULL DEFAULT 0"),
            ("completed_at", "REAL"),
        ]:
            if col not in cols:
                _conn.execute(f"ALTER TABLE tasks ADD COLUMN {col} {ctype}")
        sp_cols = {r["name"] for r in _conn.execute("PRAGMA table_info(spend)").fetchall()}
        if "month" not in sp_cols:
            _conn.execute("ALTER TABLE spend ADD COLUMN month TEXT NOT NULL DEFAULT ''")
        _conn.executescript(
            """
            CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);
            CREATE INDEX IF NOT EXISTS idx_tasks_client ON tasks(client_id);
            CREATE INDEX IF NOT EXISTS idx_tasks_cache ON tasks(cache_key, status);
            CREATE INDEX IF NOT EXISTS idx_spend_day ON spend(day, type);
            """
        )
        _conn.commit()
    return _conn


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def day_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def month_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


# ------------------------------------------------------------------ auth & rate-ban
def key_hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def clean_key(raw_key: str) -> tuple[str, bool]:
    """Support CapMonster's __nocache suffix on clientKey."""
    if not raw_key:
        return "", False
    if raw_key.endswith("__nocache"):
        return raw_key[:-9], True
    return raw_key, False


def get_client(raw_key: str) -> Optional[sqlite3.Row]:
    k, _ = clean_key(raw_key)
    if not k:
        return None
    return db().execute(
        "SELECT * FROM clients WHERE key_hash=? AND revoked=0", (key_hash(k),)
    ).fetchone()


_ban: dict[str, float] = {}
_fail: dict[str, list[float]] = {}
_poll_count: dict[int, int] = {}

BAN_WINDOW = 600.0
BAN_THRESHOLD = 10


def check_ban(ip: str) -> bool:
    if ip in _ban and time.time() < _ban[ip]:
        return True
    _ban.pop(ip, None)
    return False


def record_failure(ip: str) -> None:
    now = time.time()
    lst = _fail.setdefault(ip, [])
    lst.append(now)
    _fail[ip] = [t for t in lst if now - t < BAN_WINDOW]
    if len(_fail[ip]) >= BAN_THRESHOLD:
        _ban[ip] = now + BAN_WINDOW
        _fail[ip].clear()


# ------------------------------------------------------------------ budget & circuit breaker
_cb_failures: dict[str, int] = {"capmonster": 0, "capsolver": 0}
_cb_open_until: dict[str, float] = {"capmonster": 0.0, "capsolver": 0.0}


def cb_available(provider: str) -> bool:
    return time.time() >= _cb_open_until.get(provider, 0.0)


def cb_record(provider: str, success: bool) -> None:
    if success:
        _cb_failures[provider] = 0
        _cb_open_until[provider] = 0.0
    else:
        _cb_failures[provider] = _cb_failures.get(provider, 0) + 1
        if _cb_failures[provider] >= 5:
            _cb_open_until[provider] = time.time() + 600.0


def fallback_enabled() -> bool:
    return not os.path.exists(FALLBACK_OFF_FILE) and not os.path.exists("/etc/solver/FALLBACK_OFF")


def cap_for(type_: str) -> float:
    return DAILY_CAPS.get(type_, DAILY_CAPS["_default"])


def budget_ok(client: sqlite3.Row, type_: str) -> tuple[bool, str]:
    if not fallback_enabled():
        return False, "FALLBACK_OFF"
    cap = cap_for(type_)
    if cap <= 0:
        return False, "NO_PAID_FALLBACK"
    d = day_str()
    m = month_str()
    conn = db()
    type_today = conn.execute(
        "SELECT COALESCE(SUM(amount),0) s FROM spend WHERE type=? AND day=?", (type_, d)
    ).fetchone()["s"]
    if type_today >= cap:
        return False, "TYPE_DAILY_CAP"
    global_today = conn.execute(
        "SELECT COALESCE(SUM(amount),0) s FROM spend WHERE day=?", (d,)
    ).fetchone()["s"]
    if global_today >= GLOBAL_DAILY_CAP:
        return False, "GLOBAL_DAILY_CAP"
    client_month = conn.execute(
        "SELECT COALESCE(SUM(amount),0) s FROM spend WHERE client_id=? AND month=?",
        (client["id"], m),
    ).fetchone()["s"]
    if client_month >= client["monthly_cap"]:
        return False, "CLIENT_MONTHLY_CAP"
    return True, ""


def record_spend(client_id: int, type_: str, provider: str, amount: float) -> None:
    if amount <= 0:
        return
    db().execute(
        "INSERT INTO spend(client_id,type,provider,amount,day,month) VALUES(?,?,?,?,?,?)",
        (client_id, type_, provider, amount, day_str(), month_str()),
    )
    db().commit()


# ------------------------------------------------------------------ caching & dedupe
def make_cache_key(canonical_type: str, task: dict, nocache: bool) -> Optional[str]:
    if nocache or task.get("nocache"):
        return None
    if canonical_type not in CACHE_TTL:
        return None
    url = (task.get("websiteURL") or "").strip()
    sitekey = (task.get("websiteKey") or "").strip()
    if not url or not sitekey:
        return None
    proxy = f"{task.get('proxyAddress','')}:{task.get('proxyPort','')}"
    action = task.get("pageAction") or ""
    data = task.get("data") or task.get("cData") or ""
    raw = f"{canonical_type}|{url}|{sitekey}|{proxy}|{action}|{data}"
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


# ------------------------------------------------------------------ local handlers
def solve_ocr(task: dict) -> Optional[str]:
    """Sub-20ms CPU OCR via pre-loaded ddddocr ONNX singleton."""
    body = task.get("body") or ""
    if not body:
        return None
    if "," in body and body.lstrip().startswith("data:"):
        body = body.split(",", 1)[1]
    raw = base64.b64decode(body)
    text = get_ocr().classification(raw)
    if not text:
        return None
    if task.get("numeric") == 1:
        text = "".join(ch for ch in text if ch.isdigit())
    if task.get("math"):
        m = re.match(r"^\s*(\d+)\s*([+\-xX*])\s*(\d+)", text)
        if m:
            a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
            text = str(a + b if op == "+" else (a - b if op == "-" else a * b))
    return text or None


def solve_audio_sync(task: dict) -> Optional[str]:
    """Audio challenge transcription via ffmpeg 16kHz + paid SaaS STT (Modulate Velma-2, fallback Groq Whisper)."""
    body = task.get("body") or task.get("audioBase64") or ""
    if not body:
        return None
    if "," in body and body.lstrip().startswith("data:"):
        body = body.split(",", 1)[1]
    raw = base64.b64decode(body)
    tmpdir = tempfile.mkdtemp(prefix="solver-audio-")
    try:
        src = os.path.join(tmpdir, "in.audio")
        wav = os.path.join(tmpdir, "clip.wav")
        with open(src, "wb") as f:
            f.write(raw)
        if not shutil.which("ffmpeg"):
            return None
        subprocess.run(
            [
                "ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
                "-i", src, "-ac", "1", "-ar", "16000",
                "-af", "silenceremove=start_periods=1:start_silence=0.1:start_threshold=-45dB",
                wav,
            ],
            check=True,
            timeout=15,
        )
        if not os.path.exists(wav):
            return None
        wav_bytes = open(wav, "rb").read()
        # 1. Primary: Modulate Velma-2 STT
        if MODULATE_API_KEY:
            try:
                boundary = f"----mod{int(time.time()*1000)}"
                parts = []
                for k, v in (
                    ("speaker_diarization", "false"),
                    ("emotion_signal", "false"),
                    ("accent_signal", "false"),
                ):
                    parts.append(
                        f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'
                    )
                parts.append(
                    f'--{boundary}\r\nContent-Disposition: form-data; name="upload_file"; filename="clip.wav"\r\n'
                    f"Content-Type: audio/wav\r\n\r\n"
                )
                payload = "".join(parts).encode() + wav_bytes + f"\r\n--{boundary}--\r\n".encode()
                with httpx.Client(timeout=30.0) as client:
                    r = client.post(
                        "https://platform.modulate.ai/api/velma-2-stt-batch",
                        content=payload,
                        headers={
                            "X-API-Key": MODULATE_API_KEY,
                            "Content-Type": f"multipart/form-data; boundary={boundary}",
                        },
                    )
                    if r.status_code == 200:
                        p = r.json()
                        utts = p.get("utterances") or []
                        text = " ".join((u.get("text") or "").strip() for u in utts).strip()
                        if not text:
                            text = (p.get("transcript") or p.get("text") or "").strip()
                        if text:
                            return text
            except Exception:
                pass
        # 2. Secondary: Groq whisper-large-v3-turbo
        if GROQ_API_KEY:
            try:
                with httpx.Client(timeout=30.0) as client:
                    r = client.post(
                        "https://api.groq.com/openai/v1/audio/transcriptions",
                        headers={"Authorization": f"Bearer {GROQ_API_KEY}"},
                        data={"model": "whisper-large-v3-turbo", "response_format": "text"},
                        files={"file": ("clip.wav", wav_bytes, "audio/wav")},
                    )
                    if r.status_code == 200 and r.text.strip():
                        return r.text.strip()
            except Exception:
                pass
        return None
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


async def solve_complex_image_vlm(task: dict) -> Optional[dict]:
    """Classify 3x3 or 4x4 grid via OpenAI-compatible VLM if configured."""
    if not (VLM_BASE_URL and VLM_MODEL):
        return None
    images = task.get("imagesBase64") or []
    if not images and task.get("body"):
        images = [task["body"]]
    if not images:
        return None
    meta = task.get("metadata") or {}
    instruction = meta.get("Task") or task.get("comment") or "Select matching grid cells"
    grid = meta.get("Grid") or "3x3"
    n_cells = 16 if "4x4" in grid else 9
    b64 = images[0]
    if not b64.startswith("data:"):
        b64 = f"data:image/png;base64,{b64}"
    prompt = (
        f"You are classifying a {grid} captcha grid (cells numbered 1..{n_cells} in reading order, "
        f"left-to-right, top-to-bottom). Instruction: {instruction}. "
        f"Reply ONLY with a JSON object {{\"cells\": [list of 1-indexed matching cell numbers]}}."
    )
    headers = {"Content-Type": "application/json"}
    if VLM_API_KEY:
        headers["Authorization"] = f"Bearer {VLM_API_KEY}"
    body = {
        "model": VLM_MODEL,
        "temperature": 0.0,
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": prompt},
                    {"type": "image_url", "image_url": {"url": b64}},
                ],
            }
        ],
    }
    async with httpx.AsyncClient(timeout=25.0) as client:
        r = await client.post(f"{VLM_BASE_URL.rstrip('/')}/chat/completions", headers=headers, json=body)
        if r.status_code != 200:
            return None
        content = r.json()["choices"][0]["message"]["content"]
        m = re.search(r"\{.*\}", content, re.S)
        if not m:
            return None
        parsed = json.loads(m.group(0))
        cells = set(int(x) for x in (parsed.get("cells") or []) if 1 <= int(x) <= n_cells)
        ans = [i in cells for i in range(1, n_cells + 1)]
        return {"answer": ans, "cells": sorted(cells)}


async def solve_browser_local(canonical_type: str, task: dict) -> Optional[dict]:
    """
    Call local browser engine on 127.0.0.1:8191 (minter.py / EzSolver / trawl) if running.
    Supports both:
      - Persistent Chromium token minter (:8191/solve) for Turnstile & reCAPTCHA v2
      - trawl /scrape or /v1 clearance engine (returns cookies + HTML + token if extracted)
    """
    url = task.get("websiteURL")
    sitekey = task.get("websiteKey") or ""
    if not url:
        return None
    async with httpx.AsyncClient(timeout=50.0) as client:
        # 1. Try local persistent Chromium minter (:8191/solve)
        if canonical_type in ("TurnstileTask", "RecaptchaV2Task", "RecaptchaV2TaskProxyless") and sitekey:
            kind = "recaptcha_v2" if "Recaptcha" in canonical_type else "turnstile"
            try:
                r = await client.post(
                    f"{TRAWL_URL}/solve",
                    json={
                        "kind": kind,
                        "siteurl": url,
                        "sitekey": sitekey,
                        "url": url,
                        "websiteURL": url,
                        "websiteKey": sitekey,
                    },
                )
                if r.status_code == 200:
                    d = r.json()
                    tok = d.get("token") or (d.get("solution") or {}).get("token")
                    if isinstance(tok, str) and len(tok) > 8:
                        if kind == "recaptcha_v2":
                            return {"gRecaptchaResponse": tok, "token": tok, "userAgent": d.get("userAgent") or DEFAULT_UA}
                        return {"token": tok, "userAgent": d.get("userAgent") or DEFAULT_UA}
            except Exception:
                pass
        # 2. Try trawl /scrape
        try:
            payload: dict[str, Any] = {
                "url": url,
                "solveEmbeddedCaptchas": True,
                "timeoutMs": TRAWL_TIMEOUT_MS,
            }
            if task.get("proxyAddress") and task.get("proxyPort"):
                ptype = (task.get("proxyType") or "http").lower()
                auth = ""
                if task.get("proxyLogin"):
                    auth = f"{task['proxyLogin']}:{task.get('proxyPassword','')}@"
                payload["proxyUrl"] = f"{ptype}://{auth}{task['proxyAddress']}:{task['proxyPort']}"
            r = await client.post(f"{TRAWL_URL}/scrape", json=payload)
            if r.status_code == 200:
                d = r.json()
                tok = d.get("turnstileToken") or d.get("token")
                if isinstance(tok, str) and tok:
                    return {"token": tok, "userAgent": d.get("userAgent") or DEFAULT_UA}
                if canonical_type == "CloudflareChallengeTask" and d.get("cookies"):
                    return {
                        "cookies": d["cookies"],
                        "userAgent": d.get("userAgent") or DEFAULT_UA,
                    }
        except Exception:
            pass
    return None


def solve_slider_local(task: dict) -> Optional[dict]:
    """Local ddddocr slide_match gap detector (<30ms CPU, $0)."""
    target_b64 = task.get("targetBase64") or task.get("sliceBase64") or ""
    bg_b64 = task.get("backgroundBase64") or task.get("bgBase64") or task.get("body") or ""
    if not (target_b64 and bg_b64):
        return None
    import ddddocr
    det = ddddocr.DdddOcr(det=False, ocr=False, show_ad=False)
    res = det.slide_match(base64.b64decode(target_b64), base64.b64decode(bg_b64), simple_target=True)
    if res and "target" in res:
        x0, y0, x1, y1 = res["target"]
        return {"x": x0, "y": y0, "target": res["target"]}
    return None


# ------------------------------------------------------------------ paid upstream adapters
def to_capmonster_task(canonical_type: str, task: dict) -> dict:
    t = dict(task)
    has_proxy = bool(t.get("proxyAddress") and t.get("proxyPort"))
    if canonical_type == "TurnstileTask":
        t["type"] = "TurnstileTask" if has_proxy else "TurnstileTaskProxyless"
    elif canonical_type == "CloudflareChallengeTask":
        t["type"] = "TurnstileTask"
        t.setdefault("cloudflareTaskType", "token")
    elif canonical_type in ("RecaptchaV2Task", "RecaptchaV2TaskProxyless"):
        t["type"] = "RecaptchaV2Task" if has_proxy else "RecaptchaV2TaskProxyless"
    elif canonical_type in ("HCaptchaTask", "HCaptchaTaskProxyless"):
        t["type"] = "HCaptchaTask" if has_proxy else "HCaptchaTaskProxyless"
    elif canonical_type in ("GeeTestTask", "GeeTestTaskProxyless"):
        t["type"] = "GeeTestTask" if has_proxy else "GeeTestTaskProxyless"
    elif canonical_type == "DataDomeTask":
        t["type"] = "CustomTask"
        t["class"] = "DataDome"
    return t


def to_capsolver_task(canonical_type: str, task: dict) -> dict:
    t = dict(task)
    has_proxy = bool(t.get("proxyAddress") and t.get("proxyPort"))
    mapping = {
        "TurnstileTask": "AntiTurnstileTaskProxyLess",
        "CloudflareChallengeTask": "AntiCloudflareTask",
        "RecaptchaV2Task": "ReCaptchaV2Task" if has_proxy else "ReCaptchaV2TaskProxyLess",
        "RecaptchaV2TaskProxyless": "ReCaptchaV2TaskProxyLess",
        "RecaptchaV2EnterpriseTask": "ReCaptchaV2EnterpriseTask" if has_proxy else "ReCaptchaV2EnterpriseTaskProxyLess",
        "RecaptchaV3TaskProxyless": "ReCaptchaV3TaskProxyLess",
        "RecaptchaV3EnterpriseTask": "ReCaptchaV3EnterpriseTaskProxyLess",
        "HCaptchaTask": "HCaptchaTask" if has_proxy else "HCaptchaTaskProxyLess",
        "HCaptchaTaskProxyless": "HCaptchaTaskProxyLess",
        "GeeTestTask": "GeeTestTask" if has_proxy else "GeeTestTaskProxyLess",
        "GeeTestTaskProxyless": "GeeTestTaskProxyLess",
        "DataDomeTask": "AntiDataDomeTask",
        "AmazonTask": "AntiAwsWafTask" if has_proxy else "AntiAwsWafTaskProxyLess",
        "ImageToTextTask": "ImageToTextTask",
    }
    t["type"] = mapping.get(canonical_type, canonical_type)
    return t


async def dispatch_and_poll_upstream(
    provider: str, base_url: str, api_key: str, payload_task: dict, max_wait: float = 85.0
) -> tuple[Optional[dict], float, Optional[str]]:
    """Create and poll a task on CapMonster or CapSolver. Returns (solution, cost, upstream_id)."""
    if not api_key or not cb_available(provider):
        return None, 0.0, None
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            r = await client.post(
                f"{base_url}/createTask",
                json={"clientKey": api_key, "task": payload_task},
            )
            if r.status_code != 200:
                cb_record(provider, False)
                return None, 0.0, None
            data = r.json()
            if data.get("errorId") != 0:
                cb_record(provider, False)
                return None, 0.0, None
            if data.get("status") == "ready" and data.get("solution"):
                cb_record(provider, True)
                return data["solution"], float(data.get("cost") or 0.001), str(data.get("taskId", "sync"))
            up_id = data.get("taskId")
            if up_id is None:
                cb_record(provider, False)
                return None, 0.0, None

            deadline = time.time() + max_wait
            while time.time() < deadline:
                await asyncio.sleep(2.0)
                pr = await client.post(
                    f"{base_url}/getTaskResult",
                    json={"clientKey": api_key, "taskId": up_id},
                )
                if pr.status_code != 200:
                    continue
                pdata = pr.json()
                if pdata.get("errorId") == 0 and pdata.get("status") == "ready":
                    cb_record(provider, True)
                    return (
                        pdata.get("solution"),
                        float(pdata.get("cost") or 0.001),
                        str(up_id),
                    )
                if pdata.get("errorId") == 1:
                    cb_record(provider, False)
                    return None, 0.0, str(up_id)
        cb_record(provider, False)
        return None, 0.0, str(up_id)
    except Exception:
        cb_record(provider, False)
        return None, 0.0, None


# ------------------------------------------------------------------ worker loop
_worker_task: asyncio.Task | None = None


async def process_one(row: sqlite3.Row) -> None:
    task = json.loads(row["task_json"])
    canonical_type = row["type"]
    client_id = row["client_id"]
    client = db().execute("SELECT * FROM clients WHERE id=?", (client_id,)).fetchone()
    solution: Any = None
    cost = 0.0
    handler_used: Optional[str] = None
    upstream_id: Optional[str] = None
    upstream_provider: Optional[str] = None
    error_code: Optional[str] = None

    # 1. Local attempt
    local_budget = LOCAL_ATTEMPTS.get(canonical_type, LOCAL_ATTEMPTS["_default"])
    if row["local_attempts"] < local_budget:
        db().execute(
            "UPDATE tasks SET local_attempts=local_attempts+1, attempts=attempts+1 WHERE id=?",
            (row["id"],),
        )
        db().commit()
        try:
            if canonical_type == "ImageToTextTask":
                text = await asyncio.to_thread(solve_ocr, task)
                if text:
                    solution = {"text": text}
                    cost = VIRTUAL_LOCAL_COST["ImageToTextTask"]
                    handler_used = "local:ddddocr"
            elif canonical_type == "AudioTask":
                text = await asyncio.to_thread(solve_audio_sync, task)
                if text:
                    solution = {"text": text}
                    cost = VIRTUAL_LOCAL_COST["AudioTask"]
                    handler_used = "local:audio_stt"
            elif canonical_type == "ComplexImageTask":
                meta = task.get("metadata") or {}
                if meta.get("Task") == "bills_audio":
                    text = await asyncio.to_thread(solve_audio_sync, task)
                    if text:
                        solution = {"answer": text}
                        cost = VIRTUAL_LOCAL_COST["AudioTask"]
                        handler_used = "local:audio_stt"
                else:
                    sol = await solve_complex_image_vlm(task)
                    if sol:
                        solution = sol
                        cost = VIRTUAL_LOCAL_COST["ComplexImageTask"]
                        handler_used = "local:vlm_grid"
            elif canonical_type in ("TurnstileTask", "CloudflareChallengeTask", "RecaptchaV2Task", "RecaptchaV2TaskProxyless"):
                sol = await solve_browser_local(canonical_type, task)
                if sol:
                    solution = sol
                    cost = VIRTUAL_LOCAL_COST.get(canonical_type, 0.0005)
                    handler_used = "local:browser_minter"
            elif canonical_type in ("GeeTestTask", "GeeTestTaskProxyless", "CustomTask"):
                sol = await asyncio.to_thread(solve_slider_local, task)
                if sol:
                    solution = sol
                    cost = 0.0002
                    handler_used = "local:ddddocr_slider"
        except Exception:
            solution = None

    # 2. Paid fallback ladder (CapMonster -> CapSolver)
    if solution is None and client is not None:
        ok, reason = budget_ok(client, canonical_type)
        if ok:
            if CAPMONSTER_KEY and cb_available("capmonster"):
                cm_task = to_capmonster_task(canonical_type, task)
                sol, up_cost, up_id = await dispatch_and_poll_upstream(
                    "capmonster", CAPMONSTER_URL, CAPMONSTER_KEY, cm_task
                )
                if sol is not None:
                    solution = sol
                    cost = up_cost
                    handler_used = "paid:capmonster"
                    upstream_id = up_id
                    upstream_provider = "capmonster"
                    record_spend(client_id, canonical_type, "capmonster", up_cost)
            if solution is None and CAPSOLVER_KEY and cb_available("capsolver"):
                cs_task = to_capsolver_task(canonical_type, task)
                sol, up_cost, up_id = await dispatch_and_poll_upstream(
                    "capsolver", CAPSOLVER_URL, CAPSOLVER_KEY, cs_task
                )
                if sol is not None:
                    solution = sol
                    cost = up_cost
                    handler_used = "paid:capsolver"
                    upstream_id = up_id
                    upstream_provider = "capsolver"
                    record_spend(client_id, canonical_type, "capsolver", up_cost)
        else:
            error_code = "ERROR_CAPTCHA_UNSOLVABLE"

    now = time.time()
    if solution is not None:
        db().execute(
            """
            UPDATE tasks
              SET status='ready',
                  solution=?,
                  cost=?,
                  charged=?,
                  handler=?,
                  upstream_id=?,
                  upstream_provider=?,
                  completed_at=?
            WHERE id=?
           """,
            (
                json.dumps(solution),
                cost,
                # Only a paid upstream handler actually debits client balance.
                1 if str(handler_used).startswith("paid:") else 0,
                handler_used,
                upstream_id,
                upstream_provider,
                now,
                row["id"],
            ),
        )
        if str(handler_used).startswith("paid:"):
            db().execute(
                "UPDATE clients SET balance = MAX(0, balance - ?) WHERE id=?",
                (cost, client_id),
            )
    else:
        db().execute(
            """
            UPDATE tasks
               SET status='failed',
                   error_code=COALESCE(?, 'ERROR_CAPTCHA_UNSOLVABLE'),
                   completed_at=?
             WHERE id=?
            """,
            (error_code, now, row["id"]),
        )
    db().commit()


async def worker_loop() -> None:
    sem = asyncio.Semaphore(int(os.environ.get("SOLVER_CONCURRENCY", "4")))
    last_cleanup = 0.0
    while True:
        now = time.time()
        if now - last_cleanup > 3600:
            db().execute("DELETE FROM tasks WHERE created_at < ?", (now - 30 * 86400,))
            db().commit()
            last_cleanup = now

        db().execute(
            """
            UPDATE tasks
               SET status = CASE WHEN attempts < 2 THEN 'queued' ELSE 'failed' END,
                   claimed_at = NULL,
                   error_code = CASE WHEN attempts < 2 THEN NULL ELSE 'ERROR_CAPTCHA_UNSOLVABLE' END
             WHERE status='processing' AND claimed_at < ?
            """,
            (now - 90,),
        )
        row = db().execute(
            "SELECT * FROM tasks WHERE status='queued' ORDER BY id LIMIT 1"
        ).fetchone()
        if row is None:
            db().commit()
            await asyncio.sleep(0.15)
            continue
        cur = db().execute(
            "UPDATE tasks SET status='processing', claimed_at=? WHERE id=? AND status='queued'",
            (now, row["id"]),
        )
        db().commit()
        # A concurrent worker may have claimed this row first; only process
        # it if we actually won the claim (rowcount 1).
        if cur.rowcount != 1:
            continue

        async def _run(r: sqlite3.Row) -> None:
            async with sem:
                try:
                    await process_one(r)
                except Exception:
                    db().execute(
                        "UPDATE tasks SET status='failed', error_code='ERROR_CAPTCHA_UNSOLVABLE', completed_at=? WHERE id=?",
                        (time.time(), r["id"]),
                    )
                    db().commit()

        asyncio.create_task(_run(row))


# ------------------------------------------------------------------ FastAPI app
@asynccontextmanager
async def lifespan(app: FastAPI):
    global _worker_task
    db()
    await asyncio.to_thread(get_ocr)
    _worker_task = asyncio.create_task(worker_loop())
    yield
    if _worker_task:
        _worker_task.cancel()


app = FastAPI(title="solver", version="1.2.0", lifespan=lifespan)


def err(code: str, description: str = "") -> dict:
    return {"errorId": 1, "errorCode": code, "errorDescription": description}


async def enqueue_or_dedupe(client: sqlite3.Row, raw_key: str, task: dict, callback_url: Optional[str] = None) -> tuple[Optional[int], Optional[dict]]:
    _, nocache = clean_key(raw_key)
    raw_type = (task.get("type") or "").strip()
    if not raw_type:
        return None, err("ERROR_TASK_ABSENT")
    canonical_type = TASK_ALIASES.get(raw_type, raw_type)
    if client["balance"] <= 0:
        return None, err("ERROR_ZERO_BALANCE")

    if "%" in (task.get("proxyLogin") or "") or "%" in (task.get("proxyPassword") or ""):
        return None, err("ERROR_PROXY_CREDENTIALS_INVALID_CHARACTER")

    if canonical_type == "ImageToTextTask":
        raw_b64 = task.get("body") or ""
        if len(raw_b64) > 68000:
            return None, err("ERROR_TOO_BIG_CAPTCHA_FILESIZE")
        if len(raw_b64) < 60:
            return None, err("ERROR_ZERO_CAPTCHA_FILESIZE")

    now = time.time()
    ckey = make_cache_key(canonical_type, task, nocache)
    conn = db()

    if ckey:
        ttl = CACHE_TTL.get(canonical_type, 0)
        cached = conn.execute(
            """
            SELECT * FROM tasks
             WHERE cache_key=?
               AND ((status='ready' AND completed_at > ?)
                    OR (status IN ('queued','processing') AND created_at > ?))
             ORDER BY id DESC LIMIT 1
            """,
            (ckey, now - ttl, now - 60),
        ).fetchone()
        if cached is not None:
            if cached["status"] == "ready":
                cur = conn.execute(
                    """
                    INSERT INTO tasks(client_id,type,raw_type,task_json,cache_key,status,handler,solution,cost,charged,created_at,completed_at)
                    VALUES(?,?,?,?,?,'ready','cache',?,0.0,1,?,?)
                    """,
                    (
                        client["id"],
                        canonical_type,
                        raw_type,
                        json.dumps(task),
                        ckey,
                        cached["solution"],
                        now,
                        now,
                    ),
                )
                conn.commit()
                return cur.lastrowid, None
            elif cached["client_id"] == client["id"]:
                return cached["id"], None

    cur = conn.execute(
        "INSERT INTO tasks(client_id,type,raw_type,task_json,cache_key,created_at) VALUES(?,?,?,?,?,?)",
        (client["id"], canonical_type, raw_type, json.dumps(task), ckey, now),
    )
    conn.commit()
    task_id = cur.lastrowid

    if callback_url and callback_url.startswith("https://"):
        if not re.search(r"://(localhost|127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)", callback_url):
            async def _cb():
                try:
                    async with httpx.AsyncClient(timeout=2.0) as c:
                        await c.post(callback_url, json={"taskId": task_id})
                except Exception:
                    pass
            asyncio.create_task(_cb())

    return task_id, None


@app.post("/createTask")
async def create_task(request: Request):
    body = await request.json()
    ip = request.client.host if request.client else "0.0.0.0"
    if check_ban(ip):
        return JSONResponse(err("ERROR_IP_BANNED"))
    raw_key = body.get("clientKey") or ""
    client = get_client(raw_key)
    if client is None:
        record_failure(ip)
        return JSONResponse(err("ERROR_KEY_DOES_NOT_EXIST"))
    task = body.get("task") or {}
    task_id, error_resp = await enqueue_or_dedupe(client, raw_key, task, body.get("callbackUrl"))
    if error_resp is not None:
        return JSONResponse(error_resp)
    return JSONResponse({"errorId": 0, "taskId": task_id})


@app.post("/getTaskResult")
async def get_task_result(request: Request):
    body = await request.json()
    ip = request.client.host if request.client else "0.0.0.0"
    if check_ban(ip):
        return JSONResponse(err("ERROR_IP_BANNED"))
    client = get_client(body.get("clientKey") or "")
    if client is None:
        record_failure(ip)
        return JSONResponse(err("ERROR_KEY_DOES_NOT_EXIST"))
    task_id = body.get("taskId")
    try:
        task_id = int(task_id)
    except Exception:
        record_failure(ip)
        return JSONResponse(err("ERROR_NO_SUCH_CAPCHA_ID"))

    polls = _poll_count.get(task_id, 0) + 1
    _poll_count[task_id] = polls
    if polls > 120:
        record_failure(ip)
        return JSONResponse(err("ERROR_TOO_MUCH_REQUESTS"))

    row = db().execute(
        "SELECT * FROM tasks WHERE id=? AND client_id=?", (task_id, client["id"])
    ).fetchone()
    if row is None:
        record_failure(ip)
        return JSONResponse(err("ERROR_NO_SUCH_CAPCHA_ID"))
    if row["completed_at"] and (time.time() - row["completed_at"] > 3600):
        return JSONResponse(err("ERROR_NO_SUCH_CAPCHA_ID"))
    if row["status"] in ("queued", "processing"):
        return JSONResponse({"errorId": 0, "status": "processing"})
    if row["status"] == "ready":
        solution = json.loads(row["solution"])
        return JSONResponse({
            "errorId": 0,
            "status": "ready",
            "solution": solution,
            "cost": row["cost"],
        })
    code = row["error_code"] or "ERROR_CAPTCHA_UNSOLVABLE"
    return JSONResponse(err(code))


@app.post("/solve")
async def solve_sync(request: Request):
    """
    Synchronous one-shot endpoint (matches CapMonster MCP get_task_result_wait).
    Body: {"clientKey": "...", "task": {...}, "timeout": 60, "pollInterval": 0.5}
    """
    body = await request.json()
    ip = request.client.host if request.client else "0.0.0.0"
    if check_ban(ip):
        return JSONResponse(err("ERROR_IP_BANNED"))
    raw_key = body.get("clientKey") or ""
    client = get_client(raw_key)
    if client is None:
        record_failure(ip)
        return JSONResponse(err("ERROR_KEY_DOES_NOT_EXIST"))
    task = body.get("task") or {}
    timeout_s = min(float(body.get("timeout") or 60.0), 120.0)
    interval_s = max(float(body.get("pollInterval") or 0.3), 0.1)

    task_id, error_resp = await enqueue_or_dedupe(client, raw_key, task)
    if error_resp is not None:
        return JSONResponse(error_resp)

    deadline = time.time() + timeout_s
    while time.time() < deadline:
        row = db().execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        if row and row["status"] == "ready":
            return JSONResponse({
                "errorId": 0,
                "taskId": task_id,
                "status": "ready",
                "solution": json.loads(row["solution"]),
                "cost": row["cost"],
                "handler": row["handler"],
            })
        if row and row["status"] == "failed":
            return JSONResponse(err(row["error_code"] or "ERROR_CAPTCHA_UNSOLVABLE"))
        await asyncio.sleep(interval_s)
    return JSONResponse(err("ERROR_RECAPTCHA_TIMEOUT", "Task timed out waiting for solution"))


@app.post("/getBalance")
async def get_balance(request: Request):
    body = await request.json()
    client = get_client(body.get("clientKey") or "")
    if client is None:
        return JSONResponse(err("ERROR_KEY_DOES_NOT_EXIST"))
    return JSONResponse({"errorId": 0, "balance": round(float(client["balance"]), 4)})


@app.get("/api/useragent/actual")
async def get_useragent():
    return JSONResponse({"userAgent": DEFAULT_UA})


@app.post("/reportIncorrectImageCaptcha")
@app.post("/reportIncorrectTokenCaptcha")
@app.post("/reportIncorrectRecaptcha")
async def report_incorrect(request: Request):
    body = await request.json()
    if get_client(body.get("clientKey") or "") is None:
        return JSONResponse(err("ERROR_KEY_DOES_NOT_EXIST"))
    tid = body.get("taskId")
    if isinstance(tid, int):
        db().execute("UPDATE tasks SET error_code='REPORTED_INCORRECT' WHERE id=?", (tid,))
        db().commit()
    return JSONResponse({"errorId": 0, "status": "success"})


# ------------------------------------------------------------------ 2Captcha legacy compatibility (in.php / res.php)
@app.api_route("/in.php", methods=["GET", "POST"])
async def legacy_in(request: Request):
    params = dict(request.query_params)
    if request.method == "POST":
        raw_body = (await request.body()).decode("utf-8", errors="ignore")
        ct = (request.headers.get("content-type") or "").lower()
        if "application/json" in ct:
            try:
                params.update({k: str(v) for k, v in json.loads(raw_body).items()})
            except Exception:
                pass
        else:
            import urllib.parse
            for k, v in urllib.parse.parse_qsl(raw_body, keep_blank_values=True):
                params[k] = v
    key = params.get("key") or ""
    as_json = str(params.get("json", "0")) == "1"
    client = get_client(key)
    if client is None:
        return JSONResponse({"status": 0, "request": "ERROR_KEY_DOES_NOT_EXIST"}) if as_json else PlainTextResponse("ERROR_KEY_DOES_NOT_EXIST")
    method = (params.get("method") or "").lower()
    if method in ("base64", "post"):
        task = {"type": "ImageToTextTask", "body": params.get("body", "")}
    elif method == "turnstile":
        task = {"type": "TurnstileTask", "websiteURL": params.get("pageurl", ""), "websiteKey": params.get("sitekey", "")}
    elif method == "userrecaptcha":
        task = {"type": "RecaptchaV2TaskProxyless", "websiteURL": params.get("pageurl", ""), "websiteKey": params.get("googlekey", "")}
    elif method == "hcaptcha":
        task = {"type": "HCaptchaTaskProxyless", "websiteURL": params.get("pageurl", ""), "websiteKey": params.get("sitekey", "")}
    else:
        return JSONResponse({"status": 0, "request": "ERROR_TASK_NOT_SUPPORTED"}) if as_json else PlainTextResponse("ERROR_TASK_NOT_SUPPORTED")

    tid, er = await enqueue_or_dedupe(client, key, task)
    if er is not None:
        code = er["errorCode"]
        return JSONResponse({"status": 0, "request": code}) if as_json else PlainTextResponse(code)
    return JSONResponse({"status": 1, "request": str(tid)}) if as_json else PlainTextResponse(f"OK|{tid}")


@app.get("/res.php")
async def legacy_res(request: Request):
    params = dict(request.query_params)
    key = params.get("key") or ""
    as_json = str(params.get("json", "0")) == "1"
    client = get_client(key)
    if client is None:
        return JSONResponse({"status": 0, "request": "ERROR_KEY_DOES_NOT_EXIST"}) if as_json else PlainTextResponse("ERROR_KEY_DOES_NOT_EXIST")
    action = (params.get("action") or "get").lower()
    if action == "getbalance":
        b = round(float(client["balance"]), 4)
        return JSONResponse({"status": 1, "request": str(b)}) if as_json else PlainTextResponse(str(b))
    try:
        tid = int(params.get("id") or 0)
    except Exception:
        return JSONResponse({"status": 0, "request": "ERROR_NO_SUCH_CAPCHA_ID"}) if as_json else PlainTextResponse("ERROR_NO_SUCH_CAPCHA_ID")
    row = db().execute("SELECT * FROM tasks WHERE id=? AND client_id=?", (tid, client["id"])).fetchone()
    if row is None:
        return JSONResponse({"status": 0, "request": "ERROR_NO_SUCH_CAPCHA_ID"}) if as_json else PlainTextResponse("ERROR_NO_SUCH_CAPCHA_ID")
    if row["status"] in ("queued", "processing"):
        return JSONResponse({"status": 0, "request": "CAPCHA_NOT_READY"}) if as_json else PlainTextResponse("CAPCHA_NOT_READY")
    if row["status"] == "ready":
        sol = json.loads(row["solution"])
        val = sol.get("token") or sol.get("gRecaptchaResponse") or sol.get("text") or json.dumps(sol)
        return JSONResponse({"status": 1, "request": val}) if as_json else PlainTextResponse(f"OK|{val}")
    code = row["error_code"] or "ERROR_CAPTCHA_UNSOLVABLE"
    return JSONResponse({"status": 0, "request": code}) if as_json else PlainTextResponse(code)


# ------------------------------------------------------------------ Discovery & Observability
@app.get("/supportedTasks")
async def supported_tasks():
    return JSONResponse({
        "service": "solver",
        "version": "1.2.0",
        "protocol": ["CapMonster Cloud", "Anti-Captcha v2", "CapSolver", "2Captcha in.php/res.php", "Sync /solve"],
        "tasks": {
            "ImageToTextTask": {"tier": "local_only", "engine": "ddddocr_onnx", "ip_binding": "none"},
            "AudioTask": {"tier": "local_only", "engine": "modulate_velma2_or_groq_whisper", "ip_binding": "none"},
            "ComplexImageTask": {"tier": "local_then_paid", "engine": "vlm_or_capmonster", "ip_binding": "none"},
            "TurnstileTask": {"tier": "local_then_paid", "engine": "browser_or_capmonster", "ip_binding": "widget_token_cross_ip"},
            "CloudflareChallengeTask": {"tier": "local_then_paid", "engine": "trawl_or_capmonster_proxied", "ip_binding": "clearance_cookie_ip_bound_PROXY_REQUIRED"},
            "RecaptchaV2TaskProxyless": {"tier": "paid_fallback", "engine": "capmonster_or_capsolver", "ip_binding": "widget_token_cross_ip"},
            "RecaptchaV3TaskProxyless": {"tier": "in_lane_recommended_or_paid", "engine": "capmonster_or_capsolver", "ip_binding": "score_bound_to_solving_ip"},
            "HCaptchaTaskProxyless": {"tier": "paid_fallback", "engine": "capmonster_or_capsolver", "ip_binding": "widget_token_cross_ip"},
            "GeeTestTaskProxyless": {"tier": "paid_fallback", "engine": "capmonster_or_capsolver", "ip_binding": "widget_token_cross_ip"},
        },
    })


@app.get("/health")
async def health():
    return JSONResponse({"status": "ok", "fallback_enabled": fallback_enabled()})


@app.get("/stats")
async def stats():
    conn = db()
    total = conn.execute("SELECT COUNT(*) c FROM tasks").fetchone()["c"]
    by_status = {
        r["status"]: r["c"]
        for r in conn.execute("SELECT status, COUNT(*) c FROM tasks GROUP BY status")
    }
    by_type_handler = [
        dict(r)
        for r in conn.execute(
            """
            SELECT type, COALESCE(handler,'none') handler, status, COUNT(*) count,
                   ROUND(AVG(CASE WHEN completed_at IS NOT NULL THEN completed_at - created_at END), 3) avg_latency_s
              FROM tasks
             GROUP BY type, handler, status
            """
        ).fetchall()
    ]
    d = day_str()
    spend_today = [
        dict(r)
        for r in conn.execute(
            "SELECT type, provider, ROUND(SUM(amount), 4) amount FROM spend WHERE day=? GROUP BY type, provider",
            (d,),
        ).fetchall()
    ]
    clients = [
        dict(r)
        for r in conn.execute(
            "SELECT id, name, ROUND(balance, 4) balance, monthly_cap, revoked FROM clients"
        ).fetchall()
    ]
    return JSONResponse({
        "total_tasks": total,
        "by_status": by_status,
        "by_type_handler": by_type_handler,
        "spend_today": spend_today,
        "daily_caps": DAILY_CAPS,
        "global_daily_cap": GLOBAL_DAILY_CAP,
        "fallback_enabled": fallback_enabled(),
        "upstreams_configured": {
            "capmonster": bool(CAPMONSTER_KEY),
            "capsolver": bool(CAPSOLVER_KEY),
            "modulate_stt": bool(MODULATE_API_KEY),
            "groq_stt": bool(GROQ_API_KEY),
            "vlm": bool(VLM_BASE_URL and VLM_MODEL),
        },
        "circuit_breakers": {
            p: {"failures": _cb_failures.get(p, 0), "open": not cb_available(p)}
            for p in ("capmonster", "capsolver")
        },
        "clients": clients,
    })


@app.api_route("/admin/killswitch/{state}", methods=["GET", "POST"])
async def killswitch(state: str, request: Request):
    """Flip the paid-fallback killswitch. Admin-key gated (not clientKey).

    Only a caller presenting the dedicated admin key may re-enable paid
    fallback. A killswitch deletable by any valid clientKey would let one
    fleet tool silently spend the whole box upstream the moment a paid key
    is configured.
    """
    ip = request.client.host if request.client else ""
    admin_key = os.environ.get("SOLVER_ADMIN_KEY", "")
    supplied = (request.headers.get("X-Solver-Admin-Key") or "").strip()
    if not admin_key or not secrets.compare_digest(supplied, admin_key):
        if ip in ("127.0.0.1", "::1"):
            # Localhost (the service's own box) is trusted for ops tooling,
            # but still only without a supplied-but-wrong key.
            if supplied and not secrets.compare_digest(supplied, admin_key):
                return JSONResponse(err("ERROR_FORBIDDEN"))
        else:
            return JSONResponse({"errorId": 1, "errorCode": "ERROR_FORBIDDEN",
                                 "errorDescription": "admin key required"})
    os.makedirs(os.path.dirname(FALLBACK_OFF_FILE), exist_ok=True)
    # Audit every flip, admin key or localhost.
    try:
        action = "killswitch_off" if state == "off" else ("killswitch_on" if state == "on" else "killswitch_invalid")
        conn = db()
        conn.execute("INSERT INTO audit(ts, ip, action) VALUES(?,?,?)",
                     (time.time(), ip, action))
        conn.commit()
    except Exception:
        pass
    if state == "off":
        open(FALLBACK_OFF_FILE, "a").close()
        return JSONResponse({"fallback_enabled": False})
    if state == "on":
        for f in (FALLBACK_OFF_FILE, "/etc/solver/FALLBACK_OFF"):
            try:
                os.remove(f)
            except OSError:
                pass
        return JSONResponse({"fallback_enabled": True})
    return JSONResponse(err("ERROR_INVALID_TASK"))


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("SOLVER_PORT", "8199")))
