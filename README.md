# solver-service

In-house CAPTCHA solver API + browser token minter, as deployed on VPS `23.230.253.65`.

## Components
- `app.py` — FastAPI service (`uvicorn app:app --host 127.0.0.1 --port 8199 --workers 1`), systemd `solver-api.service`.
  - `POST /solve` (sync), `/createTask` + `/getTaskResult` (async), `/admin/killswitch/{on|off}`.
  - Local handlers: `ImageToTextTask` (ddddocr), `AudioTask` (ffmpeg + Modulate/Groq SaaS STT), `ComplexImageTask` (in-house VLM, only if `VLM_BASE_URL`/`VLM_MODEL` set), browser minter services.
  - Paid fallback ladder (CapMonster → CapSolver) is **hard-disabled** while `/var/lib/solver/FALLBACK_OFF` exists and no provider key is set.
- `minter.py` — persistent Chromium + Xvfb token minter on `127.0.0.1:8191`, systemd `solver-minter.service`. Turnstile / reCAPTCHA v2 checkbox. Serialized (one tab); restarts browser every 25 solves.

## Runtime config (secrets.env, NOT committed)
- `MODULATE_API_KEY`, `GROQ_API_KEY` — SaaS STT for audio.
- `SOLVER_ADMIN_KEY` — required for `POST /admin/killswitch` (non-localhost). No clientKey can flip the killswitch.
- `CAPMONSTER_KEY`/`CAPSOLVER_KEY` — leave empty: enabling either is a paid-spend decision and must be signed off.
- `SOLVER_CONCURRENCY` (default 4), `VLM_BASE_URL`/`VLM_MODEL` (grid VLM).
- Killswitch file: `/var/lib/solver/FALLBACK_OFF`. Fallback is OFF when the file exists. Do not remove it without authorization.

## Deploy
1. `scp app.py root@23.230.253.65:/opt/solver/app/app.py` (backup the live file first).
2. `systemctl restart solver-api.service`.
3. Verify `GET /status` → `fallback_enabled: false`, `GET /stats` present, and one `ImageToTextTask` through `/opt/lanes/solver-client.py ocr` → `handler: local:ddddocr`.

## Safety rules (audit from `captcha-solver-ops` skill)
- Never invoke a live challenge, a paid path, or a real payment flow during dev/test.
- Keep `FALLBACK_OFF` in place; keep paid provider keys empty.
- Audit table: every killswitch flip records `(ts, ip, action)`.

### Known remaining improvement
Minter is serialized to one browser tab — a slow Turnstile blocks all lanes. Second tab workers (per-tab lock) would parallelize. Not yet implemented.