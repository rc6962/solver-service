#!/usr/bin/env python3
"""
Local Browser Token Minter (:8191) — Turnstile + reCAPTCHA v2/v3 on persistent Chromium + Xvfb.
Runs on 127.0.0.1:8191 inside solver.slice on 23.230.253.65.
"""

import asyncio
import json
import os
import platform
import random
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from typing import Optional

import nodriver as uc

PORT = int(os.environ.get("PORT", 8191))

CHROME_ARGS = [
    "--disable-dev-shm-usage",
    "--disable-background-networking",
    "--disable-background-timer-throttling",
    "--disable-renderer-backgrounding",
    "--disable-breakpad",
    "--disable-component-update",
    "--disable-domain-reliability",
    "--disable-sync",
    "--disable-translate",
    "--mute-audio",
    "--no-first-run",
    "--no-default-browser-check",
    "--disk-cache-size=33554432",
    "--js-flags=--max-old-space-size=256",
]


def _find_chrome() -> str:
    if os.environ.get("CHROME_PATH"):
        return os.environ["CHROME_PATH"]
    for path in (
        "/usr/bin/google-chrome-stable",
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ):
        if os.path.isfile(path):
            return path
    raise FileNotFoundError("Chrome/Chromium executable not found")


def _get_profile_dir() -> str:
    d = os.environ.get("TS_PROFILE_DIR", "/var/lib/solver/ts_profile")
    os.makedirs(d, exist_ok=True)
    return d


def _ensure_display() -> Optional[subprocess.Popen]:
    if platform.system() != "Linux" or os.environ.get("DISPLAY"):
        return None
    xvfb = subprocess.Popen(
        ["Xvfb", ":99", "-screen", "0", "1024x768x16", "-nolisten", "tcp"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    os.environ["DISPLAY"] = ":99"
    time.sleep(0.6)
    return xvfb


async def start_browser() -> uc.Browser:
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    return await uc.start(
        browser_executable_path=_find_chrome(),
        headless=False,
        user_data_dir=_get_profile_dir(),
        browser_args=CHROME_ARGS,
        sandbox=not is_root,
    )


async def solve_turnstile_on_page(page: uc.Tab, sitekey: str, siteurl: str, timeout: int = 40) -> str:
    await page.get(siteurl)
    await asyncio.sleep(0.3)
    await page.evaluate(f"""
        (() => {{
            try {{ window.stop(); }} catch(e) {{}}
            document.body.innerHTML = '';
            window._tsToken = null;
            window._tsError = null;
            window._tsShadowRoot = null;

            const origAttach = Element.prototype.attachShadow;
            Element.prototype.attachShadow = function(init) {{
                const root = origAttach.call(this, {{ ...init, mode: 'open' }});
                window._tsShadowRoot = root;
                return root;
            }};

            const wrap = document.createElement('div');
            wrap.id = '_ts_box';
            wrap.style = 'position:fixed;top:20px;left:20px;z-index:2147483647;';
            document.body.appendChild(wrap);

            window._tsLoad = function () {{
                try {{
                    turnstile.render('#_ts_box', {{
                        sitekey: {json.dumps(sitekey)},
                        callback: function(token) {{ window._tsToken = token; }},
                        'error-callback': function(code) {{ window._tsError = code; }}
                    }});
                }} catch(e) {{
                    window._tsError = String(e);
                }}
            }};

            if (window.turnstile && typeof window.turnstile.render === 'function') {{
                window._tsLoad();
            }} else {{
                const s = document.createElement('script');
                s.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?onload=_tsLoad&render=explicit';
                s.async = true;
                document.head.appendChild(s);
            }}
        }})();
    """)

    async def get_state() -> dict:
        raw = await page.evaluate("""
            JSON.stringify((() => {
                if (window._tsError) return {error: window._tsError};
                if (window._tsToken) return {token: window._tsToken};
                const inp = document.querySelector('#_ts_box [name="cf-turnstile-response"], [name="cf-turnstile-response"]');
                if (inp && inp.value) return {token: inp.value};
                return {};
            })())
        """)
        return json.loads(raw) if raw and raw != "null" else {}

    async def get_cf_iframe_rect() -> Optional[dict]:
        raw = await page.evaluate("""
            JSON.stringify((() => {
                let f = null;
                if (window._tsShadowRoot) {
                    f = window._tsShadowRoot.querySelector('iframe');
                }
                if (!f) {
                    for (const el of document.querySelectorAll('iframe')) {
                        const src = el.src || el.getAttribute('src') || '';
                        if (src.includes('challenges.cloudflare.com')) { f = el; break; }
                    }
                }
                if (f) {
                    const r = f.getBoundingClientRect();
                    if (r.width > 50 && r.height > 20) return {x: r.x, y: r.y, w: r.width, h: r.height};
                }
                return null;
            })())
        """)
        return json.loads(raw) if raw and raw != "null" else None

    async def do_click(rect: Optional[dict]):
        if rect:
            cx = rect["x"] + 28 + random.uniform(-2, 2)
            cy = rect["y"] + rect["h"] / 2 + random.uniform(-2, 2)
        else:
            cx = 20 + 28 + random.uniform(-2, 2)
            cy = 20 + 32 + random.uniform(-2, 2)
        await page.mouse_move(cx - 60, cy - 15)
        await asyncio.sleep(random.uniform(0.1, 0.2))
        await page.mouse_move(cx, cy)
        await asyncio.sleep(random.uniform(0.06, 0.12))
        await page.mouse_click(cx, cy)

    start_time = asyncio.get_event_loop().time()
    rect = None
    for _ in range(10):
        await asyncio.sleep(0.4)
        st = await get_state()
        if st.get("error"):
            raise RuntimeError(f"Turnstile error: {st['error']}")
        if st.get("token"):
            return st["token"]
        rect = await get_cf_iframe_rect()
        if rect:
            break

    deadline = start_time + timeout
    click_count = 0
    last_click = 0.0
    while asyncio.get_event_loop().time() < deadline:
        st = await get_state()
        if st.get("error"):
            raise RuntimeError(f"Turnstile error: {st['error']}")
        if st.get("token"):
            return st["token"]
        now = asyncio.get_event_loop().time()
        if click_count < 4 and (click_count == 0 or (now - last_click > 5.0)):
            rect = await get_cf_iframe_rect() or rect
            await do_click(rect)
            last_click = asyncio.get_event_loop().time()
            click_count += 1
            await asyncio.sleep(0.8)
            continue
        await asyncio.sleep(0.3)

    st = await get_state()
    if st.get("token"):
        return st["token"]
    raise TimeoutError(f"Turnstile token not obtained within {timeout}s")


async def solve_recaptchav2_on_page(page: uc.Tab, sitekey: str, siteurl: str, timeout: int = 40) -> str:
    await page.get(siteurl)
    await asyncio.sleep(0.3)
    await page.evaluate(f"""
        (() => {{
            try {{ window.stop(); }} catch(e) {{}}
            document.body.innerHTML = '';
            window._rcToken = null;
            try {{ delete window.grecaptcha; delete window.___grecaptcha_cfg; }} catch(e) {{
                window.grecaptcha = undefined;
                window.___grecaptcha_cfg = undefined;
            }}
            const wrap = document.createElement('div');
            wrap.id = '_rc_box';
            wrap.style = 'position:fixed;top:20px;left:20px;z-index:2147483647;';
            document.body.appendChild(wrap);

            window._rcLoad = function () {{
                grecaptcha.render('_rc_box', {{
                    sitekey: {json.dumps(sitekey)},
                    callback: function(token) {{ window._rcToken = token; }}
                }});
            }};
            const s = document.createElement('script');
            s.src = 'https://www.google.com/recaptcha/api.js?onload=_rcLoad&render=explicit';
            s.async = true;
            document.head.appendChild(s);
        }})();
    """)

    async def get_token() -> Optional[str]:
        raw = await page.evaluate("""
            JSON.stringify((() => {
                if (window._rcToken) return {token: window._rcToken};
                const ta = document.querySelector('[name="g-recaptcha-response"]');
                if (ta && ta.value) return {token: ta.value};
                return {};
            })())
        """)
        d = json.loads(raw) if raw and raw != "null" else {}
        return d.get("token")

    start_time = asyncio.get_event_loop().time()
    clicked = False
    while asyncio.get_event_loop().time() - start_time < timeout:
        tok = await get_token()
        if tok:
            return tok
        if not clicked:
            raw_rect = await page.evaluate("""
                JSON.stringify((() => {
                    const f = document.querySelector('iframe[src*="recaptcha"][src*="anchor"]');
                    if (!f) return null;
                    const r = f.getBoundingClientRect();
                    return (r.width > 50 && r.height > 20) ? {x: r.x, y: r.y, w: r.width, h: r.height} : null;
                })())
            """)
            if raw_rect and raw_rect != "null":
                rect = json.loads(raw_rect)
                cx = rect["x"] + 28
                cy = rect["y"] + 28
                await page.mouse_move(cx, cy)
                await asyncio.sleep(0.1)
                await page.mouse_click(cx, cy)
                clicked = True
        await asyncio.sleep(0.4)
    raise TimeoutError("reCAPTCHA v2 did not auto-pass on checkbox click")


class PersistentMinter:
    def __init__(self):
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._browser: Optional[uc.Browser] = None
        self._page: Optional[uc.Tab] = None
        self._lock = threading.Lock()
        self._started = False
        self._solves = 0

    def _run_loop(self):
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def start(self):
        if self._started:
            return
        self._thread.start()
        fut = asyncio.run_coroutine_threadsafe(self._init_browser(), self._loop)
        fut.result(timeout=30)
        self._started = True

    async def _init_browser(self):
        self._browser = await start_browser()
        self._page = await self._browser.get("about:blank")
        self._solves = 0

    def solve(self, kind: str, sitekey: str, siteurl: str, timeout: int = 40) -> str:
        with self._lock:
            fut = asyncio.run_coroutine_threadsafe(
                self._solve_async(kind, sitekey, siteurl, timeout), self._loop
            )
            return fut.result(timeout=timeout + 12)

    async def _solve_async(self, kind: str, sitekey: str, siteurl: str, timeout: int) -> str:
        try:
            if self._solves >= 25:
                try:
                    self._browser.stop()
                except Exception:
                    pass
                await self._init_browser()
            self._solves += 1
            if kind == "recaptcha_v2":
                tok = await solve_recaptchav2_on_page(self._page, sitekey, siteurl, timeout)
            else:
                tok = await solve_turnstile_on_page(self._page, sitekey, siteurl, timeout)
            await self._page.get("about:blank")
            return tok
        except Exception:
            try:
                await self._page.get("about:blank")
            except Exception:
                try:
                    self._browser.stop()
                except Exception:
                    pass
                await self._init_browser()
            raise


_minter = PersistentMinter()


class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def send_json(self, code: int, data: dict):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self.send_json(200, {"status": "ok"})
        else:
            self.send_json(404, {"error": "use POST /solve"})

    def do_POST(self):
        if self.path != "/solve":
            self.send_json(404, {"error": "use POST /solve"})
            return
        length = int(self.headers.get("Content-Length", 0))
        payload = json.loads(self.rfile.read(length) or b"{}")
        sitekey = (payload.get("sitekey") or payload.get("websiteKey") or "").strip()
        siteurl = (payload.get("siteurl") or payload.get("url") or payload.get("websiteURL") or "").strip()
        kind = (payload.get("kind") or "turnstile").strip()
        timeout = int(payload.get("timeout", 40))
        if not sitekey or not siteurl:
            self.send_json(400, {"error": "sitekey and siteurl required"})
            return
        t0 = time.time()
        try:
            tok = _minter.solve(kind, sitekey, siteurl, timeout=timeout)
            self.send_json(200, {"token": tok, "elapsed": round(time.time() - t0, 2)})
        except Exception as e:
            self.send_json(500, {"error": str(e), "elapsed": round(time.time() - t0, 2)})


if __name__ == "__main__":
    _ensure_display()
    _minter.start()
    srv = ThreadedHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"[minter] listening on http://127.0.0.1:{PORT}", flush=True)
    srv.serve_forever()
