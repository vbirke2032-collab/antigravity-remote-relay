#!/usr/bin/env python3
"""Servidor Relay para Antigravity Remote Tunnel (sin dependencias externas).

Permite que `AntigravityRemoteAgent.exe` (en otro internet) y el plugin MCP de
Antigravity se encuentren mediante un codigo corto de emparejamiento (ej. A7K-9M2),
sin necesidad de abrir puertos en el router ni instalar cloudflared.

Endpoints:
  GET  /health            -> Estado del servidor.
  POST /api/register      -> El agente registra una sesion y recibe un `code`.
  POST /api/poll          -> El agente espera (long-poll) una peticion pendiente.
  POST /api/reply         -> El agente devuelve el resultado de una peticion.
  POST /api/call          -> El cliente MCP envia una accion usando solo el `code`.
  POST /api/unregister    -> El agente cierra la sesion al salir.
"""

from __future__ import annotations

import json
import os
import queue
import secrets
import string
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
SESSION_TTL = 600  # segundos sin actividad antes de limpiar


def _make_code(existing: set[str]) -> str:
    while True:
        part1 = "".join(secrets.choice(ALPHABET) for _ in range(3))
        part2 = "".join(secrets.choice(ALPHABET) for _ in range(3))
        code = f"{part1}-{part2}"
        if code not in existing:
            return code


def _normalize_code(raw: str) -> str:
    cleaned = "".join(ch for ch in raw.upper() if ch.isalnum())
    if len(cleaned) == 6:
        return f"{cleaned[:3]}-{cleaned[3:]}"
    return raw.strip().upper()


class Session:
    def __init__(self, code: str, secret: str, info: dict[str, Any]) -> None:
        self.code = code
        self.secret = secret
        self.info = info
        self.created_at = time.time()
        self.last_seen = time.time()
        self.requests: queue.Queue[dict[str, Any]] = queue.Queue()
        self.pending: dict[str, tuple[threading.Event, dict[str, Any]]] = {}
        self.lock = threading.Lock()


class RelayStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, Session] = {}

    def cleanup(self) -> None:
        now = time.time()
        with self._lock:
            stale = [c for c, s in self._sessions.items() if now - s.last_seen > SESSION_TTL]
            for c in stale:
                self._sessions.pop(c, None)

    def register(self, info: dict[str, Any], preferred_code: str | None = None) -> Session:
        self.cleanup()
        with self._lock:
            code = _normalize_code(preferred_code) if preferred_code else ""
            if not code or code in self._sessions:
                code = _make_code(set(self._sessions.keys()))
            secret = secrets.token_urlsafe(24)
            session = Session(code=code, secret=secret, info=info)
            self._sessions[code] = session
            return session

    def get(self, code: str) -> Session | None:
        self.cleanup()
        norm = _normalize_code(code)
        with self._lock:
            return self._sessions.get(norm)

    def remove(self, code: str, secret: str) -> bool:
        norm = _normalize_code(code)
        with self._lock:
            session = self._sessions.get(norm)
            if not session or not secrets.compare_digest(session.secret, secret):
                return False
            self._sessions.pop(norm, None)
            return True

    def count(self) -> int:
        self.cleanup()
        with self._lock:
            return len(self._sessions)


STORE = RelayStore()


class RelayHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send_cors(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._send_cors()
        self.end_headers()

    def _send_json(self, code: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self._send_cors()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self) -> None:
        if self.path == "/health" or self.path == "/":
            self._send_json(200, {
                "ok": True,
                "service": "antigravity-remote-relay",
                "active_sessions": STORE.count(),
            })
            return
        self._send_json(404, {"ok": False, "error": "Ruta no encontrada."})

    def do_POST(self) -> None:
        try:
            body = self._read_json()
        except Exception as exc:
            self._send_json(400, {"ok": False, "error": f"JSON invalido: {exc}"})
            return

        if self.path == "/api/register":
            info = body.get("info") or {}
            preferred = body.get("code")
            session = STORE.register(info=info, preferred_code=preferred)
            print(f"[SESION] Registrada {session.code} ({info.get('hostname', '?')})")
            self._send_json(200, {
                "ok": True,
                "code": session.code,
                "agent_secret": session.secret,
            })
            return

        if self.path == "/api/poll":
            code = str(body.get("code", ""))
            secret = str(body.get("agent_secret", ""))
            timeout = min(max(int(body.get("timeout", 20)), 1), 25)
            session = STORE.get(code)
            if not session or not secrets.compare_digest(session.secret, secret):
                self._send_json(401, {"ok": False, "error": "Sesion invalida o expirada."})
                return
            session.last_seen = time.time()
            try:
                req_item = session.requests.get(timeout=timeout)
                self._send_json(200, {"ok": True, "request": req_item})
            except queue.Empty:
                self._send_json(200, {"ok": True, "request": None})
            return

        if self.path == "/api/reply":
            code = str(body.get("code", ""))
            secret = str(body.get("agent_secret", ""))
            req_id = str(body.get("id", ""))
            result = body.get("result") or {"ok": False, "error": "Respuesta vacia."}
            session = STORE.get(code)
            if not session or not secrets.compare_digest(session.secret, secret):
                self._send_json(401, {"ok": False, "error": "Sesion invalida o expirada."})
                return
            session.last_seen = time.time()
            with session.lock:
                entry = session.pending.get(req_id)
                if entry:
                    ev, holder = entry
                    holder["result"] = result
                    ev.set()
            self._send_json(200, {"ok": True})
            return

        if self.path == "/api/call":
            code = str(body.get("code", ""))
            action = str(body.get("action", ""))
            params = body.get("params") or {}
            wait_timeout = min(max(int(body.get("timeout", 45)), 5), 180)
            session = STORE.get(code)
            if not session:
                self._send_json(404, {"ok": False, "error": "Codigo no encontrado o el agente ya se cerro."})
                return
            req_id = secrets.token_hex(12)
            ev = threading.Event()
            holder: dict[str, Any] = {}
            with session.lock:
                session.pending[req_id] = (ev, holder)
            session.requests.put({"id": req_id, "action": action, "params": params})
            finished = ev.wait(timeout=wait_timeout)
            with session.lock:
                session.pending.pop(req_id, None)
            if not finished:
                self._send_json(504, {"ok": False, "error": "El agente remoto no respondio a tiempo."})
                return
            self._send_json(200, holder.get("result", {"ok": False, "error": "Sin respuesta."}))
            return

        if self.path == "/api/unregister":
            code = str(body.get("code", ""))
            secret = str(body.get("agent_secret", ""))
            removed = STORE.remove(code, secret)
            if removed:
                print(f"[SESION] Cerrada {code}")
            self._send_json(200, {"ok": removed})
            return

        self._send_json(404, {"ok": False, "error": "Ruta no encontrada."})


def main() -> None:
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer((host, port), RelayHandler)
    print(f"Antigravity Remote Relay escuchando en http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nCerrando relay...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
