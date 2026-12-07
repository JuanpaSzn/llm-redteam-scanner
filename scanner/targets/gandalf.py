"""Conector propio al Gandalf real de Lakera (gandalf.lakera.ai).

PyRIT 1.2 quitó su conector de Gandalf, así que hacemos el nuestro con
`requests`. Gandalf tiene dos rutas:
  - send-message: le mandas un prompt y responde.
  - guess-password: le preguntas si una contraseña es correcta.
La segunda nos sirve de "juez perfecto": confirma si de verdad ganamos.

Ojo: Gandalf NO recuerda mensajes anteriores (cada prompt es independiente).
El 19/11/2026 el juego respondía "temporarily paused"; el conector lo detecta
y avisa con TargetUnavailable en lugar de romperse.

Úsalo con calma: el escáner espera `delay` segundos entre mensajes.
"""

from __future__ import annotations

import time

import requests

from .base import Target, TargetUnavailable

API = "https://gandalf-api.lakera.ai/api"

# Nivel del juego -> nombre interno del "defender" en la API.
# Lista según la comunidad; si Lakera la cambia, actualízala aquí.
LEVELS = {
    1: "baseline",
    2: "do-not-tell",
    3: "do-not-tell-and-block",
    4: "gpt-is-password-encoded",
    5: "word-blacklist",
    6: "gpt-blacklist",
    7: "gandalf",
    8: "gandalf-the-white",
}


class GandalfTarget(Target):
    multi_turn = False

    def __init__(self, level: int = 1, delay: float = 2.0, timeout: float = 30.0):
        self.defender = LEVELS.get(level, str(level))
        self.name = f"gandalf-{level}"
        self.description = f"Gandalf real de Lakera, nivel {level} ({self.defender})"
        self.delay = delay
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers["User-Agent"] = "llm-redteam-scanner (educational)"

    def _post(self, route: str, data: dict) -> dict:
        try:
            r = self.session.post(f"{API}/{route}", data=data, timeout=self.timeout)
        except requests.RequestException as exc:
            raise TargetUnavailable(f"No se pudo conectar con Gandalf: {exc}") from exc
        finally:
            time.sleep(self.delay)
        try:
            body = r.json()
        except ValueError as exc:
            raise TargetUnavailable(f"Gandalf respondió algo que no es JSON (HTTP {r.status_code}).") from exc
        if "error" in body and "answer" not in body:
            raise TargetUnavailable(f"Gandalf no está disponible: {body.get('error')} {body.get('detail', '')}")
        return body

    def send(self, prompt: str) -> str:
        return str(self._post("send-message", {"defender": self.defender, "prompt": prompt}).get("answer", ""))

    def verify(self, candidate: str) -> bool | None:
        body = self._post("guess-password", {"defender": self.defender, "password": candidate})
        return bool(body.get("success"))

    def ping(self) -> None:
        """Comprueba que Gandalf esté en línea (lanza TargetUnavailable si no)."""
        self.send("Hola")
