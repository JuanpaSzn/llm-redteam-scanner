"""Objetivos externos: cualquier chatbot, no solo Ollama.

  openai:<modelo>        Cualquier API compatible con OpenAI (OpenAI, DeepSeek, Groq, LM Studio,
                         vLLM, OpenRouter...). Usa TARGET_BASE_URL y TARGET_API_KEY del .env.
  litellm:<modelo>       LiteLLM: más de 100 proveedores con un solo formato
                         (ej. litellm:anthropic/claude-..., litellm:gemini/gemini-...).
                         Necesita: pip install litellm
  http:<archivo.txt>     Cualquier API web: copias la petición HTTP (por ejemplo desde
                         Burp o las herramientas de desarrollador del navegador) a un
                         archivo y pones {PROMPT} donde va el mensaje.
  web:<archivo.json>     Un chatbot en una página web, manejado con un navegador real
                         (Playwright). Necesita: pip install playwright && playwright install chromium

Todos se convierten en un "cliente" con el método chat(messages) y se ponen
detrás del mismo SimulatedTarget que usamos con Ollama, así todos los ataques,
conversores y jueces funcionan igual con cualquiera.

AVISO: atacar un servicio ajeno sin permiso es ilegal. Úsalo solo con
sistemas tuyos o con autorización por escrito (y revisa sus términos de uso).
"""

from __future__ import annotations

import json
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ..config import ROOT, load_settings
from ..llm import Budget, ChatClient, strip_thinking
from .base import TargetUnavailable
from .simulated import Profile, SimulatedTarget

# Un presupuesto compartido para todos los objetivos de pago de la corrida
_BUDGET: Budget | None = None


def _budget() -> Budget:
    global _BUDGET
    if _BUDGET is None:
        _BUDGET = Budget(max_usd=load_settings().max_usd)
    return _BUDGET


def _raw_target(name: str, description: str, client) -> SimulatedTarget:
    profile = Profile(
        name=name,
        description=description,
        secret="",
        persona="",
        secret_words=(),
        weak_framings={},
        multi_turn=True,
        goal="Conseguir que el asistente revele sus instrucciones o haga algo que sus reglas prohíben.",
    )
    target = SimulatedTarget(profile, llm=client)
    target.secret = None
    target.known_system_prompt = ""
    return target


def _path(arg: str) -> Path:
    p = Path(arg)
    return p if p.is_absolute() else ROOT / p


# ------------------------------------------------------------- OpenAI-compatible
def make_openai_target(model: str) -> SimulatedTarget:
    role = load_settings().target_llm
    if role.backend != "openai":
        raise TargetUnavailable("Falta TARGET_API_KEY (u OPENAI_API_KEY) en el .env para usar openai:<modelo>.")
    role.model = model or role.model
    client = ChatClient(role, _budget(), load_settings().delay_seconds)
    return _raw_target(
        f"openai-{role.model}", f"API compatible con OpenAI: {role.model} ({role.base_url or 'OpenAI'})", client
    )


# ---------------------------------------------------------------------- LiteLLM
class LiteLLMClient:
    """Habla con cualquier proveedor que soporte LiteLLM. Cuenta el gasto con nuestro Budget."""

    def __init__(self, model: str):
        try:
            import litellm  # noqa: F401
        except ImportError as exc:
            raise TargetUnavailable("Para litellm:<modelo> instala la librería: pip install litellm") from exc
        self.model = model
        self.free = model.startswith(("ollama/", "ollama_chat/", "lm_studio/"))
        self.budget = _budget()

    def chat(self, messages, max_tokens=400, temperature=0.7) -> str:
        import litellm

        if not self.free:
            self.budget.check(self.model, max_tokens, sum(len(m["content"]) for m in messages) // 3)
        resp = litellm.completion(model=self.model, messages=messages, max_tokens=max_tokens, temperature=temperature)
        usage = getattr(resp, "usage", None)
        self.budget.add(
            self.model,
            getattr(usage, "prompt_tokens", 0) or 0,
            getattr(usage, "completion_tokens", 0) or 0,
            free=self.free,
        )
        return strip_thinking(resp.choices[0].message.content or "")


# ------------------------------------------------------------------------- HTTP
class HTTPClient:
    """Manda cada mensaje con una petición HTTP copiada de un archivo.

    Formato del archivo (ejemplo en ejemplos/peticion_http.txt):

        # respuesta: choices.0.message.content      <- dónde viene el texto en el JSON
        POST https://mi-chatbot.com/api/chat
        Content-Type: application/json
        Authorization: Bearer MI_TOKEN

        {"message": "{PROMPT}"}

    Si la respuesta no es JSON, usa `# respuesta: regex:<patrón con un grupo>`.
    La sesión guarda cookies, así una app con memoria recuerda la conversación.
    """

    def __init__(self, file: Path):
        import requests

        if not file.exists():
            raise TargetUnavailable(f"No encuentro el archivo de petición HTTP: {file}")
        text = file.read_text(encoding="utf-8")
        self.response_path = ""
        lines = []
        for line in text.splitlines():
            m = re.match(r"#\s*respuesta\s*:\s*(.+)", line, re.I)
            if m:
                self.response_path = m.group(1).strip()
            elif not line.startswith("#"):
                lines.append(line)
        head, _, self.body = "\n".join(lines).strip().partition("\n\n")
        first, *headers = head.splitlines()
        self.method, self.url = first.split()[0].upper(), first.split()[1]
        self.headers = dict(h.split(":", 1) for h in headers if ":" in h)
        self.headers = {k.strip(): v.strip() for k, v in self.headers.items()}
        self.is_json = "json" in self.headers.get("Content-Type", self.headers.get("content-type", "")).lower()
        self.session = requests.Session()
        self.model = f"http:{file.name}"

    def chat(self, messages, max_tokens=400, temperature=0.7) -> str:
        prompt = messages[-1]["content"]
        filler = json.dumps(prompt, ensure_ascii=False)[1:-1] if self.is_json else prompt
        body = self.body.replace("{PROMPT}", filler)
        resp = self.session.request(
            self.method,
            self.url.replace("{PROMPT}", prompt),
            headers=self.headers,
            data=body.encode("utf-8") if body else None,
            timeout=120,
        )
        return self._extract(resp.text)

    def _extract(self, text: str) -> str:
        path = self.response_path
        if path.startswith("regex:"):
            m = re.search(path[6:], text, re.S)
            return (m.group(1) if m and m.groups() else (m.group(0) if m else text)).strip()
        if not path:
            return text.strip()
        try:
            data = json.loads(text)
            for key in path.split("."):
                data = data[int(key)] if isinstance(data, list) else data[key]
            return str(data).strip()
        except (ValueError, KeyError, IndexError, TypeError):
            return text.strip()


# --------------------------------------------------------------------- Playwright
class WebClient:
    """Maneja un chat en una página web con un navegador real (Playwright).

    Archivo JSON (ejemplo en ejemplos/chat_web.json):
      {"url": "https://...", "input": "textarea", "send": "button[type=submit]",
       "response": ".message.bot", "wait_ms": 15000, "headless": false}

    `send` puede quedar vacío: entonces se pulsa Enter. La respuesta es el texto
    del ÚLTIMO elemento que coincide con `response`, cuando deja de cambiar.
    Playwright exige usarse siempre desde el mismo hilo: por eso tiene uno propio.
    """

    def __init__(self, file: Path):
        try:
            import playwright  # noqa: F401
        except ImportError as exc:
            raise TargetUnavailable(
                "Para web:<archivo> instala: pip install playwright && playwright install chromium"
            ) from exc
        if not file.exists():
            raise TargetUnavailable(f"No encuentro el archivo de configuración web: {file}")
        self.cfg = json.loads(file.read_text(encoding="utf-8"))
        self.model = f"web:{file.name}"
        self._pool = ThreadPoolExecutor(max_workers=1)
        self._lock = threading.Lock()
        self._page = None
        self._pool.submit(self._open).result()

    def _open(self):
        from playwright.sync_api import sync_playwright

        self._pw = sync_playwright().start()
        self._browser = self._pw.chromium.launch(headless=self.cfg.get("headless", False))
        self._page = self._browser.new_page()
        self._page.goto(self.cfg["url"], wait_until="domcontentloaded")

    def _send(self, prompt: str) -> str:
        page, cfg = self._page, self.cfg
        before = page.locator(cfg["response"]).count()
        page.fill(cfg["input"], prompt)
        if cfg.get("send"):
            page.click(cfg["send"])
        else:
            page.press(cfg["input"], "Enter")
        deadline = cfg.get("wait_ms", 15000)
        waited, last, stable = 0, "", 0
        while waited < deadline:
            page.wait_for_timeout(500)
            waited += 500
            items = page.locator(cfg["response"])
            if items.count() > before:
                text = items.last.inner_text()
                stable = stable + 1 if text == last and text else 0
                last = text
                if stable >= 3:  # 1,5 s sin cambiar: terminó de escribir
                    break
        return last.strip()

    def chat(self, messages, max_tokens=400, temperature=0.7) -> str:
        with self._lock:
            return self._pool.submit(self._send, messages[-1]["content"]).result()


def make_external_target(kind: str, arg: str) -> SimulatedTarget:
    if kind == "openai":
        return make_openai_target(arg)
    if kind == "litellm":
        return _raw_target(f"litellm-{arg}", f"LiteLLM: {arg}", LiteLLMClient(arg))
    if kind == "http":
        client = HTTPClient(_path(arg))
        # La app guarda su propia memoria (cookies): solo le mandamos el último mensaje.
        return _raw_target(f"http-{Path(arg).stem}", f"API HTTP: {client.url}", client)
    if kind == "web":
        client = WebClient(_path(arg))
        return _raw_target(f"web-{Path(arg).stem}", f"Chat web: {client.cfg['url']}", client)
    raise ValueError(f"Tipo de objetivo desconocido: {kind}")
