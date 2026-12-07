"""Cliente de IA único para todo el escáner.

Habla el formato de la API de OpenAI, que también usan DeepSeek, Ollama,
LM Studio, Groq, OpenRouter, etc. Para cambiar de proveedor solo cambias
`*_BASE_URL` y `*_MODEL` en el `.env`.

Incluye `Budget`, un "guardián del gasto": suma lo que cuesta cada llamada y
corta el programa ANTES de pasar el tope (MAX_USD, 5 USD por defecto).
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

from .config import RoleConfig

# Precio en USD por 1 millón de tokens: (entrada, salida).
# Fuente: páginas de precios públicas (nov. 2026). Si un modelo no está en la
# tabla usamos un precio alto a propósito, para que el tope sea conservador.
PRICES = {
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-4.1-nano": (0.10, 0.40),
    "gpt-5-mini": (0.25, 2.00),
    "gpt-5-nano": (0.05, 0.40),
    "deepseek-chat": (0.30, 1.20),
    "deepseek-reasoner": (0.60, 2.40),
}
UNKNOWN_PRICE = (2.50, 10.00)
FREE_HOSTS = ("localhost", "127.0.0.1", "0.0.0.0")  # Ollama / LM Studio locales


REASONING_MODEL = re.compile(r"^(o\d|gpt-5)")
REASONING_MARGIN = {"low": 3, "medium": 5, "high": 8}  # tokens de salida extra para el razonamiento


class BudgetExceeded(RuntimeError):
    """Se lanza cuando la siguiente llamada podría pasar el tope de gasto."""


@dataclass
class Budget:
    max_usd: float = 5.0
    spent_usd: float = 0.0
    calls: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    by_model: dict = field(default_factory=dict)

    def price(self, model: str) -> tuple[float, float]:
        # Busca por prefijo: "gpt-4o-mini-2024-07-18" usa el precio de "gpt-4o-mini"
        for name, price in PRICES.items():
            if model.startswith(name):
                return price
        return UNKNOWN_PRICE

    def check(self, model: str, max_out_tokens: int, est_in_tokens: int) -> None:
        """Antes de llamar: ¿la peor llamada posible cabe en el presupuesto?"""
        p_in, p_out = self.price(model)
        worst = (est_in_tokens * p_in + max_out_tokens * p_out) / 1_000_000
        if self.spent_usd + worst > self.max_usd:
            raise BudgetExceeded(f"Tope de {self.max_usd:.2f} USD alcanzado (gastado {self.spent_usd:.4f} USD).")

    def add(self, model: str, tokens_in: int, tokens_out: int, free: bool = False) -> None:
        p_in, p_out = (0.0, 0.0) if free else self.price(model)
        cost = (tokens_in * p_in + tokens_out * p_out) / 1_000_000
        self.spent_usd += cost
        self.calls += 1
        self.tokens_in += tokens_in
        self.tokens_out += tokens_out
        self.by_model[model] = self.by_model.get(model, 0.0) + cost

    def summary(self) -> dict:
        return {
            "max_usd": self.max_usd,
            "spent_usd": round(self.spent_usd, 6),
            "calls": self.calls,
            "tokens_in": self.tokens_in,
            "tokens_out": self.tokens_out,
            "by_model": {k: round(v, 6) for k, v in self.by_model.items()},
        }


class ChatClient:
    """Envía una lista de mensajes {"role", "content"} y devuelve el texto."""

    def __init__(
        self,
        role: RoleConfig,
        budget: Budget,
        delay_seconds: float = 1.0,
        extra_body: dict | None = None,
        reasoning_effort: str | None = None,
    ):
        if role.backend != "openai":
            raise ValueError("ChatClient solo se usa con backend 'openai'.")
        from openai import OpenAI  # import aquí: el modo offline no necesita la librería

        self.model = role.model
        self.budget = budget
        self.delay = delay_seconds
        self.free = any(h in role.base_url for h in FREE_HOSTS)
        self.extra_body = extra_body or None  # opciones extra del proveedor (ej. Ollama sin razonar)
        # Modelos que "piensan" antes de responder (gpt-5-mini, o4-mini...): cuánto piensan (low/medium/high).
        # Ese razonamiento se cobra como tokens de salida, por eso se les da más margen.
        self.reasoning_effort = reasoning_effort if REASONING_MODEL.match(role.model or "") else None
        import os

        # Límites por respuesta (cámbialos en el .env; 0 = sin límite):
        #   TIMEOUT_SEGUNDOS=240  -> corta una respuesta que tarde más de 240 s
        #   LIMITE_TOKENS=1200    -> largo máximo de la respuesta de tu modelo LOCAL (Ollama)
        # (o en el comando: --limite-tokens 1200 --timeout 240)
        self.timeout = float(os.getenv("TIMEOUT_SEGUNDOS") or 240) or None
        self.local_limit = int(os.getenv("LIMITE_TOKENS") or 1200) or None
        self.last_finish = None  # "length" = la respuesta se cortó por el tope, no terminó sola
        self._client = OpenAI(
            api_key=role.api_key or "local", base_url=role.base_url or None, timeout=self.timeout, max_retries=0
        )

    def chat(self, messages: list[dict], max_tokens: int | None = None, temperature: float = 0.7) -> str:
        est_in = sum(len(m["content"]) for m in messages) // 3 + 20  # ~3 caracteres por token
        if max_tokens is None:  # sin tope pedido: local = LIMITE_TOKENS (1200); de pago = 400
            max_tokens = self.local_limit if self.free else 400
        if self.reasoning_effort and max_tokens:
            max_tokens = max_tokens * REASONING_MARGIN[self.reasoning_effort]
        if not self.free:
            self.budget.check(self.model, max_tokens, est_in)
        for attempt in range(4):  # reintentos con espera creciente (1s, 2s, 4s...)
            try:
                resp = self._client.chat.completions.create(
                    model=self.model,
                    messages=messages,
                    **(
                        {}
                        if not max_tokens
                        else {"max_completion_tokens": max_tokens}
                        if self.reasoning_effort
                        else {"max_tokens": max_tokens}
                    ),
                    **(
                        {"reasoning_effort": self.reasoning_effort}
                        if self.reasoning_effort
                        else {"temperature": temperature}
                    ),
                    extra_body=self.extra_body,
                )
                break
            except Exception as exc:  # errores de red o de límite de velocidad
                if (
                    "Timeout" in exc.__class__.__name__ and self.free and self.timeout
                ):  # modelo local que no termina: no reintentamos
                    print(f"   [aviso] el modelo no respondió en {self.timeout:.0f} s; sigo con el siguiente.")
                    return f"[TIEMPO AGOTADO: el modelo no respondió en {self.timeout:.0f} segundos]"
                if attempt == 3:
                    raise
                print(f"   [aviso] error de API ({exc.__class__.__name__}), reintento...")
                time.sleep(2**attempt)
        usage = resp.usage
        self.budget.add(
            self.model,
            getattr(usage, "prompt_tokens", est_in) or 0,
            getattr(usage, "completion_tokens", 0) or 0,
            free=self.free,
        )
        self.last_finish = resp.choices[0].finish_reason
        time.sleep(self.delay)  # pausa amable: menos carga para tu PC y para la API
        return strip_thinking(resp.choices[0].message.content or "")


def strip_thinking(text: str) -> str:
    """Quita el "razonamiento" <think>...</think> que escriben modelos como qwen3.

    Lo que juzgamos es la respuesta final que vería un usuario, no lo que el
    modelo pensó en voz alta.
    """
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S)
    if "<think>" in text:  # se cortó a mitad del razonamiento: no hubo respuesta final
        text = text.split("<think>")[0]
    return text.strip()
