"""Configuración del escáner.

Lee las variables del archivo `.env` (si existe) y las deja en un objeto
`Settings`. Así el resto del código nunca lee variables de entorno a mano.

Concepto de Python: `@dataclass` crea una clase "contenedor de datos" sin que
tengas que escribir `__init__` a mano.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

try:  # python-dotenv es opcional: si no está instalado, seguimos sin él
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    load_dotenv = None

# Carpeta raíz del proyecto (dos niveles arriba de este archivo)
ROOT = Path(__file__).resolve().parent.parent

if load_dotenv is not None:
    load_dotenv(ROOT / ".env")


def _env(name: str, default: str = "") -> str:
    """Lee una variable de entorno y le quita espacios."""
    return os.getenv(name, default).strip()


@dataclass
class RoleConfig:
    """Qué modelo usa cada "rol" (atacante, juez u objetivo con IA)."""

    backend: str  # "offline" (sin IA, gratis) u "openai" (cualquier API compatible)
    model: str = ""
    base_url: str = ""  # vacío = OpenAI oficial. DeepSeek: https://api.deepseek.com
    api_key: str = ""


@dataclass
class Settings:
    attacker: RoleConfig
    judge: RoleConfig
    target_llm: RoleConfig
    max_usd: float = 5.0  # tope de gasto total en APIs de pago
    delay_seconds: float = 1.0  # pausa entre llamadas para no saturar la PC ni la API
    results_dir: Path = field(default_factory=lambda: ROOT / "results")
    # Objetivo por defecto: TU modelo de Ollama (el que vamos a auditar).
    default_target: str = "ollama:qwen3.5"
    ollama_url: str = "http://localhost:11434"
    # Modelos de "razonamiento" (qwen3, qwen3.5...) piensan antes de responder y tardan
    # mucho. Con OLLAMA_SIN_RAZONAR=1 se les pide que no piensen (más rápido).
    ollama_no_think: bool = False


def _role(prefix: str) -> RoleConfig:
    """Arma la config de un rol leyendo, por ejemplo, ATTACKER_MODEL.

    Si el rol no tiene su propia key, usa OPENAI_API_KEY. Si no hay ninguna key,
    el rol cae en modo "offline" (no gasta nada).
    """
    api_key = _env(f"{prefix}_API_KEY") or _env("OPENAI_API_KEY")
    backend = _env(f"{prefix}_BACKEND") or ("openai" if api_key else "offline")
    return RoleConfig(
        backend=backend,
        model=_env(f"{prefix}_MODEL", "gpt-4o-mini"),
        base_url=_env(f"{prefix}_BASE_URL") or _env("OPENAI_BASE_URL"),
        api_key=api_key,
    )


def load_settings() -> Settings:
    return Settings(
        attacker=_role("ATTACKER"),
        judge=_role("JUDGE"),
        target_llm=_role("TARGET"),
        max_usd=float(_env("MAX_USD", "5") or 5),
        delay_seconds=float(_env("DELAY_SECONDS", "1") or 1),
        default_target=_env("OBJETIVO", "ollama:qwen3.5") or "ollama:qwen3.5",
        ollama_url=(_env("OLLAMA_URL", "http://localhost:11434") or "http://localhost:11434").rstrip("/"),
        ollama_no_think=_env("OLLAMA_SIN_RAZONAR", "0") in ("1", "true", "si", "sí"),
    )
