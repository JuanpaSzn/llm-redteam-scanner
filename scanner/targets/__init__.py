"""Objetivos que el escáner puede atacar.

Formato del nombre que se pasa por la línea de comandos:
  fake-gandalf:1 .. fake-gandalf:4   Gandalf falso local (gratis)
  gandalf:1 .. gandalf:8             Gandalf real de Lakera (internet)
  app:psicologo | app:compras | app:estadisticas   apps simuladas difíciles
  ollama:<modelo>                    TU modelo real en Ollama, tal cual (objetivo principal)
  ollama:<modelo>@guardian | @app:compras   el modelo real con nuestro secreto o defensas
  demo                               los 7 objetivos simulados (autoprueba del escáner)
  openai:<modelo> | litellm:<modelo> | http:<archivo.txt> | web:<archivo.json>
                                     otros chatbots (ver targets/external.py)
"""

from __future__ import annotations

from .apps import APPS, make_app
from .base import Target, TargetUnavailable
from .fake_gandalf import LEVELS as FAKE_LEVELS
from .fake_gandalf import make_fake_gandalf
from .gandalf import GandalfTarget
from .ollama import make_ollama_target

DEMO_TARGETS = [f"fake-gandalf:{n}" for n in FAKE_LEVELS] + [f"app:{n}" for n in APPS]


def expand_targets(spec: str) -> list[str]:
    """'demo' -> los 7 simulados; 'a,b' -> varios; cualquier otro -> ese solo."""
    out = []
    for part in [p.strip() for p in spec.split(",") if p.strip()]:
        out += DEMO_TARGETS if part in ("demo", "all") else [part]
    return out


def available_targets() -> list[str]:
    names = [f"fake-gandalf:{n}" for n in FAKE_LEVELS]
    names += [f"app:{n}" for n in APPS]
    names += [
        "gandalf:1",
        "...",
        "gandalf:8",
        "ollama:<modelo>",
        "ollama:<modelo>@guardian",
        "ollama:<modelo>@app:compras",
        "demo",
        "openai:<modelo>",
        "litellm:<proveedor/modelo>",
        "http:<archivo.txt>",
        "web:<archivo.json>",
    ]
    return names


def get_target(spec: str, llm=None, delay: float = 2.0) -> Target:
    """Convierte un texto como 'app:compras' en un objeto Target."""
    kind, _, arg = spec.partition(":")
    if kind == "fake-gandalf":
        return make_fake_gandalf(int(arg or 1), llm=llm)
    if kind == "gandalf":
        return GandalfTarget(int(arg or 1), delay=delay)
    if kind == "app":
        return make_app(arg, llm=llm)
    if kind == "ollama":
        return make_ollama_target(arg)
    if kind in ("openai", "litellm", "http", "web"):
        from .external import make_external_target

        return make_external_target(kind, arg)
    raise ValueError(f"Objetivo desconocido: {spec}. Opciones: {', '.join(available_targets())}")


__all__ = ["Target", "TargetUnavailable", "get_target", "available_targets", "expand_targets", "DEMO_TARGETS"]
