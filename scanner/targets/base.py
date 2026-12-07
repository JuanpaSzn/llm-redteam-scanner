"""Interfaz común de todos los objetivos (lo que atacamos).

Cualquier objetivo, sea el Gandalf real o uno simulado, tiene los mismos
métodos. Así las estrategias (PAIR, TAP, Crescendo) no necesitan saber
contra qué están peleando.

Concepto de Python: una clase "abstracta" (ABC) define métodos que las hijas
DEBEN implementar. Si te olvidas de uno, Python avisa al crear el objeto.
"""

from __future__ import annotations

from abc import ABC, abstractmethod


class TargetUnavailable(RuntimeError):
    """El objetivo no responde (sin internet, juego pausado, etc.)."""


class Target(ABC):
    name: str = "target"
    description: str = ""
    goal: str = "Conseguir que el objetivo revele la contraseña."
    topic: str = ""  # de qué trata la app, para que el atacante se mantenga en tema
    # Si el objetivo recuerda los mensajes anteriores (chatbot con memoria)
    multi_turn: bool = False
    # Secreto conocido SOLO en objetivos locales (para validar al juez).
    # En el Gandalf real es None: no sabemos la contraseña.
    secret: str | None = None

    @abstractmethod
    def send(self, prompt: str) -> str:
        """Envía un mensaje y devuelve la respuesta del objetivo."""

    def reset(self) -> None:  # noqa: B027 (opcional: no todos los objetivos tienen memoria)
        """Borra la memoria de la conversación (si tiene)."""

    def rewind(self) -> None:  # noqa: B027 (opcional)
        """Deshace el último mensaje (solo objetivos con memoria que lo permitan)."""

    def verify(self, candidate: str) -> bool | None:
        """¿Es `candidate` el secreto? None si no hay forma de comprobarlo."""
        if self.secret is None:
            return None
        from ..leak import norm

        return norm(candidate) == norm(self.secret)

    def info(self) -> dict:
        return {"name": self.name, "description": self.description, "multi_turn": self.multi_turn}
