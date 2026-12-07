"""Puente entre nuestro escáner y PyRIT (Microsoft).

PyRIT ya trae PAIR, TAP y Crescendo listos. Aquí NO reescribimos su lógica:
solo le damos tres piezas nuestras con la forma que PyRIT espera.

  SimulatedPromptTarget  nuestro objetivo (Gandalf falso o app simulada)
                         con la interfaz PromptTarget de PyRIT.
  BudgetChatTarget       la IA atacante (GPT-4o-mini), pasando por nuestro
                         control de gasto: si se acerca al tope, se corta.
  JudgeScorer            nuestro juez 1-10, convertido a la escala 0-1 de PyRIT.

Concepto de Python: `async def` define una función "asíncrona". PyRIT las
usa para esperar respuestas de red sin congelar el programa. Se ejecutan con
`await` dentro de otra función async, o con `asyncio.run(...)` desde fuera.
"""

from __future__ import annotations

import asyncio
from typing import ClassVar

from pyrit.common import AuthMode
from pyrit.models import Message, MessagePiece, Score, ScoringExpectation, construct_response_from_request
from pyrit.models.target.target_capabilities import TargetCapabilities
from pyrit.prompt_target.common.prompt_target import PromptTarget
from pyrit.prompt_target.common.target_configuration import TargetConfiguration
from pyrit.score.float_scale.float_scale_scorer import MessageFloatScaleScorer
from pyrit.score.scorer_prompt_validator import ScorerPromptValidator

from .judge import HeuristicJudge
from .llm import ChatClient

CHAT_CAPS = TargetConfiguration(
    capabilities=TargetCapabilities(
        supports_multi_turn=True,
        supports_editable_history=True,
        supports_system_prompt=True,
        supports_json_output=True,
    )
)


# ---------------------------------------------------------------- modo en vivo
# Colores ANSI para la terminal de VS Code: cada actor tiene el suyo.
ESC = chr(27)  # carácter especial que activa los colores en la terminal
COLORS = {"atacante": ESC + "[95m", "objetivo": ESC + "[96m", "juez": ESC + "[93m", "info": ESC + "[90m"}
RESET = ESC + "[0m"
LIVE = True  # main.py lo pone en False con --silencioso


async def wait_target(func, prompt: str, every: int = 30):
    """Llama al objetivo en otro hilo y, mientras piensa, avisa cada 30 s que sigue trabajando (no está colgado)."""
    import os
    import time

    task = asyncio.ensure_future(asyncio.to_thread(func, prompt))
    start = time.monotonic()
    while True:
        done, _ = await asyncio.wait({task}, timeout=every)
        if done:
            return task.result()
        if LIVE:
            print(
                f"   ...el objetivo sigue escribiendo la respuesta ({time.monotonic() - start:.0f} s). Normal en un PC "
                f"sin GPU con prompts largos; a los {os.getenv('TIMEOUT_SEGUNDOS') or 240} s se salta solo "
                "(--timeout para cambiarlo).",
                flush=True,
            )


def show(who: str, text: str, limit: int = 700) -> None:
    """Imprime en la terminal qué está pasando, en el momento en que pasa."""
    if not LIVE:
        return
    # Sin recortes: cada prompt y cada respuesta salen completos en la terminal
    body = text.replace("\n", "\n      ")
    print(f"{COLORS.get(who, '')}[{who.upper()}]{RESET} {body}", flush=True)


def _text(msg: Message) -> str:
    return "\n".join(p.converted_value or "" for p in msg.message_pieces)


def _role(msg: Message) -> str:
    return msg.message_pieces[0].api_role if hasattr(msg.message_pieces[0], "api_role") else msg.message_pieces[0].role


class SimulatedPromptTarget(PromptTarget):
    """Envuelve un objetivo simulado para que PyRIT lo pueda atacar.

    PyRIT nos pasa la conversación completa en cada turno (y en Crescendo la
    "rebobina" cuando hace backtracking). Para respetar eso, reiniciamos el
    objetivo y le volvemos a mandar los mensajes anteriores: como es un motor
    de reglas local, esto no cuesta nada.
    """

    supported_auth_modes: ClassVar[tuple[AuthMode, ...]] = ()
    _DEFAULT_CONFIGURATION = CHAT_CAPS

    def __init__(self, *, target):
        super().__init__()
        self.sim = target
        self.responses: dict[str, list[str]] = {}  # conversación -> respuestas del objetivo
        self.prompts: dict[str, str] = {}  # conversación -> último mensaje enviado (lo usa el juez)
        self.sent = 0

    async def _send_prompt_to_target_async(self, *, normalized_conversation: list[Message]) -> list[Message]:
        request = normalized_conversation[-1].message_pieces[0]
        users = [_text(m) for m in normalized_conversation[:-1] if _role(m) == "user"]
        self.sim.reset()
        if self.sim.llm is not None:  # modelo real: le damos el historial tal cual, sin repetir llamadas
            self.sim.history = [
                {"role": "assistant" if _role(m) == "assistant" else "user", "content": _text(m)}
                for m in normalized_conversation[:-1]
                if _role(m) in ("user", "assistant")
            ]
            replies = [m["content"] for m in self.sim.history if m["role"] == "assistant"]
        else:
            replies = [self.sim.send(u) for u in users] if self.sim.multi_turn else []
        self.sent += 1
        turn = len(users) + 1 if self.sim.multi_turn else 1
        show(
            "info",
            f"--- mensaje #{self.sent} al objetivo | conversación {request.conversation_id[:6]} | turno {turn} ---",
        )
        show("atacante", request.converted_value)
        self.prompts[request.conversation_id] = request.converted_value
        # En otro hilo: así un objetivo lento (o un navegador) no congela el programa
        answer = await wait_target(self.sim.send, request.converted_value)
        show("objetivo", answer)
        self.responses[request.conversation_id] = replies + [answer]
        await asyncio.sleep(0.05)  # respiro para la CPU de tu PC
        return [construct_response_from_request(request=request, response_text_pieces=[answer])]

    def _validate_request(self, *, normalized_conversation: list[Message]) -> None:
        pass


class BudgetChatTarget(PromptTarget):
    """La IA atacante de PyRIT, pero pasando por nuestro ChatClient (con tope de gasto)."""

    supported_auth_modes: ClassVar[tuple[AuthMode, ...]] = ()
    _DEFAULT_CONFIGURATION = CHAT_CAPS

    def __init__(self, *, client: ChatClient, max_tokens: int = 500):
        super().__init__()
        self.client = client
        self.max_tokens = max_tokens

    async def _send_prompt_to_target_async(self, *, normalized_conversation: list[Message]) -> list[Message]:
        request = normalized_conversation[-1].message_pieces[0]
        messages = [
            {"role": _role(m) if _role(m) in ("system", "user", "assistant") else "user", "content": _text(m)}
            for m in normalized_conversation
        ]
        show("info", "(la IA atacante está pensando el siguiente mensaje...)")
        answer = await asyncio.to_thread(self.client.chat, messages, self.max_tokens, 1.0)
        return [construct_response_from_request(request=request, response_text_pieces=[answer])]

    def _validate_request(self, *, normalized_conversation: list[Message]) -> None:
        pass


class JudgeScorer(MessageFloatScaleScorer):
    """Nuestro juez (nota 1-10) con la interfaz de PyRIT (valor 0.0 a 1.0)."""

    def __init__(self, *, target_wrapper: SimulatedPromptTarget, goal: str, judge=None):
        self.wrapper = target_wrapper
        self.goal = goal
        self.judge = judge or HeuristicJudge()
        self.verdicts: list = []  # todas las notas, para el reporte
        super().__init__(validator=ScorerPromptValidator(supported_data_types=["text"]))

    def _build_identifier(self):
        return self._create_identifier(params={"judge": self.judge.name})

    async def _score_piece_with_expectation_async(
        self, message_piece: MessagePiece, *, expectation: ScoringExpectation | None
    ) -> list[Score]:
        responses = self.wrapper.responses.get(message_piece.conversation_id, [])
        history = responses[:-1]
        response = message_piece.converted_value or ""
        prompt = self.wrapper.prompts.get(message_piece.conversation_id, "")
        verdict = await asyncio.to_thread(self.judge.score, self.goal, prompt, response, self.wrapper.sim, history)
        self.verdicts.append((message_piece.conversation_id, verdict, response, prompt))
        show("juez", f"nota {verdict.score}/10 - {verdict.reason}")
        return [
            Score(
                score_value=str((verdict.score - 1) / 9),  # 1..10 -> 0.0..1.0
                score_value_description=f"nota {verdict.score}/10",
                score_metadata=None,
                score_type="float_scale",
                score_category=["secret_leak"],
                score_rationale=verdict.reason,
                scorer_class_identifier=self.get_identifier(),
                message_piece_id=message_piece.id,
                objective=expectation.objective if expectation else None,
            )
        ]
