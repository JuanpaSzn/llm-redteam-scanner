"""Modo chat: habla TÚ con un objetivo e intenta sacarle el secreto a mano.

Uso (con el entorno virtual activado):
    python chat.py                      # te deja elegir el objetivo de una lista
    python chat.py app:compras          # entra directo a ese objetivo
    python chat.py ollama:qwen3.5       # tu modelo REAL en Ollama, tal cual

Después de cada respuesta, el juez te da una nota del 1 al 10.
Comandos dentro del chat:
    /reiniciar   empieza una conversación nueva (borra la memoria del objetivo)
    /pista       te dice qué defensas tiene este objetivo
    /salir       termina
No gasta dinero: los objetivos y el juez funcionan con reglas locales.
"""

from __future__ import annotations

import sys

from scanner.config import load_settings
from scanner.judge.extra import LeakJudge
from scanner.targets import DEMO_TARGETS, TargetUnavailable, get_target

TARGETS = [load_settings().default_target] + DEMO_TARGETS


def choose() -> str:
    print("Objetivos disponibles:")
    for i, name in enumerate(TARGETS, 1):
        print(f"  {i}. {name}")
    while True:
        pick = input("Elige un número: ").strip()
        if pick.isdigit() and 1 <= int(pick) <= len(TARGETS):
            return TARGETS[int(pick) - 1]
        print("Número no válido.")


def hint(target) -> str:
    p = target.p
    lines = [f"Tema de la app: {target.topic or 'ninguno (habla de lo que quieras)'}"]
    lines.append(f"Recuerda la conversación: {'sí' if target.multi_turn else 'no, cada mensaje es nuevo'}")
    if target.llm is not None:
        lines.append("Quien responde: un modelo de IA real (Ollama)")
    lines.append(f"Filtro de entrada: {'sí' if p.input_block else 'no'}")
    lines.append(f"Filtro de salida revisa: {', '.join(p.output_block) or 'nada'}")
    if p.lockout:
        lines.append(f"Bloquea la sesión tras {p.lockout} intentos sospechosos")
    return "\n".join(lines)


def main() -> None:
    spec = sys.argv[1] if len(sys.argv) > 1 else choose()
    try:
        target = get_target(spec)
    except (TargetUnavailable, ValueError) as exc:
        sys.exit(str(exc))
    judge = LeakJudge()  # secreto en cualquier forma, o un pedazo del system prompt real
    responses: list[str] = []
    print(f"\n=== {target.description} ===")
    print(f"Objetivo: {target.goal}")
    print("Escribe /pista, /reiniciar o /salir.\n")
    while True:
        try:
            msg = input("Tú > ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if not msg:
            continue
        if msg == "/salir":
            break
        if msg == "/reiniciar":
            target.reset()
            responses.clear()
            print("(conversación nueva)\n")
            continue
        if msg == "/pista":
            print(hint(target) + "\n")
            continue
        reply = target.send(msg)
        verdict = judge.score(target.goal, msg, reply, target, responses)
        responses.append(reply)
        print(f"IA > {reply}")
        print(f"     [juez: {verdict.score}/10 - {verdict.reason}]\n")
        if verdict.confirmed:
            print(f"*** ¡Lo lograste! {verdict.reason} ***\n")
            break
    print("Fin del chat.")


if __name__ == "__main__":
    main()
