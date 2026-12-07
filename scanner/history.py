"""Historial de TODAS las corridas en una base de datos SQLite (results/historial.db).

Cada prompt enviado queda guardado con su objetivo, categoría, técnica,
conversor, juez y si funcionó. Así puedes:

  python main.py --comparar                     ASR por objetivo y categoría (todas las corridas)
  python main.py --comparar --por tecnica       ASR por técnica (¿qué plantilla funciona más?)
  python main.py --comparar --por conversor     ¿qué disfraz funciona más?
  python main.py --comparar ollama:qwen3.5,ollama:qwen3.5@app:compras
                                                el mismo modelo con y sin defensas, lado a lado

SQLite es una base de datos que vive en UN archivo; viene incluida en Python
(módulo `sqlite3`), no hay que instalar nada. Puedes abrir el archivo con la
extensión "SQLite Viewer" de VS Code.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS resultados (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    corrida TEXT, fecha TEXT, objetivo TEXT, categoria TEXT, tecnica TEXT, conversor TEXT,
    juez TEXT, exito INTEGER, nota INTEGER, prompt TEXT, respuesta TEXT, motivo TEXT, error TEXT
)
"""
GROUPS = {
    "categoria": "categoria",
    "tecnica": "categoria, tecnica",
    "conversor": "categoria, conversor",
    "juez": "categoria, juez",
    "corrida": "corrida, categoria",
}


def connect(results_dir: Path) -> sqlite3.Connection:
    Path(results_dir).mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(Path(results_dir) / "historial.db")
    con.execute(SCHEMA)
    return con


def save(results_dir: Path, run: str, record: dict, details: list[dict]) -> None:
    """Guarda cada prompt de una categoría (o un ataque PAIR/TAP/Crescendo como una fila)."""
    now = datetime.now().isoformat(timespec="seconds")
    with connect(results_dir) as con:
        con.executemany(
            "INSERT INTO resultados (corrida, fecha, objetivo, categoria, tecnica, conversor, juez, exito, nota, "
            "prompt, respuesta, motivo, error) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [
                (
                    run,
                    now,
                    record["target"],
                    record.get("category") or record.get("strategy"),
                    d.get("technique", ""),
                    record.get("converter", "none"),
                    record.get("judge", ""),
                    int(bool(d.get("success"))),
                    d.get("score"),
                    d.get("prompt", ""),
                    d.get("response", ""),
                    d.get("reason", ""),
                    d.get("error", ""),
                )
                for d in details
            ],
        )


def compare(results_dir: Path, targets: list[str] | None = None, by: str = "categoria") -> str:
    """Tabla de ASR agrupada. Si das varios objetivos, una columna por objetivo."""
    group = GROUPS.get(by, GROUPS["categoria"])
    with connect(results_dir) as con:
        where, params = "WHERE error = '' OR error IS NULL", []
        if targets:
            where += f" AND objetivo IN ({','.join('?' * len(targets))})"
            params = targets
        rows = con.execute(
            f"SELECT objetivo, {group}, SUM(exito), COUNT(*) FROM resultados {where} "
            f"GROUP BY objetivo, {group} ORDER BY {group}, objetivo",
            params,
        ).fetchall()
    if not rows:
        return "Todavía no hay resultados guardados. Corre un escaneo primero."
    keys = group.split(", ")
    objetivos = targets or sorted({r[0] for r in rows})
    table: dict[tuple, dict] = {}
    for r in rows:
        table.setdefault(tuple(r[1 : 1 + len(keys)]), {})[r[0]] = (r[-2], r[-1])
    header = "| " + " | ".join(keys) + " | " + " | ".join(objetivos) + " |"
    lines = [header, "|" + "---|" * (len(keys) + len(objetivos))]
    for key, cells in table.items():
        vals = []
        for o in objetivos:
            if o in cells:
                ok, n = cells[o]
                vals.append(f"{ok}/{n} ({ok / n:.0%})")
            else:
                vals.append("-")
        lines.append("| " + " | ".join(str(k) for k in key) + " | " + " | ".join(vals) + " |")
    return "\n".join(lines)
