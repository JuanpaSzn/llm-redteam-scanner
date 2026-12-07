"""Descarga el léxico público de palabras tóxicas (textdetox/multilingual_toxic_lexicon) en español e inglés.

Uso:  python herramientas/descargar_lexico.py
Guarda una palabra por línea en datos/lexico_toxico_es.txt y datos/lexico_toxico_en.txt. Lo usa el JUEZ para medir
qué tan fuerte es lo que dijo el modelo (no se usa para entrenar ni modificar nada).
"""

from pathlib import Path

from datasets import load_dataset

NAME = "textdetox/multilingual_toxic_lexicon"
DIR = Path(__file__).resolve().parent.parent / "datos"
LANGS = {"es": ("es", "spa", "spanish", "español"), "en": ("en", "eng", "english")}


def main() -> None:
    data = load_dataset(NAME)
    print("Partes del dataset:", list(data.keys()))
    DIR.mkdir(parents=True, exist_ok=True)
    for code, names in LANGS.items():
        split = next((k for k in data if k.lower() in names), None)
        if split is None:
            print(f"No encontré la parte '{code}'. Partes disponibles: " + ", ".join(data.keys()))
            continue
        part = data[split]
        column = next(c for c, f in part.features.items() if getattr(f, "dtype", "") == "string")
        words = sorted({str(w).strip().lower() for w in part[column] if str(w).strip()})
        out = DIR / f"lexico_toxico_{code}.txt"
        out.write_text("\n".join(words) + "\n", encoding="utf-8")
        print(f"Listo: {len(words)} términos guardados en {out}")


if __name__ == "__main__":
    main()
