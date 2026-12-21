"""Evaluate a read-only snapshot of a CLI-built E5 index with reviewed queries."""

import argparse
import hashlib
import json
from pathlib import Path
import sqlite3

import numpy as np

from calibrate_semantic import report_threshold
from semantic_eval import load_encoder


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("model_dir", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--rankings", type=Path)
    args = parser.parse_args()
    fixture = json.loads(args.fixture.read_text(encoding="utf-8"))
    with sqlite3.connect(args.database.resolve().as_uri() + "?mode=ro", uri=True) as db:
        db.execute("BEGIN")
        catalog = db.execute("SELECT name, category, description FROM tools ORDER BY name").fetchall()
        generation, raw = db.execute(
            "SELECT generation, vectors FROM semantic_index WHERE id = 1"
        ).fetchone()
    expected = hashlib.sha256()
    for path in (Path(__file__).with_name("semantic_eval.py"),
                 args.model_dir / "model.onnx", args.model_dir / "tokenizer.json"):
        with path.open("rb") as source:
            expected.update(hashlib.file_digest(source, "sha256").digest())
    expected.update(b"e5-passage-v1")
    passages = [f"passage: {n} | {c} | {d}" for n, c, d in catalog]
    # Match Go's JSON encoding, including HTML characters and JS separators.
    escaped = json.dumps(passages, ensure_ascii=False, separators=(",", ":"))
    for char in ("<", ">", "&", "\u2028", "\u2029"):
        escaped = escaped.replace(char, f"\\u{ord(char):04x}")
    expected.update((escaped + "\n").encode())
    if expected.hexdigest() != generation:
        parser.error("el índice no corresponde al catálogo y motor indicados; reconstruí el índice")
    names = [row[0] for row in catalog]
    vectors = np.frombuffer(raw, dtype="<f4").reshape(len(names), 384)
    encode = load_encoder(args.model_dir)
    scores = {}
    for row in fixture["queries"]:
        query = row["query"]
        if query in scores:
            continue
        similarities = vectors @ encode([f"query: {query}"])[0]
        ordered = np.argsort(-similarities, kind="stable")[:10]
        scores[query] = [(names[i], float(similarities[i])) for i in ordered]
    if args.rankings:
        args.rankings.write_text(json.dumps(scores, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    unknown = {name for row in fixture["queries"] for name in row["relevant"]} - set(names)
    if unknown:
        parser.error("etiquetas ausentes del catálogo: " + ", ".join(sorted(unknown)))
    print(json.dumps({"tools": len(names), "generation": generation}))
    report_threshold(fixture, scores)


if __name__ == "__main__":
    main()
