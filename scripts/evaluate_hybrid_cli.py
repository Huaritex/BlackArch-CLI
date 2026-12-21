"""Measure the actual search command with and without semantic abstention."""

import argparse
from contextlib import closing
import json
import math
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time


def evaluate(binary, motor, cases, threshold, config):
    hits = answerable = abstentions = unsupported = 0
    durations, details = [], []
    for case in cases:
        command = [str(binary), "search", "--json"]
        for key in ("category", "reads", "writes"):
            if key in case:
                command.extend([f"--{key}", case[key]])
        if threshold is not None:
            command.extend(["--hybrid", "--min-similarity", str(threshold), *motor])
        command.extend(["--", case["query"]])
        start = time.perf_counter()
        run = subprocess.run(command, env=dict(os.environ, XDG_CONFIG_HOME=str(config)),
                             capture_output=True, text=True, timeout=30)
        if run.returncode != 0:
            diagnostic = run.stdout.strip() or run.stderr.strip()
            raise ValueError(f"search falló para {case['query']!r}: {diagnostic}")
        durations.append((time.perf_counter() - start) * 1000)
        payload = json.loads(run.stdout)
        if threshold is not None and payload.get("mode") != "hybrid":
            raise ValueError(f"el modo híbrido degradó a FTS5: {payload.get('warning')}")
        names = [item["name"] for item in payload["results"][:10]]
        if case["relevant"]:
            answerable += 1
            hits += bool(set(names).intersection(case["relevant"]))
        else:
            unsupported += 1
            abstentions += not names
        details.append({"query": case["query"], "expected": case["relevant"], "top10": names,
                        "elapsed_ms": round(durations[-1], 1)})
    p95 = sorted(durations)[math.ceil(0.95 * len(durations)) - 1]
    return {"mode": "lexical" if threshold is None else "hybrid", "threshold": threshold,
            "hits": hits, "answerable": answerable, "abstentions": abstentions,
            "unsupported": unsupported, "p95_ms": round(p95, 1), "queries": details}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("database", type=Path)
    parser.add_argument("model_dir", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--threshold", type=float, action="append")
    args = parser.parse_args()
    thresholds = args.threshold if args.threshold is not None else [-1, 0.839]
    if any(not -1 <= cut <= 1 for cut in thresholds):
        parser.error("los umbrales deben estar entre -1 y 1")
    cases = json.loads(args.fixture.read_text(encoding="utf-8"))["queries"]
    if not cases or not all(case["query"].strip() for case in cases):
        parser.error("se requieren consultas no vacías")
    motor = ["--semantic-python", os.path.abspath(sys.executable),
             "--semantic-script", str(Path(__file__).with_name("semantic_eval.py").resolve()),
             "--semantic-model", str(args.model_dir.resolve())]
    with tempfile.TemporaryDirectory(prefix="blackarch-eval-") as folder:
        config = Path(folder)
        target = config / "blackarch-cli"
        target.mkdir(mode=0o700)
        with closing(sqlite3.connect(args.database.resolve().as_uri() + "?mode=ro", uri=True)) as source:
            with closing(sqlite3.connect(target / "catalog.db")) as copy:
                source.backup(copy)
                names = {row[0] for row in copy.execute("SELECT name FROM tools")}
                try:
                    record = copy.execute("SELECT generation FROM semantic_index WHERE id = 1").fetchone()
                except sqlite3.OperationalError as exc:
                    parser.error(f"índice semántico no disponible: {exc}")
                if not record:
                    parser.error("el índice semántico está vacío")
                generation, = record
        missing = {label for case in cases for label in case["relevant"]} - names
        if missing:
            parser.error("etiquetas ausentes del catálogo: " + ", ".join(sorted(missing)))
        try:
            results = [evaluate(args.binary.resolve(), motor, cases, threshold, config)
                       for threshold in [None, *thresholds]]
        except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
            parser.exit(1, f"evaluación fallida: {exc}\n")
        print(json.dumps({"catalog_tools": len(names), "generation": generation, "results": results},
                         ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
