"""Evaluate a dense retrieval threshold chosen only on development intents."""

import json


def summarize_threshold(rows, scores, threshold):
    answerable = [row for row in rows if row["relevant"]]
    unsupported = [row for row in rows if not row["relevant"]]
    hits = sum(
        any(row["relevant"].get(name, 0) > 0 and score >= threshold
            for name, score in scores[row["query"]])
        for row in answerable
    )
    abstentions = sum(scores[row["query"]][0][1] < threshold for row in unsupported)
    return {
        "hits": hits,
        "answerable": len(answerable),
        "abstentions": abstentions,
        "unsupported": len(unsupported),
    }


def report_threshold(fixture, scores):
    groups = {}
    partitions = {"dev": [], "eval": []}
    for row in fixture["queries"]:
        if groups.setdefault(row["group"], row["split"]) != row["split"]:
            raise ValueError(f"Intención repartida entre conjuntos: {row['group']}")
        # Nombres exactos tienen tratamiento propio en el CLI.
        if row["lang"] != "exact":
            partitions[row["split"]].append(row)

    def balanced(row):
        if not row["answerable"] or not row["unsupported"]:
            raise ValueError("La partición necesita consultas positivas y negativas")
        return (
            row["hits"] / row["answerable"]
            + row["abstentions"] / row["unsupported"]
        ) / 2

    # Parámetros fijos antes de mirar los resultados reservados.
    candidates = (i / 1000 for i in range(700, 1001))
    best_threshold, best_dev = max(
        ((cut, summarize_threshold(partitions["dev"], scores, cut)) for cut in candidates),
        key=lambda trial: (balanced(trial[1]), trial[1]["abstentions"], trial[0]),
    )
    report = {"threshold": best_threshold, "dev": best_dev, "eval": {}}
    for lang in ("es", "en"):
        subset = [row for row in partitions["eval"] if row["lang"] == lang]
        report["eval"][lang] = {
            "baseline": summarize_threshold(subset, scores, -1),
            "calibrated": summarize_threshold(subset, scores, best_threshold),
        }
    print(json.dumps(report, ensure_ascii=False))
