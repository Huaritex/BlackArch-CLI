"""Generate E5 rankings for the fixed evaluation fixture using local ONNX files."""

import argparse
import json
import resource
import sys
from pathlib import Path
from time import perf_counter

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer


def load_encoder(model_dir):
    tokenizer = Tokenizer.from_file(str(model_dir / "tokenizer.json"))
    tokenizer.enable_truncation(max_length=512)
    tokenizer.enable_padding()
    options = ort.SessionOptions()
    options.intra_op_num_threads = 1
    session = ort.InferenceSession(
        str(model_dir / "model.onnx"), options, providers=["CPUExecutionProvider"]
    )
    inputs = {item.name for item in session.get_inputs()}

    def encode(texts):
        tokens = tokenizer.encode_batch(texts)
        arrays = {
            "input_ids": np.array([t.ids for t in tokens], dtype=np.int64),
            "attention_mask": np.array([t.attention_mask for t in tokens], dtype=np.int64),
            "token_type_ids": np.array([t.type_ids for t in tokens], dtype=np.int64),
        }
        hidden = session.run(["last_hidden_state"], {k: arrays[k] for k in inputs})[0]
        mask = arrays["attention_mask"][..., None]
        pooled = (hidden * mask).sum(axis=1) / mask.sum(axis=1)
        norms = np.linalg.norm(pooled, axis=1, keepdims=True)
        if not np.all(np.isfinite(norms)) or np.any(norms == 0):
            raise ValueError("El modelo devolvió embeddings inválidos")
        return (pooled / norms).astype(np.float32)

    return encode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model_dir", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--calibrate", action="store_true", help="evalúa un umbral con conjuntos separados")
    args = parser.parse_args()
    fixture = json.loads(args.fixture.read_text(encoding="utf-8"))
    start = perf_counter()
    encode = load_encoder(args.model_dir)
    startup_ms = (perf_counter() - start) * 1000

    start = perf_counter()
    tools = fixture["catalog"]
    documents = encode([
        f"passage: {tool['name']} | {tool['category']} | {tool['description']}"
        for tool in tools
    ])
    index_ms = (perf_counter() - start) * 1000
    rankings, scores_by_query, times = {}, {}, []
    queries = dict.fromkeys(item["query"] for item in fixture["queries"])
    # Calentar el motor fuera de las mediciones por consulta.
    encode(["query: warmup"])
    for query in queries:
        start = perf_counter()
        scores = documents @ encode([f"query: {query}"])[0]
        ordered = sorted(range(len(tools)), key=lambda i: (-scores[i], tools[i]["name"]))
        rankings[query] = [tools[i]["name"] for i in ordered[:10]]
        times.append((perf_counter() - start) * 1000)
        if args.calibrate:
            scores_by_query[query] = [(tools[i]["name"], float(scores[i])) for i in ordered[:10]]

    args.output.write_text(json.dumps(rankings, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({
        "startup_ms": round(startup_ms, 2),
        "index_ms": round(index_ms, 2),
        "warm_p50_ms": round(float(np.percentile(times, 50)), 2),
        "warm_p95_ms": round(float(np.percentile(times, 95)), 2),
        "vector_bytes": documents.nbytes,
        "peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "model_bytes": (args.model_dir / "model.onnx").stat().st_size,
    }))

    if args.calibrate:
        from calibrate_semantic import report_threshold

        report_threshold(fixture, scores_by_query)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "encode":
        encode = load_encoder(Path(sys.argv[2]))
        texts = json.load(sys.stdin)
        vectors = [encode(texts[i:i + 16]) for i in range(0, len(texts), 16)]
        json.dump(np.concatenate(vectors).tolist(), sys.stdout, allow_nan=False)
    else:
        main()
