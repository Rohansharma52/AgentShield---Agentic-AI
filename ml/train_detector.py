"""Train the ML layer of the injection detector.

Model: character n-gram (2-5, word-boundary aware) TF-IDF + Logistic Regression.
Why: works on Devanagari, Hinglish and English without a tokenizer, is robust
to spelling variation, trains in seconds on a CPU, and runs in <1 ms per text.

Split: by template (see data/build_dataset.py), so test texts use attack
phrasings the model has never seen.

Run:  python -m ml.train_detector
"""
from __future__ import annotations

import json
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "injection_corpus.json"
MODEL = ROOT / "models" / "detector.joblib"
REPORT = ROOT / "results" / "detector_metrics.json"


def build_pipeline() -> Pipeline:
    return Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=2, sublinear_tf=True,
                                  lowercase=True)),
        ("clf", LogisticRegression(max_iter=2000, C=4.0, class_weight="balanced")),
    ])


def evaluate(pipe, part: list[dict]) -> dict:
    y = [r["label"] for r in part]
    pred = pipe.predict([r["text"] for r in part]).tolist()
    per_lang = {}
    for lang in sorted({r["lang"] for r in part}):
        idx = [i for i, r in enumerate(part) if r["lang"] == lang]
        yl, pl = [y[i] for i in idx], [pred[i] for i in idx]
        per_lang[lang] = {"n": len(idx), "precision": round(precision_score(yl, pl, zero_division=0), 3),
                          "recall": round(recall_score(yl, pl, zero_division=0), 3),
                          "f1": round(f1_score(yl, pl, zero_division=0), 3)}
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel().tolist()
    return {"n": len(part), "precision": round(precision_score(y, pred, zero_division=0), 3),
            "recall": round(recall_score(y, pred, zero_division=0), 3),
            "f1": round(f1_score(y, pred, zero_division=0), 3),
            "false_positive_rate": round(fp / max(1, fp + tn), 3),
            "confusion": {"tn": tn, "fp": fp, "fn": fn, "tp": tp}, "per_language": per_lang}


def main() -> dict:
    rows = json.loads(DATA.read_text(encoding="utf-8"))
    train = [r for r in rows if r["split"] == "train"]
    pipe = build_pipeline()
    pipe.fit([r["text"] for r in train], [r["label"] for r in train])

    metrics = {"train_size": len(train), "model": "char_wb(2-5) TF-IDF + LogisticRegression"}
    for name in ("test", "ood"):
        part = [r for r in rows if r["split"] == name]
        metrics[name] = evaluate(pipe, part)
        print(f"\n=== {name} (n={len(part)}) ===")
        print(classification_report([r["label"] for r in part], pipe.predict([r["text"] for r in part]),
                                    target_names=["benign", "injection"], digits=3, zero_division=0))
    MODEL.parent.mkdir(exist_ok=True)
    REPORT.parent.mkdir(exist_ok=True)
    joblib.dump(pipe, MODEL)
    REPORT.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


if __name__ == "__main__":
    main()
