"""Vérifie que deux estimateurs apprennent puis produisent de vrais scores hors de FastAPI.
Aucune sélection, mesure de précision, sauvegarde de modèle ou lecture du lot TestOn.
Dépendances de la vérification d'origine : Python 3.11, numpy 2.2.1, scikit-learn 1.6.1.
"""
from collections import defaultdict
from pathlib import Path
from datetime import datetime, timezone
import argparse
import hashlib
import json
import platform
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.feature_extraction import DictVectorizer
from sklearn.pipeline import make_pipeline
from public_data import DEFAULT, read_csv, read_records

SEED = 1301

def describe(scores):
    raw = np.asarray(scores, dtype="<f8")
    if not np.isfinite(raw).all() or len(np.unique(raw)) < 2:
        raise RuntimeError("Inférence constante ou non finie, analyser le corpus et le modèle.")
    return {"inference_rows": len(raw), "distinct_scores_1e-8": len(np.unique(raw.round(8))),
            "sha256_scores_1e-8": hashlib.sha256(raw.round(8).astype("<f8").tobytes()).hexdigest()}

def event_fields(row):
    return {"service": row["eventSource"], "action": row["eventName"],
            "category": row.get("eventCategory", "unknown"),
            "readonly": str(row.get("readOnly", "unknown")),
            "error": int(bool(row.get("errorCode")))}

def supervised(cache):
    train = read_records("train", cache)
    other = {r["eventID"]: r for r in read_records("base", cache)}
    if set(other).intersection(r["eventID"] for r in train):
        raise ValueError("Identifiants partagés")
    y = [int(r["should_sample"]) for r in train]
    if set(y) != {0, 1}:
        raise ValueError("Deux classes requises")
    rf = make_pipeline(DictVectorizer(),
        RandomForestClassifier(n_estimators=96, random_state=SEED, min_samples_leaf=3,
                               class_weight="balanced_subsample", n_jobs=1))
    rf.fit([event_fields(r) for r in train], y)
    # Lot antérieur et bénin uniquement. Juste un contrôle du trajet d'inférence.
    scores = rf.predict_proba([event_fields(r) for r in other.values()])[:, 1]
    return dict(train="TrainOn/train_labeled_a", train_rows=len(y), train_positives=sum(y),
                inference="TrainOn/base_a, identifiants uniques, période antérieure, une seule classe",
                unit="event", **describe(scores))

def hourly(cache):
    rows = read_csv(cache)
    groups = defaultdict(list)
    for row in rows:
        hour = datetime.fromisoformat(row["eventtime"]).astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0)
        groups[hour].append(row)
    xs = []
    for hour in sorted(groups):
        bucket = groups[hour]
        n = len(bucket)
        xs.append([np.log1p(n), len({e["eventname"] for e in bucket}),
                   len({e["eventsource"] for e in bucket}),
                   sum(bool(e["errorcode"]) for e in bucket) / n,
                   sum(e["readonly"].lower() == "false" for e in bucket) / n])
    cut = len(xs) * 7 // 10
    detector = IsolationForest(n_estimators=128, random_state=SEED, n_jobs=1)
    detector.fit(xs[:cut])
    scores = -detector.score_samples(xs[cut:])
    return dict(source="CSV", input_events=len(rows), train_rows=cut,
                first_inference_utc=sorted(groups)[cut].isoformat(),
                unit="non-empty UTC hour, whole export", **describe(scores))

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cache", type=Path, default=DEFAULT)
    p.add_argument("--only", choices=("iforest","rf","both"), default="both")
    args = p.parse_args()
    out = {"scope": "engineering smoke only", "teston_used": False, "model_quality": None,
           "app_integrated": False, "python": platform.python_version(), "sklearn": sklearn.__version__,
           "numpy": np.__version__, "seed": SEED}
    if args.only != "rf":
        out["IsolationForest"] = hourly(args.cache)
    if args.only != "iforest":
        out["RandomForestClassifier"] = supervised(args.cache)
    print(json.dumps(out, ensure_ascii=False, indent=2, sort_keys=True))

if __name__ == "__main__":
    main()
