"""Observation de la version de départ sur le lot public TrainOn, sans réseau, dans SQLite jetable.
Exécuter dans un processus neuf avec les dépendances backend de départ.
Cette sonde décrit l'API historique. Ajouter séparément les tests de la version finale protégée.
"""
from pathlib import Path
import argparse
import json
import os
import sys
import tempfile
from public_data import DEFAULT, read_records

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=DEFAULT)
    args = parser.parse_args()
    backend = Path(__file__).resolve().parents[2] / "backend"
    sys.path.insert(0, str(backend))
    rows = read_records("train", args.cache)
    for row in rows:
        for key in ("should_sample", "attack_name", "count_of_same_events"):
            row.pop(key, None)
    payload = json.dumps({"Records": rows}, separators=(",", ":")).encode()
    with tempfile.TemporaryDirectory(prefix="sentinel-probe-") as tmp:
        os.environ.update(DATABASE_URL=f"sqlite:///{tmp}/probe.db", AWS_ENABLED="false",
                          AWS_EC2_METADATA_DISABLED="true", AUTH_ENABLED="false",
                          ENVIRONMENT="test", LOG_LEVEL="CRITICAL")
        from fastapi.testclient import TestClient
        from app.main import app
        from app.database import engine
        from sqlalchemy.exc import IntegrityError
        if engine.url.database != str(Path(tmp) / "probe.db"):
            raise RuntimeError("La base isolée de contrôle est requise.")
        result = {"input": "train", "rows": len(rows), "connection": "TestClient + SQLite", "aws_enabled": False}
        with TestClient(app, raise_server_exceptions=True) as cli:
            for n in (1, 2):
                upload = cli.post("/api/events/import", files={"file": ("lot.json", payload, "application/json")})
                upload.raise_for_status()
                job = upload.json()
                step = {k: job[k] for k in ("events_imported", "events_skipped")}
                try:
                    run = cli.post("/api/events/analyze")
                except IntegrityError as exc:
                    step["integrity_failure"] = ("iam_identities.arn" if "iam_identities.arn" in str(exc.orig)
                                                  else "other")
                    # A separate HTTP observation on the same committed input.
                    with TestClient(app, raise_server_exceptions=False) as observer:
                        run = observer.post("/api/events/analyze")
                step["analysis_http"] = run.status_code
                if run.is_success:
                    step.update({k: run.json()[k] for k in ("events_analysed","alerts_created","correlation_groups")})
                result[f"pass_{n}"] = step
            summary = cli.get("/api/dashboard/summary")
            summary.raise_for_status()
            result["summary"] = {k: summary.json().get(k) for k in ("total_events","aws_events","total_alerts")}
            result["provenance_counter_wrong"] = bool(result["summary"]["aws_events"])
        engine.dispose()
    print(json.dumps(result, indent=2, sort_keys=True))
    if result["pass_1"]["events_imported"] != len(rows) or result["pass_2"]["events_imported"] != 0:
        raise RuntimeError("Les comptes d'import ne concordent pas.")
    if any(result[f"pass_{n}"]["analysis_http"] != 200 for n in (1, 2)) or result["provenance_counter_wrong"]:
        sys.exit("Échec de référence détecté. Vérifier les résultats JSON et ajouter les tests correctifs.")

if __name__ == "__main__":
    main()
