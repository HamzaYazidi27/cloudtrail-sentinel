"""Contrôle reproductible des corpus. Python >=3.11, bibliothèque standard, aucun accès AWS.
Lancement à la racine : python mission/probes/public_data.py [--fetch] [--cache CHEMIN].
Les fichiers restent en cache privé. Aucune extraction vers le système de fichiers.
"""
from collections import Counter
from pathlib import Path
from urllib.request import urlopen
import argparse
import csv
import hashlib
import json
import sys
import zipfile

ARIEL = "ArielCyber/cloud_log_sampling/18d3f248f4def592f4e86152c3fcb54506fbcbf6"
CSV_REPO = "ryan91021/cloudtrail-anomaly-detection/7b788813f34d1094c02871d743d62806d14ff06a"
SOURCES = {
    "base": (ARIEL + "/TrainOn/base_a.zip", "01cf810464b0818d4fb2c42b468eeac26192c8a339e73200cbc27d7346f52f64", "base.json"),
    "train": (ARIEL + "/TrainOn/train_labeled_a.zip", "09694486a5336f6771b8062e9fe269779bb91ec100214ba5f40b31f5c49b8183", "train_labeled.json"),
    "test": (ARIEL + "/TestOn/labeled_cloudtrail_a.zip", "d5dce3dbdb61ffb935e16cb4728aaca933daa42201a672dfad7387fd168f6eb0", "merged_cloudtrail.json"),
    "csv": (CSV_REPO + "/data/dataset.csv", "57a5de9ea9f16a78baea306afcac886ad1120c799d768158307d489b17152cc5", None)
}
DEFAULT = Path(".sentinel-private/public")
LIMIT = 12_000_000

def checked(name, cache=DEFAULT, fetch=False):
    route, known, _ = SOURCES[name]
    dst = cache / Path(route).name
    if not dst.exists() and fetch:
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        with urlopen("https://raw.githubusercontent.com/" + route, timeout=60) as r:
            payload = r.read(LIMIT + 1)
        if len(payload) > LIMIT or hashlib.sha256(payload).hexdigest() != known:
            raise ValueError(f"{name}: taille ou empreinte incorrecte, aucun fichier écrit")
        with dst.open("xb") as out:
            out.write(payload)
    if not dst.exists():
        raise FileNotFoundError(f"{name}: placer {dst.name} dans le cache ou utiliser --fetch")
    if dst.is_symlink() or not dst.is_file() or dst.stat().st_size > LIMIT:
        raise ValueError(f"{name}: chemin ou taille non conforme")
    if hashlib.sha256(dst.read_bytes()).hexdigest() != known:
        raise ValueError(f"{name}: SHA-256 différent, analyse interrompue")
    return dst

def read_records(name, cache=DEFAULT):
    with zipfile.ZipFile(checked(name, cache)) as z:
        inner = SOURCES[name][2]
        if z.namelist() != [inner] or z.getinfo(inner).file_size > 70_000_000:
            raise ValueError("contenu ZIP inattendu")
        with z.open(inner) as fp:
            return json.load(fp)["Records"]

def read_csv(cache=DEFAULT):
    with checked("csv", cache).open(encoding="utf-8-sig", newline="") as fp:
        return list(csv.DictReader(fp))

def audit(name, cache, seen):
    path = checked(name, cache)
    owner, repo, commit, relative = SOURCES[name][0].split("/", 3)
    stats = {"source": f"https://github.com/{owner}/{repo}/blob/{commit}/{relative}",
             "sha256": SOURCES[name][1], "bytes": path.stat().st_size}
    if name == "csv":
        rows = read_csv(cache)
        stats.update(rows=len(rows), fields=sorted(rows[0]), labels=None, identity=None, id_deduplication="unavailable")
        times = [r["eventtime"] for r in rows]
    else:
        rows = read_records(name, cache)
        unique = {}
        for row in rows:
            eid = row["eventID"]
            if not eid or unique.setdefault(eid, row) != row:
                raise ValueError(f"{name}: identifiant absent ou conflit entre doublons")
            if type(row["should_sample"]) is not bool or row["should_sample"] != bool(row.get("attack_name")):
                raise ValueError(f"{name}: contrôler manuellement les étiquettes")
        if seen.intersection(unique):
            raise ValueError(f"{name}: chevauchement d'identifiants entre lots")
        seen.update(unique)
        positives = [r for r in unique.values() if r["should_sample"]]
        stats.update(rows=len(rows), unique_event_ids=len(unique), exact_repeats=len(rows)-len(unique),
                     positive_unique=len(positives), positive_services=dict(Counter(x["eventSource"] for x in positives)),
                     positive_categories=dict(Counter(x["eventCategory"] for x in positives)),
                     unique_categories=dict(Counter(x["eventCategory"] for x in unique.values())),
                     scenario_count=len(set(x["attack_name"] for x in positives)))
        times = [x["eventTime"] for x in rows]
    return dict(stats, first_utc=min(times), last_utc=max(times))

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--fetch", action="store_true", help="Télécharger les fichiers publics manquants aux révisions figées.")
    p.add_argument("--cache", type=Path, default=DEFAULT)
    p.add_argument("--only", choices=list(SOURCES), nargs="+", default=list(SOURCES))
    args = p.parse_args()
    seen, out = set(), {}
    for name in dict.fromkeys(args.only):
        try:
            checked(name, args.cache, args.fetch)
            out[name] = audit(name, args.cache, seen)
        except Exception as exc:
            out[name] = {"status": "BLOCKED", "error": type(exc).__name__, "file": Path(SOURCES[name][0]).name}
            print(name, type(exc).__name__, "vérifier réseau, cache, chemins et SHA-256", file=sys.stderr)
    print(json.dumps(out, ensure_ascii=False, indent=2, sort_keys=True))
    return int(any("error" in entry for entry in out.values()))

if __name__ == "__main__":
    raise SystemExit(main())
