"""Analyse descriptive secondaire après gel des modèles, sans réajustement."""
from pathlib import Path
from collections import defaultdict,Counter
from datetime import timedelta
import sys,json
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'backend'))
from study import corpus,metric,ROOT,predict,active_model,grouped,vector,tokens
from app.services.identity import digest
from app.services.ml import FIELDS
from app.services.detection.rules import load_rule_specs,load_sequences
from app.services.detection.engine import DetectionEngine
from app.services.detection.runtime_settings import RuntimeSettings
from app.core.config import settings
model=active_model()
assert model.get('version')
corpora={name:corpus(name,ROOT/'public') for name in ['base','train','test']}
seen=set()
actors={}
hashes={}
for name,(rows,y) in corpora.items():
    assert not seen.intersection(y)
    seen.update(y)
    actors[name]={e.actor_key for e in rows if e.identity_quality=='stable'}
    hashes[name]=digest(sorted(y))
events,truth=corpora['test']
assert set(FIELDS)==set(['volume','actions','services','erreurs','écritures','IAM','sources','régions','part_data'])
assert all(t.split('=')[0] in ('action','service','management','lecture','erreur') for t in model['vocab'])
engine=DetectionEngine(load_rule_specs(settings.rules_dir),load_sequences(settings.rules_dir),RuntimeSettings({}))
hits={d.event.event_id for d in engine.analyse(events).detections}
pred={e.event_id:(f,a) for e,w,f,a,p,d in predict(events,model)}
by_type=defaultdict(list)
for e in events:
    by_type[e.identity_type].append(e.event_id)
summary=dict(version=model['version'],events=len(seen),partition_id_hashes=hashes,
    stable_actor_overlap={a+'-test':len(actors[a]&actors['test']) for a in ('base','train')},
    identity={},days={},mixed_fp_services={},episode_definition='acteur stable, scénario, fenêtres positives consécutives de 15 min')
for typ,ids in sorted(by_type.items()):
    scores=[pred[i][0] for i in ids]
    summary['identity'][typ]=metric([truth[i][0] for i in ids],scores,[p>=.5 for p in scores])
episodes=defaultdict(list)
daily=defaultdict(Counter)
false=Counter()
reviewed=positive=unknown=0
for (who,start),rows in grouped(events).items():
    value=pred[rows[0].event_id][1]
    positive_rows=[e for e in rows if truth[e.event_id][0]]
    if value is None:
        unknown+=len(positive_rows)
        continue
    bad=any(e.event_id in hits or (e.event_source=='s3.amazonaws.com' and pred[e.event_id][0]>=.5) for e in rows) or value>model['threshold']
    reviewed+=int(bad)
    positive+=int(bool(positive_rows) and bad)
    daily[str(start.date())].update(windows=1,flags=int(bad),positive=int(bool(positive_rows)))
    if bad and not positive_rows:
        false[Counter(str(e.event_source) for e in rows).most_common(1)[0][0]]+=1
    for scenario in {truth[e.event_id][1] for e in positive_rows}:
        at=min(e.event_time for e in positive_rows if truth[e.event_id][1]==scenario)
        episodes[who,scenario].append((start,at,bad))
clusters=[]
for rows in episodes.values():
    last=None
    for start,at,bad in sorted(rows):
        if last is None or start-last>timedelta(minutes=15):
            clusters.append([at,None])
        if bad and clusters[-1][1] is None:clusters[-1][1]=start+timedelta(minutes=15)
        last=start
delays=sorted((end-at).total_seconds() for at,end in clusters if end)
summary.update(days=daily,mixed_fp_services=false,unknown_positive_events=unknown,flags=reviewed,
    flagged_positive=positive,episodes=len(clusters),flagged_episodes=len(delays),window_close_delays_s=delays,
    flags_per_observed_day=round(reviewed/len(daily),3),independent_groups_established=False)
print(json.dumps(summary,indent=2,ensure_ascii=False,sort_keys=True))
