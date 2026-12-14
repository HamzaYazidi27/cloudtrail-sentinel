"""Entraînement, validation, évaluation publique. Aucun identifiant de compte nécessaire."""
import os, sys, json, time, argparse, hashlib
from pathlib import Path
from datetime import datetime,timezone
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest,RandomForestClassifier
from sklearn.metrics import confusion_matrix,average_precision_score,precision_recall_curve
from app.services.ml import (FIELDS,SEED,SCHEMA,STORE,ROOT,stage,load,approve,active_model,
    grouped,vector,tokens,event_matrix,trees,avgpath,infer,predict,write_json,digest)
from app.core.config import settings,PROJECT_ROOT
from app.services.detection.rules import load_rule_specs,load_sequences
from app.services.detection.engine import DetectionEngine
from app.services.detection.runtime_settings import RuntimeSettings
from app.services.normalizer.normalizer import normalize_record
from app.models.db import CloudTrailEvent
sys.path.insert(0,str(PROJECT_ROOT/'mission'/'probes'))
import public_data

def corpus(name,cache):
    labels,events={},[]
    for row in public_data.read_records(name,cache):
        key=row['eventID']
        if key in labels:continue
        y=row.pop('should_sample')
        scenario=row.pop('attack_name',None)
        if not isinstance(y,bool) or y!=bool(scenario): raise ValueError("label")
        labels[key]=(y,scenario)
        row.pop('count_of_same_events',None)
        e=CloudTrailEvent(**normalize_record(row))
        e.risk_score=0
        e.channel='public_replay'
        events.append(e)
    return sorted(events,key=lambda e:(e.event_time,e.event_id)),labels

def train(cache):
    t=time.monotonic()
    base,by=corpus('base',cache)
    train,ty=corpus('train',cache)
    assert not any(y for y,_ in by.values()) and not by.keys()&ty.keys()
    split=datetime(2026,2,20)
    group=grouped([e for e in base if e.identity_quality=='stable'])
    fit=[vector(g) for (_,date),g in group.items() if date<split]
    cal=[vector(g) for (_,date),g in group.items() if date>=split]
    iso=IsolationForest(n_estimators=128,max_samples=256,random_state=SEED,n_jobs=1).fit(fit)
    th=float(np.quantile(-iso.score_samples(cal),.99,method='higher'))
    vocab=sorted({t for e in train for t in tokens(e)})
    x=event_matrix(train,vocab)
    y=[int(ty[e.event_id][0]) for e in train]
    rf=RandomForestClassifier(n_estimators=96,max_depth=10,min_samples_leaf=3,
        class_weight='balanced_subsample',random_state=SEED,n_jobs=1).fit(x,y)
    bundle=dict(schema=SCHEMA,fields=FIELDS,vocab=vocab,rf=trees(rf),iforest=trees(iso,True),
        norm=avgpath(iso.max_samples_),threshold=th,rf_threshold=.5,
        volume=float(np.quantile(np.array(cal)[:,0],.99,method='higher')),
        median=np.median(fit,axis=0).tolist(),seed=SEED,sklearn=sklearn.__version__,
        train_sha={n:public_data.SOURCES[n][1] for n in ('train','base')})
    sha=stage(bundle)
    model=load(sha)
    delta=max(float(np.max(abs(infer(model['iforest'],cal,model['norm'])+iso.score_samples(cal)))),
              float(np.max(abs(infer(model['rf'],x)-rf.predict_proba(x)[:,1]))))
    if delta>1e-10: raise ValueError("Écart après export")
    card={k:v for k,v in model.items() if k not in ('rf','iforest','vocab')}
    card.update(at=datetime.now(timezone.utc).isoformat(),fit_windows=len(fit),cal_windows=len(cal),
        train_events=len(train),positive_events=sum(y),training_seconds=round(time.monotonic()-t,3),
        tolerance=1e-10,max_abs_error=delta,mode='observation',protocol='public-v1',
        rf_parameters=rf.get_params(),if_parameters=iso.get_params(),
        code=digest(Path(__file__).read_text(),(PROJECT_ROOT/'backend/app/services/ml.py').read_text()),
        rules=digest(*[p.read_text() for p in sorted(settings.rules_dir.glob('*.yaml'))]))
    write_json(STORE/(sha+'.card.json'),card)
    approve(sha)
    print(json.dumps(card,indent=2))

def metric(y,score,decision,curve=False):
    values=np.array(y,dtype=bool)
    tn,fp,fn,tp=map(int,confusion_matrix(values,decision,labels=[False,True]).ravel())
    ratio=lambda a,b:round(float(a/b),6) if b else None
    m=dict(n=len(y),positives=tp+fn,tp=tp,fp=fp,tn=tn,fn=fn,alerts=tp+fp,
        precision=ratio(tp,tp+fp),recall=ratio(tp,tp+fn),f1=ratio(2*tp,2*tp+fp+fn),
        false_per_1000=ratio(1000*fp,fp+tn),prevalence=ratio(tp+fn,len(y)),
        AP=round(float(average_precision_score(values,score)),6) if len(set(y))==2 else None)
    if curve and m['AP'] is not None:
        p,r,_=precision_recall_curve(values,score)
        m['curve']=[[round(float(r[i]),6),round(float(p[i]),6)] for i in np.unique(np.linspace(0,len(r)-1,100,dtype=int))]
    return m

def measure(events,truth,m):
    engine=DetectionEngine(load_rule_specs(settings.rules_dir),load_sequences(settings.rules_dir),RuntimeSettings({}))
    result=engine.analyse(events)
    scores={}
    for d in result.detections:
        # Attribution au moment du dernier signal uniquement
        scores[d.event.event_id]=max(scores.get(d.event.event_id,0),d.score)
    pred=predict(events,m)
    rf={e.event_id:f for e,_,f,_,_,_ in pred}
    an={w:a for _,w,_,a,_,_ in pred}
    labels=[]; methods={k:[] for k in ('rules','volume','iforest','rf','hybrid')}
    scenarios={}; excluded=0; mixed=0
    for (actor,date),rows in grouped(events).items():
        a=an[digest(actor,date)]
        if a is None:
            excluded+=1
            continue
        rule=max(scores.get(e.event_id,0) for e in rows)
        f=max(rf[e.event_id] for e in rows)
        s3=max([rf[e.event_id] for e in rows if e.event_source=='s3.amazonaws.com'] or [0.])
        positive=[truth[e.event_id][0] for e in rows]
        labels.append(any(positive))
        mixed+=int(any(positive) and not all(positive))
        methods['rules'].append((rule,rule>0))
        methods['volume'].append((len(rows),len(rows)>m['volume']))
        methods['rf'].append((f,f>=.5))
        methods['iforest'].append((a,a>m['threshold']))
        methods['hybrid'].append((max(rule/100,s3,a),rule>0 or s3>=.5 or a>m['threshold']))
        for sc in {truth[e.event_id][1] for e in rows}-{None}:
            stat=scenarios.setdefault(sc,dict(windows=0,hits=0))
            stat['windows']+=1
            stat['hits']+=int(methods['hybrid'][-1][1])
    out=dict(input_events=len(events),eligible_windows=len(labels),mixed=mixed,abstentions=excluded,
        scenarios=scenarios,windows={},events={})
    for name,pairs in methods.items():
        sc,dec=zip(*pairs)
        out['windows'][name]=metric(labels,sc,dec,True)
        # Référence à budget identique, sélection de 1 % des fenêtres avec score strictement positif.
        top=sorted(range(len(sc)),key=lambda i:-sc[i])[:max(1,int(len(sc)*.01))]
        out['windows'][name]['hits_top_1pct']=sum(1 for idx in top if sc[idx]>0 and labels[idx])
    for service in ('iam','sts','s3','all'):
        subset=[e for e in events if service=='all' or e.event_source==service+'.amazonaws.com']
        y=[truth[e.event_id][0] for e in subset]
        out['events'][service]={}
        for name,arr in [('rf',[rf[e.event_id] for e in subset]),('rules',[scores.get(e.event_id,0) for e in subset])]:
            out['events'][service][name]=metric(y,arr,[v>=.5 for v in arr])
    return out

def evaluate(cache):
    m=active_model()
    assert m.get('version')
    events,labels=corpus('test',cache)
    seen=set()
    for name in ('base','train','test'): public_data.audit(name,cache,seen)
    out={'version':m['version'],'protocol':'public-v1','input_sha':public_data.SOURCES['test'][1],
         'seen_scenarios':sorted({r['attack_name'] for r in public_data.read_records('train',cache) if r['should_sample']})}
    for name,items in [('full',events),('management',[e for e in events if e.management_event is True])]:
        out[name]=measure(items,labels,m)
    # Comparaison chronologique réservée au détecteur non supervisé ajusté en février.
    april=[e for e in events if e.event_time>=datetime(2026,4,1) and e.identity_quality=='stable']
    gs=list(grouped(april).values())
    score=infer(m['iforest'],[vector(g) for g in gs],m['norm'])
    out['chronological_if']=metric([any(labels[e.event_id][0] for e in g) for g in gs],score,score>m['threshold'])
    from ml_smoke import hourly
    out['unlabeled_csv']=hourly(cache)
    write_json(STORE/(m['version']+'.report.json'),out)
    print(json.dumps(out,ensure_ascii=False))

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument("command",choices=['train','evaluate'])
    p.add_argument('--cache',type=Path,default=ROOT/'public')
    args=p.parse_args()
    (train if args.command=='train' else evaluate)(args.cache)
