"""Forêts scikit-learn exportées en tableaux JSON. Aucun chargement de code tiers."""
import gzip, hashlib, json, math, os, secrets
from collections import defaultdict
from datetime import timedelta
from functools import lru_cache
from pathlib import Path
import numpy as np
from sqlalchemy import insert, select, update
from app.core.config import PROJECT_ROOT
from app.models.db import Prediction
from app.services.identity import digest

SCHEMA='sentinel-2.1'
FIELDS=['volume','actions','services','erreurs','écritures','IAM','sources','régions','part_data']
SEED=1301
ROOT=Path(os.getenv('SENTINEL_HOME', PROJECT_ROOT/'.sentinel-private')).resolve()
STORE=ROOT/'models'

def window(e):
    at=e.event_time.replace(minute=e.event_time.minute//15*15, second=0,microsecond=0)
    return e.actor_key,at

def vector(rows):
    n=len(rows)
    return [n,len({e.event_name for e in rows}),len({e.event_source for e in rows}),
            sum(e.event_status=='failed' for e in rows)/n,sum(e.read_only is False for e in rows)/n,
            sum(e.event_source=='iam.amazonaws.com' for e in rows),
            len({e.source_ip for e in rows if e.source_ip}),len({e.aws_region for e in rows if e.aws_region}),
            sum(e.management_event is False for e in rows)/n]

def tokens(e):
    return ('service='+str(e.event_source),'action='+e.event_name,'management='+str(e.management_event),
            'lecture='+str(e.read_only),'erreur='+str(e.event_status=='failed'))

def event_matrix(events, vocabulary):
    ids={x:i for i,x in enumerate(vocabulary)}
    out=np.zeros((len(events),len(ids)),dtype=np.float32)
    for i,e in enumerate(events):
        for name in tokens(e):
            if name in ids: out[i,ids[name]]=1
    return out

def avgpath(n):
    return 0. if n<=1 else 1. if n==2 else 2*(math.log(n-1)+np.euler_gamma)-2*(n-1)/n

def trees(estimator, anomaly=False):
    exported=[]
    for t in estimator.estimators_:
        a=t.tree_
        if anomaly:
            values=[float(depth-1+avgpath(n)) for depth,n in zip(a.compute_node_depths(),a.n_node_samples)]
        else:
            values=(a.value[:,0,1]/a.value[:,0,:].sum(axis=1)).tolist()
        exported.append([a.children_left.tolist(),a.children_right.tolist(),a.feature.tolist(),
                         a.threshold.tolist(),values])
    return exported

def infer(forest,x,normalization=None):
    x=np.asarray(x,dtype=np.float32)
    total=np.zeros(len(x))
    for tree in forest:
        left,right,feature,threshold,values=map(np.asarray,tree)
        nodes=np.zeros(len(x),dtype=int)
        for _ in range(64):
            idx=np.nonzero(left[nodes]!=-1)[0]
            if not len(idx): break
            pos=nodes[idx]
            nodes[idx]=np.where(x[idx,feature[pos]]<=threshold[pos],left[pos],right[pos])
        else:
            raise ValueError("Arbre invalide")
        total+=values[nodes]
    scores=total/len(forest)
    if normalization: scores=2**(-scores/normalization)
    if not np.isfinite(scores).all(): raise ValueError("Score non fini")
    return scores

def write_json(path,obj):
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    tmp=path.with_suffix('.'+secrets.token_hex(6))
    tmp.write_text(json.dumps(obj,sort_keys=True,ensure_ascii=False,indent=2,allow_nan=False))
    tmp.replace(path)

def stage(model):
    STORE.mkdir(parents=True,exist_ok=True,mode=0o700)
    data=gzip.compress(json.dumps(model,sort_keys=True,allow_nan=False).encode(),mtime=0)
    sha=hashlib.sha256(data).hexdigest()
    path=STORE/(sha+'.json.gz')
    if not path.exists():
        with path.open('xb') as f: f.write(data)
    return sha

@lru_cache(maxsize=2)
def decode(sha,raw):
    if hashlib.sha256(raw).hexdigest()!=sha: raise ValueError('Intégrité')
    model=json.loads(gzip.decompress(raw))
    if model['schema']!=SCHEMA or model['fields']!=FIELDS or not model['iforest'] or not model['rf']:
        raise ValueError('Schéma')
    from app.services.model_guard import validate
    validate(model, len(FIELDS))
    return dict(model,version=sha)

def load(sha):
    if not isinstance(sha,str) or len(sha)!=64 or not all(c in '0123456789abcdef' for c in sha): raise ValueError('Version')
    return decode(sha,(STORE/(sha+'.json.gz')).read_bytes())

def approve(sha):
    load(sha)
    last=active_model().get('version')
    if last==sha: return
    write_json(STORE/'active.json',{'sha256':sha,'previous':last,'mode':'observation'})

def active_model():
    try: return load(json.loads((STORE/'active.json').read_text())['sha256'])
    except FileNotFoundError: return {'error':'Modèle absent'}
    except (ValueError,TypeError,OSError,KeyError,EOFError,OverflowError,IndexError): return {'error':'Artefact non conforme'}

def grouped(events):
    groups=defaultdict(list)
    for e in events: groups[window(e)].append(e)
    return groups

def predict(events,m):
    groups=grouped(events)
    xs=[vector(rows) for rows in groups.values()]
    out=[]
    if 'version' in m:
        an=infer(m['iforest'],xs,m['norm'])
        rf=infer(m['rf'],event_matrix(events,m['vocab']))
        rf_by={e.event_id:float(v) for e,v in zip(events,rf)}
    for i,((actor,start),rows) in enumerate(groups.items()):
        key=digest(actor,start)
        for e in rows:
            allowed='version' in m and not e.is_synthetic
            anomal=float(an[i]) if allowed and e.identity_quality=='stable' else None
            prob=rf_by[e.event_id] if allowed else None
            scope=e.event_source=='s3.amazonaws.com'
            detail={'utc':start.isoformat()+'Z','closed_utc':(start+timedelta(minutes=15)).isoformat()+'Z',
                    'vector':dict(zip(FIELDS,xs[i])),'sha256':digest(xs[i],tokens(e)),
                    'reason':m.get('error') or ('Synthétique' if e.is_synthetic else 'Identité ambiguë' if anomal is None else None),
                    'rf_scope':scope,'source':e.channel,'rule_score':e.risk_score,
                    'rf_threshold':m.get('rf_threshold'),'if_threshold':m.get('threshold')}
            # Scores en observation. Aucune rétroaction automatique sur les règles.
            priority=max([e.risk_score/100,prob if prob is not None and scope else 0,
                          anomal if anomal is not None else 0]) if allowed else None
            out.append((e,key,prob,anomal,priority,detail))
    return out

def persist(db,events,model,signature):
    if not events:return
    for k in range(0,len(events),800):
        ids=[e.id for e in events[k:k+800]]
        db.execute(update(Prediction).where(Prediction.event.in_(ids),Prediction.current.is_(True)).values(current=False))
    items=[dict(event=e.id,window=w,version=model.get('version','unavailable'),rf=rf,
                anomaly=a,priority=p,detail=json.dumps(dict(detail,analysis=signature),ensure_ascii=False))
           for e,w,rf,a,p,detail in predict(events,model)]
    db.execute(insert(Prediction),items)
