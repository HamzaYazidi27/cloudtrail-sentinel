"""Lecture des scores et preuves, avec un seul espace par base."""
import json
from datetime import datetime, timezone
from fastapi import APIRouter,Depends,HTTPException,Request,Query
from sqlalchemy import func,select
from sqlalchemy.orm import Session
from app.access import authorize
from app.database import get_db
from app.services.ml import STORE,ROOT,active_model,approve
from app.services.ingest import stream
from app.services.analysis_service import run_analysis
from app.services.audit import audit
from app.models.db import Prediction as P, CloudTrailEvent as E, Verdict, Work, Observation, ImportJob
from app.core.config import settings

insights=APIRouter(prefix='/api',dependencies=[Depends(authorize)])

def info(e,p):
    return dict(id=p.id,event=e.id,event_id=e.event_id,job_id=e.import_job_id,
        action=e.event_name,service=e.event_source,account=e.recipient_account_id,
        actor=e.actor_key[:12],session=e.session_key[:12],identity=e.identity_name,
        time=e.event_time.isoformat()+'Z',scored=p.created.isoformat()+'Z',
        version=p.version,window=p.window,rf=p.rf,anomaly=p.anomaly,priority=p.priority,
        **json.loads(p.detail))

@insights.get('/predictions')
def predictions(page:int=Query(1,ge=1),size:int=Query(25,ge=1,le=100),
                event_id:str|None=None,search:str='',history:bool=False,db:Session=Depends(get_db)):
    q=db.query(E,P).join(P,P.event==E.id)
    if not history or not event_id:q=q.filter(P.current.is_(True))
    if event_id:q=q.filter(E.event_id==event_id)
    if search:q=q.filter(E.event_name.ilike('%'+search+'%') | E.event_id.ilike('%'+search+'%') | E.identity_name.ilike('%'+search+'%'))
    order=(P.id.desc(),) if event_id else (P.priority.desc().nullslast(),P.id.desc())
    return dict(total=q.count(),items=[info(e,p) for e,p in q.order_by(*order).offset((page-1)*size).limit(size)])

@insights.get('/models')
def models(db:Session=Depends(get_db)):
    m=active_model()
    sha=m.get('version')
    def read(key):
        f=STORE/(str(sha)+'.'+key+'.json')
        if not f.is_file():return {}
        try:r=json.loads(f.read_text())
        except (ValueError,OSError):return {}
        return r if isinstance(r,dict) and r.get('version')==sha else {}
    current=db.query(P).filter(P.current.is_(True))
    evaluated=current.filter(P.version==sha) if sha else current.filter(False)
    report=read("report")
    for part in ('full','management'):
        for v in report.get(part,{}).get('windows',{}).values():v.pop('curve',None)
    windows=evaluated.with_entities(P.window).filter(P.anomaly.isnot(None)).distinct().count()
    flagged=evaluated.with_entities(P.window).filter(P.anomaly>float(m.get('threshold',1))).distinct().count()
    return dict(version=sha,error=m.get("error"),mode="observation" if sha else "dégradé",
        total=db.query(E).count(),rf=evaluated.filter(P.rf.isnot(None)).count(),windows=windows,
        flagged=flagged,abstentions=evaluated.filter(P.anomaly.is_(None)).count(),
        last=db.scalar(select(func.max(P.created))),card=read('card'),report=report,
        channels=dict(db.query(E.channel,func.count(E.id)).group_by(E.channel).all()),
        pending=db.query(E).filter(E.analysis_version.is_(None)).count(),
        start=db.scalar(select(func.min(E.event_time))),end=db.scalar(select(func.max(E.event_time))),
        tasks=[dict(key=j.key,state=j.state,error=j.error,attempts=j.attempts,last=j.last_success,due=j.due) for j in db.query(Work).all()])

@insights.get('/verdicts/{ref}')
def verdicts(ref:str,db:Session=Depends(get_db)):
    return [dict(status=r.status,note=r.note,actor=r.actor,at=r.at.isoformat()+'Z') for r in db.query(Verdict).filter_by(ref=ref).order_by(Verdict.id.desc())]

@insights.get('/lots/{job}')
def lot(job:int,db:Session=Depends(get_db)):
    j=db.get(ImportJob,job)
    if not j:raise HTTPException(404,"Lot introuvable")
    bad=db.query(Observation).filter(Observation.job==job,Observation.outcome.in_(['invalid','conflict'])).order_by(Observation.position).limit(100)
    return dict(receipt=json.loads(j.receipt or '{}'),status=j.status,issues=[dict(line=r.position,cause=r.outcome) for r in bad])

@insights.post('/sources/public')
def public(request:Request,db:Session=Depends(get_db)):
    if settings.workspace!='lab':raise HTTPException(403,'Réservé au laboratoire')
    from app.public import replay
    try:j=replay(db,'train',request.state.actor)
    except (ValueError,FileNotFoundError):raise HTTPException(409,'Corpus absent ou non vérifié. Exécuter make data-verify.') from None
    stats=run_analysis(db,actor=request.state.actor)
    return dict(job=j.id,added=j.events_imported,analysed=stats.events_analysed,alerts=stats.alerts_created)

@insights.post('/ops/activate/{version}')
def activate(version:str,request:Request,db:Session=Depends(get_db)):
    try:approve(version)
    except (ValueError,OSError,KeyError,TypeError,EOFError):raise HTTPException(400,"Modèle non disponible ou non conforme") from None
    audit(db,'model.activate',actor=request.state.actor,resource=version)
    return {'version':version,'mode':'observation'}

@insights.post('/jobs/{key}/retry')
def retry(key:str,request:Request,db:Session=Depends(get_db)):
    job=db.get(Work,key)
    if not job or job.state!='quarantine':raise HTTPException(409,'Aucune tâche récupérable')
    job.state='pending'
    job.attempts=0
    job.due=datetime.now(timezone.utc).replace(tzinfo=None)
    audit(db,'job.retry',actor=request.state.actor,resource=key)
    return {'state':job.state}
