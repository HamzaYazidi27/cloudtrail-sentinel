"""Import en flux, reçu par observation et reprise sans double insertion."""
from __future__ import annotations
import gzip, hashlib, hmac, io, json, os, re, time
from collections import Counter
from pathlib import Path
import ijson
from sqlalchemy import insert,select,text
from app.core.config import settings
from app.core.security import validate_filename
from app.models.db import ImportJob,Observation,CloudTrailEvent,utcnow
from app.services.audit import audit
from app.services.identity import actor,digest
from app.services.normalizer.normalizer import normalize_record
from app.services.collector.parser import _unwrap_lookup_event
from app.services.ml import ROOT

def salt():
    ROOT.mkdir(parents=True,exist_ok=True,mode=0o700)
    f=ROOT/'privacy.key'
    if not f.exists():
        try:
            with os.fdopen(os.open(f,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'wb') as out:
                out.write(os.urandom(32))
        except FileExistsError: pass
    raw=f.read_bytes()
    if len(raw)!=32: raise RuntimeError("Clé de pseudonymisation invalide")
    return raw

def pseudonym(key,value):
    return 'id-'+hmac.new(key,str(value).encode(),'sha256').hexdigest()[:14]

def privacy(row,key):
    # Projection autorisée. Les champs libres, jetons et réponses non nécessaires sont écartés.
    obj=lambda x:x if isinstance(x,dict) else {}
    tags=('eventID','eventVersion','eventTime','eventName','eventSource','awsRegion','errorCode',
          'managementEvent','readOnly','eventCategory','eventType')
    ev={k:row[k] for k in tags if k in row}
    u=obj(row.get('userIdentity'))
    person={'type':u['type']} if isinstance(u.get('type'),str) and re.fullmatch(r'[a-zA-Z0-9_-]{1,32}',u['type']) else {}
    for k in ['userName','accountId','principalId','arn','invokedBy']:
        if u.get(k): person[k]=pseudonym(key,u[k])
    attrs=obj(obj(u.get('sessionContext')).get('attributes'))
    if str(attrs.get('mfaAuthenticated')).lower() in ('true','false'):
        person['sessionContext']={'attributes':{'mfaAuthenticated':attrs.get('mfaAuthenticated')}}
    ev['userIdentity']=person
    for k in ['sourceIPAddress','recipientAccountId']:
        if row.get(k): ev[k]=pseudonym(key,row[k])
    if row.get('errorMessage') and not ev.get('errorCode'): ev['errorCode']='Error'
    def policy(p):
        if isinstance(p,str):
            try:p=json.loads(p)
            except ValueError:return {}
        def keep(v):
            if isinstance(v,list):return [keep(x) for x in v]
            if isinstance(v,dict): return {k:keep(x) for k,x in v.items() if k in {
                'Statement','Effect','Action','Resource','Principal','Condition','AWS','Service','Federated'}}
            if isinstance(v,str) and (v in ('*','Allow','Deny') or re.fullmatch(r'[a-z0-9-]+:[a-zA-Z*]+',v)):return v
            return pseudonym(key,v)+(':root' if str(v).endswith(':root') else '')
        return keep(obj(p))
    params=obj(row.get("requestParameters"))
    data={}
    for k in ('userName','roleName','groupName','policyName','policyArn','versionId','policyDocument','assumeRolePolicyDocument','setAsDefault'):
        if k not in params:continue
        v=params[k]
        if k.endswith('Document'): data[k]=policy(v)
        elif k=='policyArn' and str(v).startswith("arn:aws:iam::aws:policy/"): data[k]=str(v)[:250]
        elif k=='setAsDefault':data[k]=v is True
        else: data[k]=pseudonym(key,v)
    ev['requestParameters']=data
    response=obj(row.get('responseElements'))
    ev['responseElements']={}
    if response.get('ConsoleLogin') in ('Success','Failure'):ev['responseElements']['ConsoleLogin']=response['ConsoleLogin']
    if response.get('policy'):
        ev['responseElements']['policy']={'arn':pseudonym(key,obj(response['policy']).get('arn'))}
    if response.get('policyVersion'):
        ev['responseElements']['policyVersion']={'versionId':pseudonym(key,obj(response['policyVersion']).get('versionId'))}
    mfa=obj(row.get('additionalEventData')).get('MFAUsed')
    if mfa in ('Yes','No'):ev['additionalEventData']={'MFAUsed':mfa}
    return ev

class Limited:
    def __init__(self,fp):
        self.fp=fp
        self.available=128*1024*1024
        self.deadline=time.monotonic()+180
    def read(self,n=-1):
        if time.monotonic()>self.deadline:raise ValueError("Délai de lecture dépassé")
        b=self.fp.read(min(n if n>=0 else self.available+1,self.available+1))
        self.available-=len(b)
        if self.available<0:raise ValueError("Taille décompressée excessive")
        return b

def parse(fp,name):
    gz=name.lower().endswith('.gz')
    data=Limited(gzip.GzipFile(fileobj=fp,mode="rb") if gz else fp)
    if name.lower().removesuffix('.gz').endswith(('.jsonl','.txt')):
        buf=b''
        while b:=data.read(65536):
            buf+=b
            lines=buf.split(b'\n')
            buf=lines.pop()
            if len(buf)>2_000_000:raise ValueError('Ligne excessive')
            for line in lines:
                if line.strip():
                    try:yield json.loads(line)
                    except ValueError:yield None
        if buf.strip():
            try:yield json.loads(buf)
            except ValueError:yield None
        return
    # Les objets sont construits individuellement. Aucune expansion ZIP générique.
    events=ijson.parse(data,use_float=True)
    builder=None
    depth=0
    root=None
    array=None
    fixture=False
    for prefix,kind,value in events:
        if prefix in ('synthetic','is_synthetic','scenarioId','scenario_id') and value:
            fixture=True
            if array:raise ValueError('Scénario réservé aux tests')
        if kind in ('start_map','start_array'):
            depth+=1
            if depth>32:raise ValueError('JSON trop profond')
        if prefix=='' and kind=='start_array':array='item'
        elif prefix=='' and kind=='start_map':root=ijson.ObjectBuilder()
        elif prefix in ('Records','Events','records','events') and kind=='start_array':
            if fixture:raise ValueError('Scénario réservé aux tests')
            array=prefix+'.item'
            root=None
        if array and prefix==array and kind not in ('end_map','end_array','map_key'):
            builder=ijson.ObjectBuilder()
            anchor=depth-(1 if kind in ('start_map','start_array') else 0)
        if builder is not None:builder.event(kind,value)
        elif root is not None:root.event(kind,value)
        if kind in ('end_map','end_array'):depth-=1
        if builder is not None and depth==anchor:
            yield builder.value
            builder=None
    if root is not None:yield root.value

def stream(db,rows,channel,actor_name='system',payload_sha=None,source_ref=None):
    if db.bind.dialect.name=='postgresql':
        db.execute(text('SELECT pg_advisory_xact_lock(380021)'))
    job=ImportJob(source_type=channel,file_name=source_ref,status='running')
    db.add(job)
    db.flush()
    key=salt()
    counts=Counter()
    first=last=None
    seen={}
    obs=[]
    batch=[]
    def flush():
        if batch:
            db.execute(insert(CloudTrailEvent),batch)
            batch.clear()
        if obs:
            db.execute(insert(Observation),obs)
            obs.clear()
    from itertools import islice
    rows=iter(rows)
    while block:=list(islice(rows,400)):
        items=[_unwrap_lookup_event(r) if isinstance(r,dict) else {} for r in block]
        def safe_id(k):
            return isinstance(k,str) and bool(re.fullmatch(r'[A-Za-z0-9_.:-]{1,80}',k))
        ids=[r.get('eventID') for r in items if safe_id(r.get('eventID'))]
        known=dict(db.execute(select(CloudTrailEvent.event_id,CloudTrailEvent.fingerprint)
                        .where(CloudTrailEvent.event_id.in_(ids))).all())
        for raw in items:
            if counts.total()>=100000:raise ValueError("Trop d’enregistrements")
            k=raw.get('eventID')
            state='invalid'
            fp=None
            if safe_id(k) and isinstance(raw.get('eventName'),str) and raw['eventName'] and not any(
                not isinstance(raw[field],str) or '\x00' in raw[field]
                for field in ('eventName','eventSource','eventVersion','eventTime','awsRegion','errorCode','eventCategory','eventType')
                if raw.get(field) is not None):
                synthetic=bool(raw.get('synthetic') or raw.get('is_synthetic') or raw.get('scenarioId') or raw.get('scenario_id'))
                for label in ('should_sample','attack_name','count_of_same_events','scenarioId','scenario_id','synthetic'):
                    raw.pop(label,None)
                fp=digest(raw,'fixture') if synthetic else digest(raw)
                if k in seen:state='repeat' if seen[k]==fp else 'conflict'
                elif k in known:state='existing' if known[k]==fp else 'conflict'
                elif len(json.dumps(raw,default=str))<=2_000_000:
                    row=normalize_record(privacy(raw,key),import_job_id=job.id)
                    if row:
                        row.update(actor(raw),fingerprint=fp,channel=channel,is_synthetic=synthetic)
                        if synthetic:row.update(actor_key=digest('fixture',row['actor_key']),session_key=digest('fixture',row['session_key']))
                        batch.append(row)
                        seen[k]=fp
                        state='new'
                        at=row['event_time']
                        first=min(first or at,at)
                        last=max(last or at,at)
            counts[state]+=1
            obs.append(dict(job=job.id,position=counts.total(),event_ref=k if safe_id(k) else None,outcome=state,fingerprint=fp))
        flush()
    if not counts:raise ValueError("Aucun événement")
    job.status='partial' if counts['invalid'] or counts['conflict'] else 'completed'
    job.events_read=counts.total()
    job.events_imported=counts['new']
    job.events_skipped=counts.total()-counts['new']
    job.receipt=json.dumps(dict(counts=counts,sha256=payload_sha,environment='lab' if channel=='public_replay' else 'unknown' if channel=='upload' else 'authorized',
                        integrity='pinned' if channel=='public_replay' else 'unverified',
                        first=first,last=last,adapter='2.1'),default=str)
    job.finished_at=utcnow()
    audit(db,'events.import',actor=actor_name,resource=str(job.id),detail=dict(counts))
    return job

def file_import(db,fp,name,actor_name,channel='upload',source_ref=None):
    validate_filename(name)
    h=hashlib.sha256()
    size=0
    while chunk:=fp.read(65536):
        size+=len(chunk)
        if size>settings.max_upload_mb*1024*1024:raise OverflowError('Fichier trop volumineux')
        h.update(chunk)
    fp.seek(0)
    try:
        return stream(db,parse(fp,name),channel,actor_name,h.hexdigest(),source_ref or ('import-'+h.hexdigest()[:12]))
    except (ValueError,TypeError,RecursionError,EOFError,ijson.JSONError,gzip.BadGzipFile,OverflowError) as ex:
        db.rollback()
        db.add(ImportJob(source_type=channel,status='failed',error_message=type(ex).__name__,finished_at=utcnow()))
        db.commit()
        raise ValueError("Fichier invalide, vide ou hors limites") from None
