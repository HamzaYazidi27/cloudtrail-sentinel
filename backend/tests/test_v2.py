"""Tests des contrats de la version 2. Les deux clients du worker sont des doubles locaux."""
from datetime import timedelta
from types import SimpleNamespace
import io, gzip, json, secrets, os, subprocess, sys, sqlite3
from pathlib import Path
import pytest
from app.database import SessionLocal
from app.models.db import CloudTrailEvent, Observation, Prediction, SecurityAlert, Work, utcnow
from app.core.config import settings
from app.services.identity import actor
from app.services.ingest import file_import
from app.services.analysis_service import run_analysis
from app.services import ml
from app import worker
from app.access import provision
from manage import retention

def record(key='x',**kw):
    return dict(eventID=key,eventTime='2026-04-13T18:02:30+02:00',eventName='ListBuckets',
        eventSource='s3.amazonaws.com',userIdentity={'type':'IAMUser','principalId':'person','accountId':'alpha'},
        **kw)

def test_identification():
    first=record()
    other=record()
    other['userIdentity']['accountId']='beta'
    assert actor(first)['actor_key']!=actor(other)['actor_key']
    for typ in ('Unknown','AssumedRole','IdentityCenterUser','AWSAccount'):
        a={'eventID':'a','userIdentity':{'type':typ,'accountId':'alpha'}}
        assert actor(a)['identity_quality']=='ambiguous'
        assert actor(a)['actor_key']!=actor(dict(a,eventID='b'))['actor_key']

def test_sessions_and_partition():
    e=record()
    u=e['userIdentity']
    u.update(type='AssumedRole',principalId='role:a',accessKeyId='a')
    a=actor(e)
    u.update(principalId='role:b',accessKeyId='b')
    b=actor(e)
    assert a['actor_key']==b['actor_key'] and a['session_key']!=b['session_key']
    u['arn']='arn:aws-cn:sts::alpha:assumed-role/role/b'
    assert actor(e)['actor_key']!=b['actor_key']

def test_real_auth_contract(client,clean_db,monkeypatch):
    monkeypatch.setattr(settings,'auth_enabled',True)
    token=secrets.token_urlsafe(18)
    client.cookies.clear()
    with SessionLocal() as db:provision(db,'reader',token,'reader')
    values={'name':'reader','password':token}
    assert client.get('/api/models').status_code==401
    assert client.post('/api/auth/login',json=values).status_code==403
    hdr={'X-Sentinel':'1'}
    res=client.post('/api/auth/login',headers=hdr,json=values)
    assert res.status_code==200 and 'httponly' in res.headers['set-cookie'].lower()
    assert 'samesite=strict' in res.headers['set-cookie'].lower()
    assert client.get('/api/models').status_code==200
    assert client.get('/api/events/export').status_code==403
    assert client.post('/api/events/analyze',headers=hdr).status_code==403
    with SessionLocal() as db:provision(db,'reader',secrets.token_urlsafe(22),'analyst')
    assert client.get('/api/events').status_code==401
    client.cookies.clear()

def test_gzip_upload_and_idempotence(clean_db,client):
    with SessionLocal() as db:
        secret=secrets.token_hex(20)
        a=record(attack_name='private',requestParameters={'token':secret},userAgent=secret)
        b=record('b',synthetic=True)
        blob=gzip.compress(json.dumps({'Records':[a,a,dict(a,eventName='Other'),b,None]}).encode())
        for i in range(2):
            with __import__('tempfile').SpooledTemporaryFile(mode='w+b') as f:
                f.write(blob);f.seek(0)
                job=file_import(db,f,'input.json.gz','operator')
            assert job.status=='partial' and job.events_imported==[2,0][i]
        assert db.query(Observation).count()==10
        assert db.query(Observation).filter_by(outcome='conflict').count()==2
        ev=db.query(CloudTrailEvent).filter_by(event_id='x').one()
        assert ev.channel=='upload' and ev.event_time.hour==16
        assert secret not in ev.raw_event and 'person' not in ev.raw_event and 'attack_name' not in ev.raw_event
        assert db.query(CloudTrailEvent).filter_by(event_id='b').one().is_synthetic
        assert run_analysis(db).events_analysed==2
        assert db.query(Prediction).filter(Prediction.rf.is_(None)).count()==2
        assert run_analysis(db).events_analysed==0
    assert client.get('/api/dashboard/summary').json()['aws_events']==0
    assert len(client.get('/api/events/export?synthetic=true').json())==1
    assert client.get('/api/events/export?search=absent').json()==[]
    assert client.get('/api/events/export?from=invalid').status_code==422

@pytest.mark.parametrize('name,payload',[('bad.json.gz',b'bad'),('bad.json',b'{"Records":['),('empty.json',b'[]'),('deep.json',b'['*40+b']'*40)])
def test_bad_payload(clean_db,name,payload):
    with SessionLocal() as db:
        with pytest.raises(ValueError):file_import(db,io.BytesIO(payload),name,'pytest')
        assert db.query(CloudTrailEvent).count()==0

def test_json_lines(clean_db):
    with SessionLocal() as db:
        rows=[json.dumps(record()),'not-json',json.dumps(record('x2'))]
        job=file_import(db,io.BytesIO('\n'.join(rows).encode()),'input.jsonl','pytest')
        assert job.events_read==3 and job.events_imported==2 and job.status=='partial'

def live_double(monkeypatch):
    monkeypatch.setattr(settings,'aws_enabled',True)
    monkeypatch.setattr(settings,'workspace','live')
    monkeypatch.setattr(settings,'aws_regions','eu-west-1')
    monkeypatch.setattr(settings,'s3_bucket','')

def test_worker_disabled(clean_db):
    with SessionLocal() as db:
        with pytest.raises(RuntimeError):worker.schedule(db)

def test_worker_restart_pagination(clean_db,monkeypatch):
    live_double(monkeypatch)
    calls=[]
    def lookup(**args):
        calls.append(args)
        return {'Events':[{'CloudTrailEvent':json.dumps(record())}],**({'NextToken':'next'} if len(calls)==1 else {})}
    sdk=SimpleNamespace(lookup_events=lookup)
    with SessionLocal() as db:
        keys=worker.schedule(db)
        assert worker.tick(db,keys,sdk)
    with SessionLocal() as db:
        worker.schedule(db,True)
        assert worker.tick(db,keys,sdk)
        w=db.get(Work,keys[0])
        assert w.last_success and 'watermark' in json.loads(w.cursor)
        assert db.query(CloudTrailEvent).count()==1 and db.query(Observation).count()==2
    assert calls[0]['StartTime']==calls[1]['StartTime'] and calls[1]['NextToken']=='next'
    assert calls[0]['EndTime']==calls[1]['EndTime'] and calls[0]['MaxResults']==50

def test_worker_quarantine(clean_db,monkeypatch):
    live_double(monkeypatch)
    class Throttled(Exception):
        response={'Error':{'Code':'ThrottlingException'}}
    def lookup(**args):raise Throttled('private payload')
    with SessionLocal() as db:
        for i in range(5):
            keys=worker.schedule(db,True)
            assert worker.tick(db,keys,SimpleNamespace(lookup_events=lookup))
            db.expire_all()
            task=db.get(Work,keys[0])
            assert task.attempts==i+1 and task.error=='Throttled' and task.last_success is None
        assert task.state=='quarantine' and not worker.claim(db,keys)

def test_s3_conditional_and_delayed_object(clean_db,monkeypatch):
    live_double(monkeypatch)
    monkeypatch.setattr(settings,'s3_bucket','private')
    monkeypatch.setattr(settings,'s3_prefix','logs')
    objects=[{'Key':'logs/CloudTrail/r/day/b.json.gz','ETag':'b'}, {'Key':'other/not-a-log','ETag':'c'}]
    fetched=[]
    def get(**kwargs):
        v=kwargs['IfMatch']
        fetched.append(v)
        return {'Body':io.BytesIO(gzip.compress(json.dumps({'Records':[record(v)]}).encode()))}
    double=SimpleNamespace(list_objects_v2=lambda **kw:{'Contents':objects},get_object=get)
    with SessionLocal() as db:
        worker.fetch_s3(db,double,{})
        objects.insert(0,{'Key':'logs/CloudTrail/r/day/a.json.gz','ETag':'a'})
        worker.fetch_s3(db,double,{})
        assert fetched==['b','a'] and db.query(CloudTrailEvent).count()==2

def test_retention_explicit(clean_db):
    with SessionLocal() as db:
        for status in ('resolved','new'):
            db.add(SecurityAlert(alert_ref=status,dedup_key=status,rule_id='test',rule_name='test',
             category='test',severity='low',risk_score=1,title='test',detected_at=utcnow(),status=status,
             updated_at=utcnow()-timedelta(days=45),evidence='["restricted"]'))
        db.commit()
        retention(db,30,False)
        assert db.query(SecurityAlert).filter_by(active=True).count()==2
        retention(db,30,True)
        assert db.query(SecurityAlert).filter_by(active=True).one().status=='new'
        assert db.query(SecurityAlert).filter_by(active=False).one().evidence=='[]'

def test_artifact_rollback_and_corruption(monkeypatch,tmp_path):
    from sklearn.ensemble import IsolationForest,RandomForestClassifier
    import numpy as np
    monkeypatch.setattr(ml,'STORE',tmp_path)
    assert 'error' in ml.active_model()
    x=np.arange(180).reshape(20,9)
    iso=IsolationForest(n_estimators=3,random_state=1).fit(x)
    rf=RandomForestClassifier(n_estimators=3,random_state=1).fit(x,[i%2 for i in range(20)])
    m=dict(schema=ml.SCHEMA,fields=ml.FIELDS,rf=ml.trees(rf),iforest=ml.trees(iso,True),
           norm=ml.avgpath(20),vocab=list(ml.FIELDS),threshold=.6,rf_threshold=.5)
    a=ml.stage(m)
    b=ml.stage(dict(m,threshold=.7))
    ml.approve(a);ml.approve(b)
    previous=json.loads((tmp_path/'active.json').read_text())['previous']
    assert previous==a
    ml.approve(previous)
    np.testing.assert_allclose(ml.infer(ml.active_model()['rf'],x),rf.predict_proba(x)[:,1])
    (tmp_path/(a+'.json.gz')).write_bytes(b'damaged')
    assert 'error' in ml.active_model()
    with pytest.raises(ValueError):ml.approve(a)
    ml.approve(b)
    assert ml.active_model()['version']==b

@pytest.mark.parametrize('unversioned',[False,True])
def test_legacy_migration(tmp_path,unversioned):
    path=tmp_path/'legacy.db'
    env=dict(os.environ,ENVIRONMENT='development',AUTH_ENABLED='true',DATABASE_URL='sqlite:///'+str(path),WORKSPACE='lab')
    root=Path(__file__).resolve().parents[1]
    def call(*args,ok=True):
        r=subprocess.run([sys.executable,*args],env=env,cwd=root,capture_output=True)
        assert (r.returncode==0)==ok,r.stderr.decode()[-400:]
    call('-m','alembic','upgrade','0002')
    with sqlite3.connect(path) as con:
        con.execute("insert into audit_logs(timestamp,action,status) values(CURRENT_TIMESTAMP,'kept','success')")
        con.execute("""insert into cloudtrail_events(event_id,event_time,event_name,identity_type,identity_name,
            event_status,risk_level,risk_score,is_synthetic,raw_event,created_at,updated_at)
            values('legacy',CURRENT_TIMESTAMP,'ListBuckets','Unknown','unresolved','success','low',0,0,'{}',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)""")
        if unversioned:con.execute('drop table alembic_version')
    if unversioned:
        call('manage.py','migrate',ok=False)
        env['CONFIRM_BASELINE']='0002'
    call('manage.py','migrate')
    call('manage.py','migrate')
    with sqlite3.connect(path) as con:
        assert con.execute("select count(*) from audit_logs where action='kept'").fetchone()==(1,)
        assert con.execute("select length(actor_key),channel from cloudtrail_events").fetchone()==(64,'legacy')

def test_fixture_envelope_never_looks_like_a_real_upload(clean_db):
    with SessionLocal() as db:
        for blob in [{'synthetic':True,'Records':[record()]},{'Records':[record()],'scenarioId':'qa'}]:
            with pytest.raises(ValueError):
                file_import(db,io.BytesIO(json.dumps(blob).encode()),'test.json','qa')
        assert db.query(CloudTrailEvent).count()==0

def test_trusted_ip_minimization(client,clean_db,monkeypatch):
    monkeypatch.setattr(settings,'auth_enabled',True)
    token=secrets.token_urlsafe(18)
    with SessionLocal() as db:provision(db,'ops',token,'admin')
    headers={'X-Sentinel':'1'}
    assert client.post('/api/auth/login',headers=headers,json={'name':'ops','password':token}).is_success
    body={'settings':{'known_source_ips':['192.0.2.5']}}
    r=client.put('/api/settings',json=body,headers=headers)
    assert r.is_success and '192.0.2.5' not in r.text
    from app.services.ingest import pseudonym,salt
    assert r.json()['settings']['known_source_ips']==[pseudonym(salt(),'192.0.2.5')]
    assert client.put('/api/settings',json={'settings':{'known_source_ips':[]}},headers=headers).is_success
    client.cookies.clear()
