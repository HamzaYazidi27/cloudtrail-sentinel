"""Recette isolée avec PostgreSQL 16+, Uvicorn et Chromium. Ne cible jamais une base applicative."""
import contextlib,sys,os,subprocess,time,shutil,hashlib,io,secrets,json,statistics,socket,zipfile,tempfile
from pathlib import Path
from datetime import datetime,timezone
from concurrent.futures import ThreadPoolExecutor
import httpx,psycopg,psutil
from playwright.sync_api import sync_playwright

root=Path(__file__).resolve().parents[1]
os.chdir(root)
sys.path.insert(0,str(root/'backend'))
sys.path.insert(0,str(root/'mission'/'probes'))
import public_data
home=Path(os.environ.get('SENTINEL_HOME',root/'.sentinel-private')).resolve()
proof=Path(os.getenv('EVIDENCE','evidence/recette')).resolve()
proof.mkdir(exist_ok=True,parents=True)
python=sys.executable
db_name='sentinel_qa_'+secrets.token_hex(6)
restored=db_name+'_restore'
env=dict(os.environ,DATABASE_URL='postgresql+psycopg:///'+db_name,SENTINEL_HOME=str(home),
         WORKSPACE='lab',AWS_ENABLED='false',AUTH_ENABLED='true',ENVIRONMENT='development',
         PYTHONDONTWRITEBYTECODE='1',LOG_LEVEL='WARNING')
os.environ.update(env)
from app.services.ml import active_model,predict
from study import corpus
cache=home/'public'
secrets_by_role={r:secrets.token_urlsafe(28) for r in ['admin','analyst','reader']}
headers={'X-Sentinel':'1'}
results={'database':'PostgreSQL','utc':datetime.now(timezone.utc).isoformat(),'mocked_api':False,'aws_enabled':False}

def run(*cmd,extra=None):
    subprocess.run(cmd,env={**env,**(extra or {})},check=True,stdout=subprocess.DEVNULL)

def server():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0))
        port=s.getsockname()[1]
    url=f'http://127.0.0.1:{port}'
    proc=subprocess.Popen([python,'-m','uvicorn','app.main:app','--host','127.0.0.1','--port',str(port),'--no-access-log','--log-level','warning'],
                          cwd=root/'backend',env=env,stdout=subprocess.DEVNULL)
    for _ in range(150):
        if proc.poll()!=None:raise RuntimeError('Serveur indisponible')
        try:
            if httpx.get(url+'/livez',trust_env=False).is_success:return proc,url
        except httpx.HTTPError:pass
        time.sleep(.15)
    proc.terminate()
    raise RuntimeError('Délai serveur')

def client(url,role):
    c=httpx.Client(base_url=url+'/api/',headers=headers,timeout=240,trust_env=False)
    r=c.post('auth/login',json=dict(name=role,password=secrets_by_role[role]))
    assert r.status_code==200 and r.json()['role']==role
    return c

def check(res):
    res.raise_for_status()
    return res.json()

def sql(query,name=db_name):
    with psycopg.connect(dbname=name) as con:return con.execute(query).fetchone()

def run_checks(tmp):
    run(python,'backend/manage.py','migrate')
    for role,pwd in secrets_by_role.items():
        run(python,'backend/manage.py','user','--role',role,'--name',role,extra={'SENTINEL_NEW_PASSWORD':pwd})
    data=public_data.read_records('train',cache)
    for r in data:
        for k in ('attack_name','should_sample','count_of_same_events'):r.pop(k,None)
    payload=json.dumps({'Records':data}).encode()
    f=tmp/'journal-public.json'
    f.write_bytes(payload)
    proc,url=server()
    try:
        with sync_playwright() as pw:
            chrome=Path('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')
            browser=pw.chromium.launch(executable_path=str(chrome) if chrome.exists() else None,headless=True)
            results['browser']=browser.version
            page=browser.new_page(viewport={'width':1440,'height':1000},timezone_id='UTC')
            page.set_default_timeout(90000)
            page_errors=[]
            page.on('pageerror',lambda exc:page_errors.append(type(exc).__name__))
            def sign_in(role):
                page.goto(url)
                page.locator('input[name=name]').fill(role)
                page.locator('input[name=password]').fill(secrets_by_role[role])
                page.get_by_role("button",name='Se connecter').click()
                page.get_by_role("heading",name="Activité de sécurité").wait_for()
            sign_in('analyst')
            assert sql('select count(*) from cloudtrail_events')[0]==0
            page.get_by_role('link',name='Sources de données').click()
            page.locator('input[type=file]').set_input_files(str(f))
            start=time.monotonic()
            page.get_by_role('button',name='Importer et analyser').click()
            page.get_by_text('Voir les prédictions').wait_for()
            results['first_import_and_analysis_s']=round(time.monotonic()-start,3)
            page.get_by_text('Voir les prédictions').click()
            page.locator('summary').first.click()
            page.locator('[data-testid=score-detail]').first.wait_for()
            page.wait_for_timeout(350)
            page.screenshot(path=proof/'modeles.png')
            c=client(url,'analyst')
            p=check(c.get('predictions?size=1'))['items'][0]
            assert p['event_id'] in page.locator('[data-testid=score-detail]').first.inner_text()
            assert f"{p['rf']:.4f}" in page.locator('[data-testid=score-detail]').first.inner_text()
            offline,_=corpus('train',cache)
            reference={e.event_id:(rf,a,detail['sha256']) for e,w,rf,a,pri,detail in predict(offline,active_model())}
            with psycopg.connect(dbname=db_name) as conn:
                rows=conn.execute('select e.event_id,p.rf,p.anomaly,p.detail from predictions p join cloudtrail_events e on e.id=p.event where p.current').fetchall()
            assert len(rows)==len(reference)==4216
            maxerr=0
            for eid,rf,a,detail in rows:
                ref=reference[eid]
                assert ref[2]==json.loads(detail)['sha256']
                assert (a is None)==(ref[1] is None)
                maxerr=max(maxerr,abs(rf-ref[0]),abs((a or 0)-(ref[1] or 0)))
            assert maxerr<1e-10
            results['parity']={'rows':len(rows),'max_error':maxerr,'tolerance':1e-10,'ui_checked':True,
              'example':{k:p[k] for k in ('job_id','version','window','sha256','utc','rf','anomaly','action','rule_score')}}
            second=check(c.post('events/import',files={'file':(f.name,payload)}))
            assert second['events_imported']==0 and second['events_skipped']==4216
            again=check(c.post('events/analyze'))
            assert not again['alerts_created'] and not again['events_analysed']
            results['second_import']=second
            summary=check(c.get('dashboard/summary'))
            assert summary['aws_events']==0 and summary['total_events']==4216 and summary['total_alerts']>0
            results['initial_alerts']=summary['total_alerts']
            page.get_by_role('link',name='Vue d’ensemble').click()
            page.get_by_text('Dernières détections',exact=True).wait_for()
            page.wait_for_timeout(1200)
            page.screenshot(path=proof/'tableau.png',full_page=True)
            page.goto(url+'/events')
            page.get_by_placeholder("Événement, identité, IP…").fill(p['event_id'])
            with page.expect_download() as download:
                page.get_by_role('link',name='Export JSON').click()
            filtered=json.loads(download.value.path().read_bytes())
            assert len(filtered)==1 and filtered[0]['event_id']==p['event_id']
            results['browser_filtered_export']=len(filtered)
            page.get_by_role('link',name='Alertes de sécurité').click()
            page.locator('tbody a[href^="/alerts/"]').first.click()
            page.get_by_label('Note',exact=True).fill('Revue du lot public effectuée')
            page.get_by_role('button',name='En investigation',exact=True).click()
            page.get_by_text('Revue du lot public effectuée',exact=False).wait_for()
            alert_path=page.url[len(url):]
            page.get_by_role('button',name='Se déconnecter').click()
            page.locator('input[name=name]').wait_for()
            assert page.request.get(url+'/api/events').status==401
            proc.terminate();proc.wait(20)
            proc,url=server()
            sign_in('analyst')
            page.goto(url+alert_path)
            page.get_by_text('Revue du lot public effectuée',exact=False).wait_for()
            results['restart_and_verdict']=True
            row=sql("""select e.import_job_id,e.event_id,e.event_name,p.window,p.version,p.rf,p.anomaly,
                        a.rule_id,a.alert_ref,v.status
                    from verdicts v join security_alerts a on a.alert_ref=v.ref
                    join cloudtrail_events e on e.id=a.db_event_id
                    join predictions p on p.event=e.id where p.current limit 1""")
            assert row and row[5] is not None
            results['investigation']=dict(zip(['job','id_prefix','action','window','model','rf','if','rule','ref','status'],row))
            results['investigation']['id_prefix']=row[1][:8]
            results['aws_events']=summary['aws_events']
            page.set_viewport_size({'width':390,'height':844})
            page.goto(url+'/models')
            page.locator('summary').first.wait_for()
            results['mobile_overflow_px']=page.evaluate("document.documentElement.scrollWidth-innerWidth")
            assert results['mobile_overflow_px']==0
            assert not page_errors,page_errors
            browser.close()
        r=client(url,'reader')
        assert r.get('events').status_code==200
        for path in ('events/export','alerts/export','audit-logs','settings'):
            assert r.get(path).status_code==403
        assert r.post('events/analyze').status_code==403
        c=client(url,'analyst')
        assert c.post('events/analyze',headers={'Origin':'https://other.invalid'}).status_code==403
        assert c.get('settings').status_code==403
        assert len(c.get('events/export?format=csv').content)>1000
        admin=client(url,'admin')
        assert admin.get('settings').is_success
        assert admin.post('sources/aws/collect').status_code==400
        results['roles']=['admin','analyst','reader']
        data=public_data.read_records('base',cache)
        import gzip
        body=gzip.compress(json.dumps({'Records':data[:100]}).encode())
        def send(_):
            with contextlib.closing(client(url,'analyst')) as cli:
                return check(cli.post('events/import',files={'file':('base.json.gz',body)}))['events_imported']
        with ThreadPoolExecutor(2) as pool: counts=list(pool.map(send,range(2)))
        assert sum(counts)==100,counts
        results['concurrent_imports']=counts
        perf=[]
        for lo,hi in [(100,600),(600,2600),(2600,len(data))]:
            sample=gzip.compress(json.dumps({'Records':data[lo:hi]}).encode())
            now=time.monotonic()
            job=check(c.post('events/import',files={'file':('base.json.gz',sample)}))
            stats=check(c.post('events/analyze'))
            delay=time.monotonic()-now
            perf.append(dict(input=hi-lo,new=job['events_imported'],analyzed=stats['events_analysed'],
                seconds=round(delay,4),input_per_second=round((hi-lo)/delay,1),
                api_rss_end_mib=round(psutil.Process(proc.pid).memory_info().rss/2**20,1)))
        results['performance']=perf
        assert sql('select count(*) from cloudtrail_events')[0]==20702
        total=check(c.get('dashboard/summary'))['total_events']
        assert total==20702
        times=[]
        for _ in range(30):
            t=time.monotonic();check(c.get('events?page_size=25'));times.append((time.monotonic()-t)*1000)
        results['latency_ms']={'n':len(times),'p50':round(statistics.median(times),2),'p95':round(sorted(times)[28],2)}
        results['database_bytes']=sql('select pg_database_size(current_database())')[0]
        run('pg_dump','--no-owner','-Fc','-f',str(tmp/'backup'),db_name)
        run('createdb',restored)
        run('pg_restore','--no-owner','--exit-on-error','-d',restored,str(tmp/'backup'))
        for t in ['cloudtrail_events','predictions','verdicts','security_alerts','import_jobs']:
            q='select count(*) from '+t
            assert sql(q)==sql(q,restored) and sql(q)[0]>0
        results['restored_events']=total
        # File de recette isolée. Aucun SDK ni appel à un compte.
        from app.database import SessionLocal
        from app.worker import claim
        from app.models.db import Work,utcnow
        from datetime import timedelta
        with SessionLocal() as db:
            db.add(Work(key='test:local',kind='test',state='pending'));db.commit()
            first=claim(db,['test:local'])
            assert first
        with SessionLocal() as db:
            assert not claim(db,['test:local'])
            db.get(Work,'test:local').due=utcnow()-timedelta(seconds=1)
            db.commit()
            recovered=claim(db,['test:local'])
            assert recovered and recovered[1]!=first[1]
        results['postgres_lease_recovered']=True
        from manage import retention
        from app.models.db import SecurityAlert
        with SessionLocal() as db:
            target=db.query(SecurityAlert).filter_by(status='new').first()
            assert target
            target.status='resolved'
            target.updated_at=utcnow()-timedelta(days=60)
            db.commit()
            retention(db,30,False);db.refresh(target);assert target.active
            retention(db,30,True);db.refresh(target);assert not target.active and target.evidence=='[]'
        results['retention_checked']=True
    finally:
        if proc.poll() is None:proc.terminate();proc.wait(20)

if __name__=='__main__':
    if not os.getenv('PGHOST'):sys.exit("Définir PGHOST sur le serveur de recette isolé.")
    run('createdb',db_name)
    try:
        with tempfile.TemporaryDirectory(prefix='recette-') as folder:
            run_checks(Path(folder))
    finally:
        from app.database import engine
        engine.dispose()
        for name in (db_name,restored):run('dropdb','--if-exists',name)
    results['status']='PASS'
    (proof/'acceptance.json').write_text(json.dumps(results,indent=2))
    print(json.dumps(results,indent=2))
