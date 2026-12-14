"""Test de l'installation indépendante dans une copie éphémère. Aucun accès à la base initiale."""
import os, sys, tempfile, pathlib, shutil, secrets, socket, time, json, subprocess, signal
from datetime import datetime, timezone
import httpx
root=pathlib.Path(__file__).resolve().parents[1]
cache=pathlib.Path(os.environ.get('SENTINEL_HOME',root/'.sentinel-private')).resolve()/'public'
proof=pathlib.Path(os.environ.get('EVIDENCE',root/'evidence/recette'))
proof.mkdir(parents=True,exist_ok=True)
with tempfile.TemporaryDirectory(prefix='sentinel-test-') as d:
    copy=pathlib.Path(d)/'Sentinel test'
    shutil.copytree(root,copy,ignore=shutil.ignore_patterns('.git','.venv','.env','node_modules','__pycache__',
        '*.key','.pytest_cache','.sentinel-private','evidence','*.db*','.ruff_cache','.coverage'))
    with socket.socket() as s:
        s.bind(('127.0.0.1',0))
        port=s.getsockname()[1]
    pwd=secrets.token_urlsafe(22)
    env=dict(os.environ,SENTINEL_OPEN='0',SENTINEL_PORT=str(port),SENTINEL_NEW_PASSWORD=pwd,
             SENTINEL_CACHE=str(cache),SENTINEL_PY='')
    env.pop('VIRTUAL_ENV',None)
    state={'utc':datetime.now(timezone.utc).isoformat(),'with_spaces':True}
    for step in range(2):
        p=subprocess.Popen(['/bin/bash','./Demarrer.command'],cwd=copy,env=env)
        try:
            with httpx.Client(base_url='http://127.0.0.1:'+str(port),timeout=90,trust_env=False,headers={'X-Sentinel':'1'}) as c:
                for _ in range(1000):
                    if p.poll() is not None:sys.exit('Échec du lanceur')
                    try:
                        r=c.get('/readyz')
                        if r.status_code==200:break
                    except httpx.HTTPError:pass
                    time.sleep(.3)
                else:raise RuntimeError('Délai de démarrage dépassé')
                assert r.json()['inference']=='observation'
                assert c.get('/').status_code==200
                assert c.get('/api/events').status_code==401
                assert c.post('/api/auth/login',json={'name':'admin','password':pwd}).status_code==200
                assert c.get('/api/models').json()['total']==4216*step
                data=c.post('/api/sources/public').raise_for_status().json()
                state['run_'+str(step+1)]=data
                assert data['added']==4216*(1-step)
                m=c.get('/api/models').json()
                assert m['rf']==4216 and m['report']['full']['eligible_windows']==504
                state['version']=m['version']
                assert c.get('/api/dashboard/summary').json()['aws_events']==0
                # Égalité des deux listes et des indicateurs sur SQLite.
                dash=c.get('/api/dashboard/summary').json()
                assert c.get('/api/events?sensitive=true').json()['total']==dash['sensitive_events']
                assert c.get('/api/alerts?severity=critical').json()['total']==dash['critical_alerts']
                state['links_match']=True
        finally:
            if p.poll() is None:p.send_signal(signal.SIGINT)
            p.wait(30)
        env.pop('SENTINEL_NEW_PASSWORD',None)
    state['status']='PASS'
(proof/'portable.json').write_text(json.dumps(state,indent=2))
print(json.dumps(state))
