"""Exercice isolé sur des volumes dédiés et un port aléatoire de la boucle locale."""
import json, os, secrets, socket, subprocess
from pathlib import Path
from datetime import datetime,timezone
import httpx

root=Path(__file__).resolve().parents[1]
os.chdir(root)
with socket.socket() as s:
    s.bind(('127.0.0.1',0))
    port=str(s.getsockname()[1])
name='sentinelqa'+secrets.token_hex(6)
env=dict(os.environ,PG_SECRET=secrets.token_hex(24),SENTINEL_PORT=port,SENTINEL_NEW_PASSWORD=secrets.token_urlsafe(32))
cache=Path(os.environ.get('SENTINEL_HOME',root/'.sentinel-private')).resolve()/'public'
assert cache.is_dir()
def compose(*args):
    return subprocess.run(['docker','compose','-p',name,*args],env=env,check=True,stdout=subprocess.PIPE,text=True).stdout
def api(*args):
    return compose('run','--rm','--no-deps',*args)
try:
    compose('up','-d','--wait','db')
    api('api','python','manage.py','migrate')
    api('-e','SENTINEL_NEW_PASSWORD','api','python','manage.py','first-admin')
    api('-v',str(cache)+':/inputs:ro','api','python','-c',
         "import shutil;shutil.copytree('/inputs','/state/public',dirs_exist_ok=True)")
    model=json.loads(api('api','python','study.py','train'))
    report=json.loads(api('api','python','study.py','evaluate'))
    assert model['version']==report['version']
    compose('up','-d','--wait','api')
    with httpx.Client(base_url='http://127.0.0.1:'+port,headers={'X-Sentinel':'1'},trust_env=False,timeout=220) as c:
        assert c.get('/').status_code==200
        assert c.get('/api/events').status_code==401
        assert c.post('/api/auth/login',json={'name':'admin','password':env['SENTINEL_NEW_PASSWORD']}).status_code==200
        assert c.get('/api/models').json()['total']==0
        one=c.post('/api/sources/public').raise_for_status().json()
        again=c.post('/api/sources/public').raise_for_status().json()
        assert one['added']==4216 and again['added']==0
        result=c.get('/api/models').json()
        assert result['rf']==4216 and result['version']==model['version']
        assert c.get('/api/dashboard/summary').json()['aws_events']==0
        compose('restart','api')
        compose('up','-d','--wait','api')
        assert c.get('/api/models').json()['total']==4216
    assert 'désactivée' in api('api','python','-m','app.worker')
    evidence=dict(utc=datetime.now(timezone.utc).isoformat(),status='PASS',services=['db','api'],worker='disabled',
      hybrid={k:report['full']['windows']['hybrid'][k] for k in ['n','tp','fp','fn','tn']},
      export_delta=model['max_abs_error'],version=model['version'],rf=result['rf'],first=one,again=again,restart=True,aws_events=0,
      image=compose('images','-q','api').strip(),db_image=compose('images','-q','db').strip())
finally:
    compose('down','-v','--timeout','15')
out=Path(os.getenv('EVIDENCE','evidence/recette'))
out.mkdir(exist_ok=True,parents=True)
(out/'docker.json').write_text(json.dumps(evidence,indent=2))
print(json.dumps(evidence))
