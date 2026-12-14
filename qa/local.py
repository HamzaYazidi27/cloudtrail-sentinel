"""Lanceur de laboratoire isolé. Aucune connexion à AWS, aucune donnée injectée dans la base."""
from pathlib import Path
import os,sys,subprocess,socket,threading,time,webbrowser,shutil
from urllib.request import build_opener, ProxyHandler
root=Path(__file__).resolve().parents[1]
os.chdir(root)
os.umask(0o077)
sys.path[:0]=[str(root/'mission/probes'),str(root/'backend')]
import public_data
home=root/'.sentinel-private'
home.mkdir(exist_ok=True,mode=0o700)
cache=home/'public'
cache.mkdir(exist_ok=True,mode=0o700)
port=int(os.environ.get('SENTINEL_PORT','8765'))
url='http://127.0.0.1:'+str(port)
with socket.socket() as s:
    try:s.bind(('127.0.0.1',port))
    except OSError:sys.exit("Port indisponible. Une autre instance est peut-être ouverte. Relancer avec SENTINEL_PORT=8766.")
os.environ.update(DATABASE_URL='sqlite:///'+str(home/'lab.db'),WORKSPACE='lab',SENTINEL_HOME=str(home),
    ENVIRONMENT='development',AUTH_ENABLED='true',AWS_ENABLED='false',AWS_EC2_METADATA_DISABLED='true',
    CORS_ALLOW_ALL='false',CORS_ORIGINS=url,LOG_LEVEL='WARNING',PYTHONDONTWRITEBYTECODE='1')
if not (root/'frontend/dist/index.html').is_file():sys.exit('Interface absente. Exécuter make build.')
def run(*args,quiet=False):
    subprocess.run([sys.executable,*args],check=True,stdout=subprocess.DEVNULL if quiet else None)
print('CloudTrail Sentinel 2 · Laboratoire local\nVérification des quatre sources publiques…',flush=True)
for name,info in public_data.SOURCES.items():
    target=cache/Path(info[0]).name
    if not target.exists() and os.environ.get('SENTINEL_CACHE'):
        src=public_data.checked(name,Path(os.environ['SENTINEL_CACHE']))
        shutil.copyfile(src,target)
    public_data.checked(name,cache,fetch=True)
from app.services.ml import active_model,STORE
if not (STORE/'active.json').exists():
    print('Entraînement local des deux forêts…',flush=True)
    run('backend/study.py','train',quiet=True)
m=active_model()
if 'version' not in m:sys.exit('Modèle non conforme. Restaurer les fichiers vérifiés ou reconstruire le modèle, voir README.')
if not (STORE/(m['version']+'.report.json')).exists():
    print('Évaluation sur le jeu de test…',flush=True)
    run('backend/study.py','evaluate',quiet=True)
run('backend/manage.py','migrate')
print("Au premier démarrage, choisis le mot de passe du compte admin. La saisie est masquée.",flush=True)
run('backend/manage.py','first-admin')
os.environ.pop('SENTINEL_NEW_PASSWORD',None)
def launch():
    opener=build_opener(ProxyHandler({}))
    for _ in range(90):
        try:
            with opener.open(url+'/readyz',timeout=1) as res:
                if res.status==200:
                    webbrowser.open(url)
                    return
        except OSError:time.sleep(.4)
print('Ouvrir '+url+' · Identifiant admin · Ctrl+C pour arrêter.',flush=True)
if os.environ.get('SENTINEL_OPEN','1')!='0':threading.Thread(target=launch,daemon=True).start()
import uvicorn
uvicorn.run('app.main:app',host='127.0.0.1',port=port,access_log=False,log_level='warning')
