"""Vérification indépendante du dossier de preuves livré. Bibliothèque standard uniquement."""
import json, hashlib, tempfile, shutil, xml.etree.ElementTree as ET
from pathlib import Path
import sys

root=Path(__file__).resolve().parents[1]
evidence=root/'evidence/recette'

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def code_hash():
    files=[]
    for folder in ('backend','frontend/src','frontend/public','qa','mission/probes','.github'):
        files.extend(p for p in (root/folder).rglob('*') if p.is_file() and p.suffix in {
            '.py','.ts','.tsx','.css','.yaml','.svg','.ini','.yml','.json','.in','.txt'})
    files.extend(p for p in (root/'frontend').iterdir() if p.is_file() and p.suffix in {'.ts','.js','.json','.html'})
    files.extend(root/k for k in ('Makefile','Demarrer.command','backend/Dockerfile','docker-compose.yml','.dockerignore','.env.example'))
    items=sorted(set((str(p.relative_to(root)),sha(p)) for p in files if not set(p.parts)&{'__pycache__','.pytest_cache','.ruff_cache','node_modules','uploads'}))
    # La distribution Git conserve le workflow inactif. Reconstruire la liste
    # de recette en contrôlant aussi la version du vérificateur de distribution.
    package=root/'evidence/distribution.json'
    if package.exists():
        meta=json.loads(package.read_text())
        check(sha(Path(__file__))==meta['verifier_sha256'],'Vérificateur de distribution modifié')
        items=sorted(('.github/workflows/validation.yml' if n=='.github/validation.yml' else n,
                      meta['release_verifier_sha256'] if n=='qa/verify.py' else h) for n,h in items)
    return hashlib.sha256(json.dumps(items).encode()).hexdigest()

def check(ok,label):
    if not ok:raise ValueError(label)

def validate(folder):
    def read(name):return json.loads((folder/(name+'.json')).read_text())
    manifest=read('manifest')
    check(manifest['code_sha256']==code_hash(),'Sources modifiées')
    for name,h in manifest['files'].items():
        p=folder/name
        check(p.is_file() and not p.is_symlink() and p.parent==folder and sha(p)==h,'Preuve absente ou modifiée '+name)
    for name,h in manifest['dist'].items():
        check(sha(root/name)==h,'Interface modifiée')
    controls={c['id']:c for c in manifest['controls']}
    for k in 'ABCDEFGHIJKL':
        check(controls[k]['state']==('BLOCKED' if k in 'KL' else 'PASS'),k)
        check(all(f in manifest['files'] for f in controls[k]['proof']),k+' référence')
        if k not in 'KL':check(controls[k]['exit']==0 and controls[k]['proof'],k+' exécution')
    for name,minimum in [('backend',155),('frontend',18)]:
        xml=ET.parse(folder/(name+'.xml')).getroot()
        cases=list(xml.iter('testcase'))
        check(len(cases)>=minimum and not any(list(xml.iter(t)) for t in ('failure','error','skipped')),name+' incomplet')
    before=read('avant')
    after=read('apres')
    check(before['pass_1']['analysis_http']==500 and after['pass_1']['analysis_http']==200,'Régression')
    check(after['summary']['aws_events']==0 and after['pass_2']['events_imported']==0,'Provenance')
    test=read('acceptance')
    check(test['status']=='PASS' and not test['mocked_api'] and test['browser_filtered_export']==1,'Parcours')
    check(test['aws_events']==0 and test['aws_enabled'] is False and not manifest['live_claim'],'Attribution AWS')
    check(test['postgres_lease_recovered'] and test['retention_checked'] and test['restart_and_verdict'],'Persistance')
    check(test['restored_events']==20702 and sorted(test['concurrent_imports'])==[0,100],'PostgreSQL')
    a=read('train'); b=read('retrain'); report=read('evaluation')
    check(a['version']==b['version']==report['version']==test['investigation']['model'],'Version')
    check(a['max_abs_error']<1e-10 and test['parity']['rows']==4216 and test['parity']['max_error']<1e-10,'Prédictions manquantes ou incohérentes')
    check(test['second_import']['events_skipped']==4216 and test['parity']['ui_checked'],'Import')
    check(read('reevaluation')==report,'Évaluation différente')
    check(report['input_sha']==read('corpus')['test']['sha256'],'Source de test')
    for section in ('full','management'):
        for m in report[section]['windows'].values():
            tp,tn,fp,fn=[m[k] for k in ('tp','tn','fp','fn')]
            check(min(tp,tn,fp,fn)>=0 and tp+tn+fp+fn==m['n']==report[section]['eligible_windows'],'Matrice')
            check(tp+fn==m['positives'] and tp+fp==m['alerts'],'Effectifs')
            for key,num,den in [('precision',tp,tp+fp),('recall',tp,tp+fn),('f1',2*tp,2*tp+fp+fn)]:
                check((round(num/den,6) if den else None)==m[key],key)
    docker=read('docker')
    check(docker['status']=='PASS' and docker['rf']==4216 and docker['aws_events']==0 and docker['restart'],'Conteneurs')
    check(all(report['full']['windows']['hybrid'][k]==v for k,v in docker['hybrid'].items()),'Comparaison Docker')
    check(read('slices')['events']==44781,'Identifiants uniques')
    clean=read('portable')
    check(clean['status']=='PASS' and clean['links_match'] and clean['run_2']['added']==0,'Lanceur')
    check(not read('npm-audit')['metadata']['vulnerabilities']['total'],'Audit npm')
    deps=read('python-audit')['dependencies']
    check(len(deps)>=60 and all(d.get('vulns')==[] for d in deps),'Audit Python')
    for line in (folder/'protocole.txt').read_text().splitlines()[1:]:
        h,name=line.split('  ',1)
        p=folder/'ml-gele.txt' if name=='backend/app/services/ml.py' else root/name
        check(sha(p)==h,'Gel du protocole '+name)

def falsify():
    tests={'suppression':'tableau.png','modification':'modeles.png','suite vide':'backend.xml','métrique':'evaluation.json','collecte':'acceptance.json','inférence':'acceptance.json'}
    rejected=[]
    for scenario,file in tests.items():
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'preuve'
            shutil.copytree(evidence,f)
            target=f/file
            if scenario=='suppression':target.unlink()
            elif scenario=='modification':target.write_bytes(target.read_bytes()+b'!')
            else:
                if scenario=='suite vide':target.write_text('<testsuites/>')
                else:
                    obj=json.loads(target.read_text())
                    if scenario=='collecte':obj['aws_events']=4216
                    if scenario=='métrique':obj['full']['windows']['rf']['precision']=1.0
                    if scenario=='inférence':obj['parity']['rows']=0
                    target.write_text(json.dumps(obj))
                # Simuler également un recalcul du hash d'un fichier incohérent.
                manifest=json.loads((f/'manifest.json').read_text())
                manifest['files'][file]=sha(target)
                if scenario=='métrique':
                    (f/'reevaluation.json').write_bytes(target.read_bytes())
                    manifest['files']['reevaluation.json']=sha(target)
                (f/'manifest.json').write_text(json.dumps(manifest))
            try:validate(f)
            except (ValueError,FileNotFoundError) as e:rejected.append((scenario,str(e)))
            else:raise RuntimeError('Altération acceptée '+scenario)
    return rejected

if __name__=='__main__':
    validate(evidence)
    if '--self-test' in sys.argv:print(json.dumps(falsify(),ensure_ascii=False,indent=2))
    else:print('Preuves vérifiées. AWS direct et validation métier restent hors du périmètre testé.')
