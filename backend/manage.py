"""Commandes d'exploitation locales."""
import argparse,sys,os,json,getpass,shutil
from datetime import timedelta
from pathlib import Path
from sqlalchemy import inspect,select,func,delete,text
from alembic.config import Config
from alembic import command
from app.core.config import settings,BACKEND_DIR
from app.database import engine,SessionLocal,init_db
from app.models.db import Operator,SecurityAlert,CloudTrailEvent,Prediction,Verdict,Work,utcnow,ImportJob,Observation,IamIdentity,CorrelationGroup
from app.access import provision
from app.services.analysis_service import run_analysis
from app.services.ml import active_model,approve,STORE
from app.services.audit import audit

def migrate():
    cfg=Config(str(BACKEND_DIR/'alembic.ini'))
    cfg.set_main_option("script_location",str(BACKEND_DIR/'alembic'))
    tables=set(inspect(engine).get_table_names())
    if tables and 'alembic_version' not in tables:
        from app.models.db import Base
        new={'observations','operators','sessions','predictions','work_queue','verdicts'}
        changes={'iam_identities':{'actor_key'},'security_alerts':{'active'},'cloudtrail_events':{'actor_key','session_key','identity_quality','channel','fingerprint','analysis_version'},'import_jobs':{'receipt'}}
        if tables!=set(Base.metadata.tables)-new:raise ValueError('Base non versionnée inconnue, migration refusée')
        for name in tables:
            expected=set(Base.metadata.tables[name].columns.keys())-changes.get(name,set())
            if {c['name'] for c in inspect(engine).get_columns(name)}!=expected:
                raise ValueError('Schéma inconnu, migration refusée')
        if os.getenv('CONFIRM_BASELINE')!='0002':
            raise ValueError('Ancienne base détectée. Sauvegarder et vérifier les contraintes, puis confirmer avec CONFIRM_BASELINE=0002.')
        command.stamp(cfg,'0002')
    command.upgrade(cfg,'head')
    init_db()

def retention(db,days,confirm):
    if days<1:raise ValueError("Au moins un jour")
    cutoff=utcnow()-timedelta(days=days)
    rows=db.query(SecurityAlert).filter(SecurityAlert.updated_at<cutoff,SecurityAlert.status.in_(['resolved','false_positive']))
    print(json.dumps({'eligible_closed_alerts':rows.count(),'confirmed':confirm}))
    if confirm:
        # Conservation de la trace d'audit, retrait des détails résolus sur décision explicite.
        rows.update(dict(active=False,evidence='[]',description=None,justification=None,extra='{}',score_breakdown='[]'),synchronize_session=False)
        db.execute(delete(Verdict).where(Verdict.at<cutoff,Verdict.ref.in_(select(SecurityAlert.alert_ref).where(SecurityAlert.active.is_(False)))))
        db.execute(delete(Prediction).where(Prediction.current.is_(False),Prediction.created<cutoff))
        audit(db,'retention',detail={'days':days})

def main():
    p=argparse.ArgumentParser()
    p.add_argument('action',choices=['migrate','user','first-admin','analyze','replay','retention','rollback','aws-check'])
    p.add_argument('--role',choices=['admin','reader','analyst'],default='admin')
    p.add_argument('--name',default='admin')
    p.add_argument('--lot',choices=['base','train','test'],default='train')
    p.add_argument('--confirm',action='store_true')
    args=p.parse_args()
    if args.action=='migrate':
        migrate()
        return
    init_db()
    with SessionLocal() as db:
        if args.action in ('first-admin','user'):
            if args.action=='first-admin' and db.query(Operator).filter_by(role='admin',enabled=True).count():return
            if db.get(Operator,args.name) and not args.confirm:sys.exit('Compte existant. --confirm requis pour réinitialiser.')
            password=os.environ.pop('SENTINEL_NEW_PASSWORD',None)
            if not password:
                print('Création du compte',args.name)
                password=getpass.getpass('Mot de passe (14 caractères minimum) : ')
                if password!=getpass.getpass('Confirmer : '):sys.exit('Saisies différentes')
            provision(db,args.name,password,args.role)
        elif args.action=='retention':
            from app.services.detection.runtime_settings import load_settings
            retention(db,int(load_settings(db).get('alert_retention_days')),args.confirm)
        elif args.action=='rollback':
            old=json.loads((STORE/'active.json').read_text()).get('previous')
            if not old:sys.exit('Aucune version précédente')
            approve(old)
            audit(db,'model.rollback',resource=old)
        elif args.action=='aws-check':
            from app.worker import allowed,lookup_page
            import boto3
            if not args.confirm:sys.exit('Confirmation de lecture requise')
            region=allowed()[0]
            if db.query(Work).filter_by(state='running').count():sys.exit('Mettre le worker en pause')
            client=boto3.Session(profile_name=settings.aws_profile or None).client('cloudtrail',region_name=region)
            rows,_,more=lookup_page(client,{})
            from app.services.ingest import stream
            report={'region':region,'pages':1,'more':more,'utc':utcnow().isoformat()+'Z','rows':len(rows),'connectivity':True}
            if rows:
                j=stream(db,rows,'lookup_events',source_ref=region)
                run_analysis(db)
                again=stream(db,rows,'lookup_events',source_ref=region)
                report.update(added=j.events_imported,second_added=again.events_imported,partial=j.status!='completed')
            print(json.dumps(report))
            if not rows or report['second_added'] or report['partial']:sys.exit(2)
        else:
            if args.action=='replay':
                from app.public import replay
                j=replay(db,args.lot)
                print(j.receipt)
            print(run_analysis(db))

if __name__=='__main__':main()
