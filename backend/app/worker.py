"""Une tâche durable par région et par source, à rejouer en lecture seule."""
from datetime import timedelta,timezone
import json,time,secrets,random,tempfile
from sqlalchemy import select,update,or_
from app.core.config import settings
from app.database import SessionLocal,init_db
from app.models.db import Work,ImportJob,utcnow
from app.services.identity import digest
from app.services.ingest import stream,file_import
from app.services.analysis_service import run_analysis

def allowed():
    if not settings.aws_enabled or settings.workspace!='live':
        raise RuntimeError("Lecture désactivée")
    regions=[s.strip() for s in (settings.aws_regions or settings.aws_region).split(',') if s.strip()]
    if not regions:raise ValueError('Région requise')
    if settings.s3_bucket and not settings.s3_prefix.strip('/'):raise ValueError('Préfixe S3 requis')
    return sorted(set(regions))

def schedule(db,now=False):
    regions=allowed()
    if db.bind.dialect.name=='postgresql':
        from sqlalchemy import text
        db.execute(text('SELECT pg_advisory_xact_lock(380022)'))
    keys=['lookup:'+region for region in regions]
    if settings.s3_bucket:keys+=['s3:'+settings.aws_region]
    for k in keys:
        task=db.get(Work,k)
        if task is None:db.add(Work(key=k,kind=k.split(':')[0],state='pending'))
        elif now and task.state=='pending':task.due=utcnow()
    db.commit()
    return keys

def lookup_page(client,cur):
    if not cur.get('end'):
        end=utcnow()
        since=cur.get('watermark')
        start=__import__('datetime').datetime.fromisoformat(since)-timedelta(minutes=15) if since else end-timedelta(hours=1)
        if start < end-timedelta(days=89,hours=23):raise ValueError('Couverture de 90 jours dépassée')
        cur.update(start=start.isoformat(),end=end.isoformat())
    args={'MaxResults':50}
    for k in ('start','end'):
        args[k.title()+'Time']=__import__('datetime').datetime.fromisoformat(cur[k]).replace(tzinfo=timezone.utc)
    if cur.get('token'):args['NextToken']=cur['token']
    res=client.lookup_events(**args)
    token=res.get('NextToken')
    nxt=dict(cur,token=token) if token else {'watermark':cur['end']}
    return res.get('Events',[]),nxt,bool(token)

def fetch_s3(db,client,cur):
    bucket=settings.s3_bucket
    prefix=settings.s3_prefix.rstrip('/')+'/'
    args=dict(Bucket=bucket,Prefix=prefix,MaxKeys=50)
    if cur.get('token'):args['ContinuationToken']=cur['token']
    res=client.list_objects_v2(**args)
    for obj in res.get('Contents',[]):
        k=obj['Key']
        if not k.startswith(prefix) or '/CloudTrail/' not in '/'+k or not k.endswith('.json.gz'): continue
        ref=digest(bucket,k,obj.get('ETag'),obj.get('LastModified'))
        if db.query(ImportJob).filter_by(source_type='s3_read',file_name=ref,status='completed').first():continue
        if obj.get('Size',0)>settings.max_upload_mb*1024**2:raise ValueError('Objet excessif')
        data=client.get_object(Bucket=bucket,Key=k,IfMatch=obj['ETag'])
        body=data['Body']
        try:
            with tempfile.SpooledTemporaryFile(max_size=2**20) as f:
                while b:=body.read(65536):
                    if f.tell()+len(b)>settings.max_upload_mb*1024**2: raise ValueError("Objet excessif")
                    f.write(b)
                f.seek(0)
                j=file_import(db,f,'trail.json.gz','worker','s3_read',ref)
                if j.status!='completed':raise ValueError("Import partiel")
        finally:body.close()
    token=res.get('NextContinuationToken')
    return {'token':token} if token else {},bool(token)

def claim(db,keys):
    now=utcnow()
    task=db.scalar(select(Work).where(Work.key.in_(keys),Work.state.in_(['pending','running']),Work.due<=now)
        .order_by(Work.due).with_for_update(skip_locked=True).limit(1))
    if not task:return None
    key=task.key
    lease=secrets.token_hex(12)
    changed=db.execute(update(Work).where(Work.key==key,Work.due<=now).values(
        lease=lease,state='running',due=now+timedelta(minutes=15))).rowcount
    db.commit()
    return (key,lease) if changed else None

def tick(db,keys,client=None):
    if not settings.aws_enabled or settings.workspace!='live': raise RuntimeError('AWS désactivé')
    entry=claim(db,keys)
    if not entry:return False
    key,lease=entry
    task=db.get(Work,key)
    cur=json.loads(task.cursor or '{}')
    start=time.monotonic()
    try:
        region=key.split(':')[1]
        if not client:
            import boto3
            from botocore.config import Config
            session=boto3.Session(profile_name=settings.aws_profile or None)
            client=session.client('cloudtrail' if task.kind=='lookup' else 's3',region_name=region,
                config=Config(connect_timeout=10,read_timeout=30,retries={'total_max_attempts':1}))
        if task.kind=='lookup':
            rows,nxt,more=lookup_page(client,cur)
            if any(not isinstance(row.get('CloudTrailEvent'),(dict,str)) for row in rows):
                raise ValueError("Événement AWS incomplet")
            if rows:
                j=stream(db,rows,'lookup_events','worker',source_ref=region)
                receipt=json.loads(j.receipt)
                receipt.update(start=cur['start'],end=cur['end'],more=more)
                j.receipt=json.dumps(receipt)
                db.commit()
                if j.status!='completed':raise ValueError('Lot incomplet')
            time.sleep(max(0,.55-(time.monotonic()-start)))
        else:
            nxt,more=fetch_s3(db,client,cur)
        run_analysis(db,actor='worker')
        patch=dict(state='pending',attempts=0,cursor=json.dumps(nxt),error=None,
                   due=utcnow()+timedelta(seconds=1 if more else settings.collect_interval))
        if not more:patch['last_success']=utcnow()
    except Exception as exc:
        db.rollback()
        attempts=db.get(Work,key).attempts+1
        code=getattr(exc,'response',{}).get('Error',{}).get('Code')
        if code in ('InvalidNextTokenException','InvalidToken'):cur.pop('token',None)
        patch=dict(attempts=attempts,state='quarantine' if attempts>=5 else 'pending',
                   error=type(exc).__name__,cursor=json.dumps(cur),
                   due=utcnow()+timedelta(seconds=2**attempts+random.random()))
    changed=db.execute(update(Work).where(Work.key==key,Work.lease==lease).values(**patch,lease=None)).rowcount
    db.commit()
    if not changed:raise RuntimeError("Bail perdu")
    return True

def main():
    init_db()
    if not settings.aws_enabled:
        print('Collecte désactivée')
        return
    with SessionLocal() as db:keys=schedule(db)
    while True:
        with SessionLocal() as db:
            busy=tick(db,keys)
        if not busy:time.sleep(3)

if __name__=='__main__':main()
