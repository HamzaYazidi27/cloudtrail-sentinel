"""Sessions opaques révocables. Un déploiement par périmètre de données."""
import hashlib
import secrets
from datetime import timedelta
from fastapi import APIRouter,Depends,HTTPException,Request,Response
from pydantic import BaseModel,Field
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from sqlalchemy.orm import Session
from app.database import get_db
from app.models.db import Login,Operator,AuditLog,utcnow
from app.core.config import settings
from app.services.audit import audit

auth=APIRouter(prefix='/api/auth')
hasher=PasswordHasher()
dummy=hasher.hash(secrets.token_urlsafe(32))
COOKIE='sentinel_session'

def fingerprint(token):
    return hashlib.sha256(token.encode()).hexdigest()

def provision(db,name,password,role):
    if role not in ['admin','analyst','reader'] or not 14<=len(password)<=256 or not 1<=len(name)<=80:
        raise ValueError("Compte, rôle ou mot de passe invalide (14 caractères minimum)")
    db.query(Login).filter_by(name=name).delete()
    db.merge(Operator(name=name,password_hash=hasher.hash(password),role=role,enabled=True))
    audit(db,'operator.provision',resource=name,detail={'role':role})

def check_origin(request):
    if request.method not in ('GET','HEAD','OPTIONS'):
        origin=request.headers.get("origin")
        allowed=settings.cors_origin_list+[str(request.base_url).rstrip('/')]
        if request.headers.get("x-sentinel")!='1' or (origin and origin not in allowed):
            raise HTTPException(403,'Origine ou en-tête de protection invalide')

def operator(request:Request,db:Session=Depends(get_db)):
    if settings.environment=='test' and not settings.auth_enabled:
        request.state.actor='test'
        return {'name':'test','role':'admin','workspace':settings.workspace}
    check_origin(request)
    session=db.get(Login,fingerprint(request.cookies.get(COOKIE,'')))
    if not session or session.expires<=utcnow():raise HTTPException(401,'Connexion requise')
    user=db.get(Operator,session.name)
    if not user or not user.enabled:raise HTTPException(401,'Session expirée')
    request.state.actor=user.name
    return {'name':user.name,'role':user.role,'workspace':settings.workspace}

def authorize(request:Request,user=Depends(operator)):
    path=request.url.path
    role=user['role']
    write=request.method not in ('GET','HEAD','OPTIONS')
    if role!='admin' and (path.startswith(('/api/audit-logs','/api/settings','/api/jobs','/api/sources/aws','/api/ops')) or
        (write and not (path.startswith('/api/alerts/') and path.endswith('/status') or path in ('/api/events/import','/api/events/analyze','/api/sources/public')))):
        raise HTTPException(403,'Administration requise')
    if role=='reader' and (write or path.endswith('/export')):
        raise HTTPException(403,'Accès en lecture seule')
    return user

class Credentials(BaseModel):
    name:str=Field(min_length=1,max_length=80)
    password:str=Field(min_length=1,max_length=256)

@auth.post('/login')
def login(body:Credentials,request:Request,response:Response,db:Session=Depends(get_db)):
    check_origin(request)
    key=fingerprint(body.name)
    if db.query(AuditLog).filter(AuditLog.action=='login.failed',AuditLog.resource==key,AuditLog.timestamp>=utcnow()-timedelta(minutes=5)).count()>=8:
        raise HTTPException(429,'Réessayez dans cinq minutes')
    user=db.get(Operator,body.name)
    try:valid=hasher.verify(user.password_hash if user else dummy,body.password)
    except VerificationError:valid=False
    if not valid or not user or not user.enabled:
        audit(db,'login.failed',resource=key,status='denied')
        raise HTTPException(401,'Identifiants incorrects')
    token=secrets.token_urlsafe(40)
    db.query(Login).filter(Login.expires<=utcnow()).delete()
    db.add(Login(name=user.name,fingerprint=fingerprint(token),expires=utcnow()+timedelta(hours=8)))
    audit(db,'login',actor=user.name)
    response.set_cookie(COOKIE,token,max_age=28800,httponly=True,samesite='strict',secure=settings.environment=='production')
    return {'name':user.name,'role':user.role,'workspace':settings.workspace}

@auth.get('/me')
def me(user=Depends(operator)):return user

@auth.post('/logout')
def logout(request:Request,response:Response,user=Depends(operator),db:Session=Depends(get_db)):
    db.query(Login).filter_by(fingerprint=fingerprint(request.cookies.get(COOKIE,''))).delete()
    audit(db,'logout',actor=user['name'])
    response.delete_cookie(COOKIE)
    return {'ok':True}
