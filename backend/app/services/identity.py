"""Clés de corrélation. Une base physique correspond à un seul périmètre."""
import hashlib
import json

def digest(*parts):
    return hashlib.sha256(json.dumps(parts,sort_keys=True,default=str,ensure_ascii=False).encode()).hexdigest()

def actor(record):
    def obj(v): return v if isinstance(v,dict) else {}
    u=obj(record.get('userIdentity'))
    typ=u.get('type') if isinstance(u.get('type'),str) else 'Unknown'
    ctx=obj(u.get('sessionContext'))
    issuer=obj(ctx.get('sessionIssuer'))
    account=u.get('accountId') or issuer.get('accountId')
    arn=u.get('arn') or ''
    partition=arn.split(':')[1] if isinstance(arn,str) and arn.startswith('arn:') else 'aws'
    rid=record.get('recipientAccountId') or account
    stable=u.get('principalId') or arn
    session=None
    if typ=='AssumedRole':
        stable=issuer.get('principalId') or issuer.get('arn') or (str(stable).partition(':')[0] if stable else None)
        session=[u.get('principalId'),arn,obj(ctx.get('attributes')).get('creationDate'),u.get('accessKeyId')]
    elif typ=='IdentityCenterUser':
        on=obj(u.get('onBehalfOf'))
        stable=[on.get('identityStoreArn'),on.get('userId')]
        if not all(stable): stable=None
        session=u.get('credentialId')
    elif typ=='AWSService':
        stable=u.get('invokedBy') or stable
    elif typ=='Root':
        stable=account
    elif typ=='AWSAccount' and not stable:
        stable=None
    quality='stable' if stable and (account or rid) and typ!='Unknown' else 'ambiguous'
    if quality=='ambiguous': stable=['isolated', record.get('eventID')]
    key=digest(partition,account,rid,typ,stable)
    return {'actor_key':key, 'session_key':digest(key,session) if session else key,
            'identity_quality':quality}

def session_of(event):
    return event.session_key or event.actor_key or digest(event.identity_account_id,event.identity_arn or event.event_id)
