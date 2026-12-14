"""Identités sans ARN inventé, reçus, projections ML et comptes locaux."""
from alembic import op
import sqlalchemy as sa
import json
from app.models.db import Base
from app.services.identity import actor,digest

revision='0003'
down_revision='0002'
branch_labels=None
depends_on=None

def upgrade():
    conn=op.get_bind()
    for name in ('actor_key','session_key','identity_quality','channel','fingerprint','analysis_version'):
        op.add_column('cloudtrail_events',sa.Column(name,sa.String(24 if name in ('channel','identity_quality') else 64)))
        if name not in ('identity_quality','fingerprint'):
            op.create_index('ix_cloudtrail_events_'+name,'cloudtrail_events',[name])
    op.add_column('security_alerts',sa.Column('active',sa.Boolean,nullable=False,server_default=sa.true()))
    op.add_column('import_jobs',sa.Column('receipt',sa.Text))
    with op.batch_alter_table('iam_identities') as batch:
        batch.drop_constraint('uq_identities_arn',type_='unique')
        batch.alter_column('arn',existing_type=sa.String(300),nullable=True)
        batch.add_column(sa.Column('actor_key',sa.String(64)))
        batch.create_unique_constraint('uq_identities_actor',['actor_key'])
    for table in Base.metadata.sorted_tables:
        if table.name in ('sessions','operators','predictions','observations','work_queue','verdicts'):
            table.create(conn)
    # Conserver la vue historique sous clé nulle, exclue des vues courantes.
    for row in conn.execute(sa.text("SELECT id,event_id,raw_event FROM cloudtrail_events")).mappings():
        try:r=json.loads(row['raw_event'] or '{}')
        except ValueError:r={}
        r['eventID']=row['event_id']
        obj=actor(r)
        conn.execute(sa.text("UPDATE cloudtrail_events SET actor_key=:actor_key, session_key=:session_key, identity_quality=:identity_quality, channel='legacy', fingerprint=:fp WHERE id=:i"),dict(obj,fp=digest(r),i=row['id']))

def downgrade():
    raise RuntimeError('Restaurer la sauvegarde de la version précédente pour préserver les historiques.')
