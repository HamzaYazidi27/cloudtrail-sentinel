"""Schéma initial : huit tables du détecteur IAM.

Revision ID: 0002
Revises: 0001
Create Date: 2026-11-23

Tables créées (ordre de dépendance) :
  audit_logs, correlation_groups, detection_rules, iam_identities,
  import_jobs, system_settings, cloudtrail_events, security_alerts

Générée par introspection des modèles SQLAlchemy puis relue manuellement.
Les colonnes JSON sont stockées en TEXT pour rester portables sur PostgreSQL.
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = '0002'
down_revision: Union[str, None] = '0001'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('audit_logs',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('timestamp', sa.DateTime(), nullable=False),
    sa.Column('action', sa.String(length=80), nullable=False),
    sa.Column('actor', sa.String(length=120), nullable=True),
    sa.Column('resource', sa.String(length=200), nullable=True),
    sa.Column('detail', sa.Text(), nullable=True),
    sa.Column('ip_address', sa.String(length=80), nullable=True),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('audit_logs', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_audit_logs_action'), ['action'], unique=False)
        batch_op.create_index(batch_op.f('ix_audit_logs_timestamp'), ['timestamp'], unique=False)

    op.create_table('correlation_groups',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('group_key', sa.String(length=280), nullable=False),
    sa.Column('sequence_id', sa.String(length=24), nullable=False),
    sa.Column('sequence_name', sa.String(length=200), nullable=False),
    sa.Column('identity_name', sa.String(length=128), nullable=True),
    sa.Column('identity_arn', sa.String(length=300), nullable=True),
    sa.Column('started_at', sa.DateTime(), nullable=False),
    sa.Column('ended_at', sa.DateTime(), nullable=False),
    sa.Column('event_count', sa.Integer(), nullable=False),
    sa.Column('event_ids', sa.Text(), nullable=True),
    sa.Column('risk_score', sa.Integer(), nullable=False),
    sa.Column('severity', sa.String(length=16), nullable=False),
    sa.Column('description', sa.Text(), nullable=True),
    sa.Column('created_at', sa.DateTime(), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('group_key', name='uq_correlation_group_key')
    )
    with op.batch_alter_table('correlation_groups', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_correlation_groups_identity_name'), ['identity_name'], unique=False)
        batch_op.create_index(batch_op.f('ix_correlation_groups_sequence_id'), ['sequence_id'], unique=False)

    op.create_table('detection_rules',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('rule_id', sa.String(length=24), nullable=False),
    sa.Column('name', sa.String(length=160), nullable=False),
    sa.Column('description', sa.Text(), nullable=True),
    sa.Column('category', sa.String(length=64), nullable=False),
    sa.Column('severity', sa.String(length=16), nullable=False),
    sa.Column('base_score', sa.Integer(), nullable=False),
    sa.Column('enabled', sa.Boolean(), nullable=False),
    sa.Column('matcher', sa.String(length=64), nullable=False),
    sa.Column('parameters', sa.Text(), nullable=True),
    sa.Column('source_file', sa.String(length=255), nullable=True),
    sa.Column('mitre_attack', sa.String(length=255), nullable=True),
    sa.Column('explanation', sa.Text(), nullable=True),
    sa.Column('remediation', sa.Text(), nullable=True),
    sa.Column('created_at', sa.DateTime(), nullable=False),
    sa.Column('updated_at', sa.DateTime(), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('detection_rules', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_detection_rules_category'), ['category'], unique=False)
        batch_op.create_index(batch_op.f('ix_detection_rules_rule_id'), ['rule_id'], unique=True)

    op.create_table('iam_identities',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('arn', sa.String(length=300), nullable=False),
    sa.Column('name', sa.String(length=128), nullable=False),
    sa.Column('type', sa.String(length=32), nullable=True),
    sa.Column('account_id', sa.String(length=32), nullable=True),
    sa.Column('first_seen', sa.DateTime(), nullable=True),
    sa.Column('last_seen', sa.DateTime(), nullable=True),
    sa.Column('event_count', sa.Integer(), nullable=False),
    sa.Column('sensitive_event_count', sa.Integer(), nullable=False),
    sa.Column('max_risk_score', sa.Integer(), nullable=False),
    sa.Column('risk_level', sa.String(length=16), nullable=False),
    sa.Column('is_synthetic', sa.Boolean(), nullable=False),
    sa.Column('updated_at', sa.DateTime(), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('arn', name='uq_identities_arn')
    )
    with op.batch_alter_table('iam_identities', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_iam_identities_name'), ['name'], unique=False)
        batch_op.create_index(batch_op.f('ix_iam_identities_type'), ['type'], unique=False)

    op.create_table('import_jobs',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('source_type', sa.String(length=24), nullable=False),
    sa.Column('file_name', sa.String(length=255), nullable=True),
    sa.Column('scenario_id', sa.String(length=64), nullable=True),
    sa.Column('status', sa.String(length=24), nullable=False),
    sa.Column('events_read', sa.Integer(), nullable=False),
    sa.Column('events_imported', sa.Integer(), nullable=False),
    sa.Column('events_skipped', sa.Integer(), nullable=False),
    sa.Column('alerts_created', sa.Integer(), nullable=False),
    sa.Column('error_message', sa.Text(), nullable=True),
    sa.Column('started_at', sa.DateTime(), nullable=False),
    sa.Column('finished_at', sa.DateTime(), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('import_jobs', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_import_jobs_scenario_id'), ['scenario_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_import_jobs_source_type'), ['source_type'], unique=False)

    op.create_table('system_settings',
    sa.Column('key', sa.String(length=80), nullable=False),
    sa.Column('value', sa.Text(), nullable=True),
    sa.Column('description', sa.String(length=400), nullable=True),
    sa.Column('updated_at', sa.DateTime(), nullable=False),
    sa.PrimaryKeyConstraint('key')
    )
    op.create_table('cloudtrail_events',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('event_id', sa.String(length=80), nullable=False),
    sa.Column('event_version', sa.String(length=16), nullable=True),
    sa.Column('event_time', sa.DateTime(), nullable=False),
    sa.Column('event_name', sa.String(length=128), nullable=False),
    sa.Column('event_source', sa.String(length=160), nullable=True),
    sa.Column('aws_region', sa.String(length=32), nullable=True),
    sa.Column('source_ip', sa.String(length=80), nullable=True),
    sa.Column('user_agent', sa.String(length=300), nullable=True),
    sa.Column('identity_type', sa.String(length=32), nullable=True),
    sa.Column('identity_arn', sa.String(length=300), nullable=True),
    sa.Column('identity_name', sa.String(length=128), nullable=True),
    sa.Column('identity_account_id', sa.String(length=32), nullable=True),
    sa.Column('principal_id', sa.String(length=160), nullable=True),
    sa.Column('recipient_account_id', sa.String(length=32), nullable=True),
    sa.Column('read_only', sa.Boolean(), nullable=True),
    sa.Column('management_event', sa.Boolean(), nullable=True),
    sa.Column('error_code', sa.String(length=64), nullable=True),
    sa.Column('error_message', sa.String(length=600), nullable=True),
    sa.Column('request_parameters', sa.Text(), nullable=True),
    sa.Column('response_elements', sa.Text(), nullable=True),
    sa.Column('raw_event', sa.Text(), nullable=True),
    sa.Column('event_status', sa.String(length=16), nullable=False),
    sa.Column('risk_level', sa.String(length=16), nullable=False),
    sa.Column('risk_score', sa.Integer(), nullable=False),
    sa.Column('is_synthetic', sa.Boolean(), nullable=False),
    sa.Column('scenario_id', sa.String(length=64), nullable=True),
    sa.Column('import_job_id', sa.Integer(), nullable=True),
    sa.Column('created_at', sa.DateTime(), nullable=False),
    sa.Column('updated_at', sa.DateTime(), nullable=False),
    sa.ForeignKeyConstraint(['import_job_id'], ['import_jobs.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('cloudtrail_events', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_cloudtrail_events_aws_region'), ['aws_region'], unique=False)
        batch_op.create_index(batch_op.f('ix_cloudtrail_events_event_id'), ['event_id'], unique=True)
        batch_op.create_index(batch_op.f('ix_cloudtrail_events_event_name'), ['event_name'], unique=False)
        batch_op.create_index(batch_op.f('ix_cloudtrail_events_event_source'), ['event_source'], unique=False)
        batch_op.create_index(batch_op.f('ix_cloudtrail_events_event_status'), ['event_status'], unique=False)
        batch_op.create_index(batch_op.f('ix_cloudtrail_events_event_time'), ['event_time'], unique=False)
        batch_op.create_index(batch_op.f('ix_cloudtrail_events_identity_arn'), ['identity_arn'], unique=False)
        batch_op.create_index(batch_op.f('ix_cloudtrail_events_identity_name'), ['identity_name'], unique=False)
        batch_op.create_index(batch_op.f('ix_cloudtrail_events_identity_type'), ['identity_type'], unique=False)
        batch_op.create_index(batch_op.f('ix_cloudtrail_events_is_synthetic'), ['is_synthetic'], unique=False)
        batch_op.create_index(batch_op.f('ix_cloudtrail_events_risk_level'), ['risk_level'], unique=False)
        batch_op.create_index(batch_op.f('ix_cloudtrail_events_scenario_id'), ['scenario_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_cloudtrail_events_source_ip'), ['source_ip'], unique=False)
        batch_op.create_index('ix_events_identity_time', ['identity_name', 'event_time'], unique=False)
        batch_op.create_index('ix_events_time_name', ['event_time', 'event_name'], unique=False)

    op.create_table('security_alerts',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('alert_ref', sa.String(length=24), nullable=False),
    sa.Column('dedup_key', sa.String(length=280), nullable=False),
    sa.Column('rule_id', sa.String(length=24), nullable=False),
    sa.Column('rule_name', sa.String(length=160), nullable=False),
    sa.Column('category', sa.String(length=64), nullable=False),
    sa.Column('severity', sa.String(length=16), nullable=False),
    sa.Column('risk_score', sa.Integer(), nullable=False),
    sa.Column('title', sa.String(length=300), nullable=False),
    sa.Column('description', sa.Text(), nullable=True),
    sa.Column('justification', sa.Text(), nullable=True),
    sa.Column('remediation', sa.Text(), nullable=True),
    sa.Column('event_id', sa.String(length=80), nullable=True),
    sa.Column('db_event_id', sa.Integer(), nullable=True),
    sa.Column('identity_name', sa.String(length=128), nullable=True),
    sa.Column('identity_arn', sa.String(length=300), nullable=True),
    sa.Column('identity_type', sa.String(length=32), nullable=True),
    sa.Column('source_ip', sa.String(length=80), nullable=True),
    sa.Column('aws_region', sa.String(length=32), nullable=True),
    sa.Column('scenario_id', sa.String(length=64), nullable=True),
    sa.Column('detected_at', sa.DateTime(), nullable=False),
    sa.Column('status', sa.String(length=24), nullable=False),
    sa.Column('correlation_group_id', sa.Integer(), nullable=True),
    sa.Column('is_synthetic', sa.Boolean(), nullable=False),
    sa.Column('evidence', sa.Text(), nullable=True),
    sa.Column('score_breakdown', sa.Text(), nullable=True),
    sa.Column('extra', sa.Text(), nullable=True),
    sa.Column('created_at', sa.DateTime(), nullable=False),
    sa.Column('updated_at', sa.DateTime(), nullable=False),
    sa.ForeignKeyConstraint(['correlation_group_id'], ['correlation_groups.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['db_event_id'], ['cloudtrail_events.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('dedup_key', name='uq_alerts_dedup_key')
    )
    with op.batch_alter_table('security_alerts', schema=None) as batch_op:
        batch_op.create_index('ix_alerts_rule_time', ['rule_id', 'detected_at'], unique=False)
        batch_op.create_index('ix_alerts_severity_time', ['severity', 'detected_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_security_alerts_alert_ref'), ['alert_ref'], unique=True)
        batch_op.create_index(batch_op.f('ix_security_alerts_category'), ['category'], unique=False)
        batch_op.create_index(batch_op.f('ix_security_alerts_detected_at'), ['detected_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_security_alerts_event_id'), ['event_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_security_alerts_identity_name'), ['identity_name'], unique=False)
        batch_op.create_index(batch_op.f('ix_security_alerts_rule_id'), ['rule_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_security_alerts_scenario_id'), ['scenario_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_security_alerts_severity'), ['severity'], unique=False)
        batch_op.create_index(batch_op.f('ix_security_alerts_status'), ['status'], unique=False)



def downgrade() -> None:
    with op.batch_alter_table('security_alerts', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_security_alerts_status'))
        batch_op.drop_index(batch_op.f('ix_security_alerts_severity'))
        batch_op.drop_index(batch_op.f('ix_security_alerts_scenario_id'))
        batch_op.drop_index(batch_op.f('ix_security_alerts_rule_id'))
        batch_op.drop_index(batch_op.f('ix_security_alerts_identity_name'))
        batch_op.drop_index(batch_op.f('ix_security_alerts_event_id'))
        batch_op.drop_index(batch_op.f('ix_security_alerts_detected_at'))
        batch_op.drop_index(batch_op.f('ix_security_alerts_category'))
        batch_op.drop_index(batch_op.f('ix_security_alerts_alert_ref'))
        batch_op.drop_index('ix_alerts_severity_time')
        batch_op.drop_index('ix_alerts_rule_time')

    op.drop_table('security_alerts')
    with op.batch_alter_table('cloudtrail_events', schema=None) as batch_op:
        batch_op.drop_index('ix_events_time_name')
        batch_op.drop_index('ix_events_identity_time')
        batch_op.drop_index(batch_op.f('ix_cloudtrail_events_source_ip'))
        batch_op.drop_index(batch_op.f('ix_cloudtrail_events_scenario_id'))
        batch_op.drop_index(batch_op.f('ix_cloudtrail_events_risk_level'))
        batch_op.drop_index(batch_op.f('ix_cloudtrail_events_is_synthetic'))
        batch_op.drop_index(batch_op.f('ix_cloudtrail_events_identity_type'))
        batch_op.drop_index(batch_op.f('ix_cloudtrail_events_identity_name'))
        batch_op.drop_index(batch_op.f('ix_cloudtrail_events_identity_arn'))
        batch_op.drop_index(batch_op.f('ix_cloudtrail_events_event_time'))
        batch_op.drop_index(batch_op.f('ix_cloudtrail_events_event_status'))
        batch_op.drop_index(batch_op.f('ix_cloudtrail_events_event_source'))
        batch_op.drop_index(batch_op.f('ix_cloudtrail_events_event_name'))
        batch_op.drop_index(batch_op.f('ix_cloudtrail_events_event_id'))
        batch_op.drop_index(batch_op.f('ix_cloudtrail_events_aws_region'))

    op.drop_table('cloudtrail_events')
    op.drop_table('system_settings')
    with op.batch_alter_table('import_jobs', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_import_jobs_source_type'))
        batch_op.drop_index(batch_op.f('ix_import_jobs_scenario_id'))

    op.drop_table('import_jobs')
    with op.batch_alter_table('iam_identities', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_iam_identities_type'))
        batch_op.drop_index(batch_op.f('ix_iam_identities_name'))

    op.drop_table('iam_identities')
    with op.batch_alter_table('detection_rules', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_detection_rules_rule_id'))
        batch_op.drop_index(batch_op.f('ix_detection_rules_category'))

    op.drop_table('detection_rules')
    with op.batch_alter_table('correlation_groups', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_correlation_groups_sequence_id'))
        batch_op.drop_index(batch_op.f('ix_correlation_groups_identity_name'))

    op.drop_table('correlation_groups')
    with op.batch_alter_table('audit_logs', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_audit_logs_timestamp'))
        batch_op.drop_index(batch_op.f('ix_audit_logs_action'))

    op.drop_table('audit_logs')
