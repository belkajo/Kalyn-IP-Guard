"""Link dangerous IPs to their collected records.

Revision ID: 0004_link_dangerous_ips
Revises: 0003_remove_public_blacklist
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import mysql

revision = '0004_link_dangerous_ips'
down_revision = '0003_remove_public_blacklist'
branch_labels = None
depends_on = None

ID_TYPE = sa.BigInteger().with_variant(mysql.BIGINT(unsigned=True), 'mysql')
IP_TYPE = sa.LargeBinary(16).with_variant(mysql.VARBINARY(16), 'mysql')


def tables():
    blocked = sa.table('blocked_ips', sa.column('id', ID_TYPE), sa.column('ip', IP_TYPE))
    dangerous = sa.table('dangerous_ips', sa.column('id', ID_TYPE), sa.column('ip', IP_TYPE),
                         sa.column('blocked_ip_id', ID_TYPE))
    return blocked, dangerous


def upgrade():
    blocked, dangerous = tables()
    unmatched = sa.select(sa.func.count()).select_from(
        dangerous.outerjoin(blocked, dangerous.c.ip == blocked.c.ip)
    ).where(blocked.c.id.is_(None))
    if op.get_context().as_sql:
        # Offline SQL must also stop if any old entry cannot be linked.
        op.execute('CREATE TEMPORARY TABLE guard_dangerous_match (ok INTEGER NOT NULL CHECK (ok = 1))')
        op.execute(sa.insert(sa.table('guard_dangerous_match', sa.column('ok'))).from_select(
            ['ok'], sa.select(sa.case((unmatched.scalar_subquery() == 0, 1), else_=0))))
        op.execute('DROP TEMPORARY TABLE guard_dangerous_match')
    elif op.get_bind().execute(unmatched).scalar_one():
        raise RuntimeError('Dangerous IPs without a matching blocked IP; migration stopped')

    op.add_column('dangerous_ips', sa.Column('blocked_ip_id', ID_TYPE, nullable=True))
    op.execute(dangerous.update().values(blocked_ip_id=sa.select(blocked.c.id).where(
        blocked.c.ip == dangerous.c.ip).scalar_subquery()))
    op.alter_column('dangerous_ips', 'blocked_ip_id', existing_type=ID_TYPE, nullable=False)
    op.create_unique_constraint('uq_dangerous_blocked_ip_id', 'dangerous_ips', ['blocked_ip_id'])
    op.create_foreign_key('fk_dangerous_blocked_ip', 'dangerous_ips', 'blocked_ips',
                          ['blocked_ip_id'], ['id'])
    op.drop_constraint('ck_dangerous_ip_length', 'dangerous_ips', type_='check')
    op.drop_column('dangerous_ips', 'ip')


def downgrade():
    blocked, dangerous = tables()
    op.add_column('dangerous_ips', sa.Column('ip', IP_TYPE, nullable=True))
    op.execute(dangerous.update().values(ip=sa.select(blocked.c.ip).where(
        blocked.c.id == dangerous.c.blocked_ip_id).scalar_subquery()))
    op.alter_column('dangerous_ips', 'ip', existing_type=IP_TYPE, nullable=False)
    op.create_unique_constraint('uq_dangerous_ip', 'dangerous_ips', ['ip'])
    op.create_check_constraint('ck_dangerous_ip_length', 'dangerous_ips', 'OCTET_LENGTH(ip) IN (4, 16)')
    op.drop_constraint('fk_dangerous_blocked_ip', 'dangerous_ips', type_='foreignkey')
    op.drop_constraint('uq_dangerous_blocked_ip_id', 'dangerous_ips', type_='unique')
    op.drop_column('dangerous_ips', 'blocked_ip_id')
