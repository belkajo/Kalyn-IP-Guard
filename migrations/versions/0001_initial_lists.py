"""Create the initial IP lists.

Revision ID: 0001_initial_lists
Revises:
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import mysql

revision = '0001_initial_lists'
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'blocked_ips',
        sa.Column('id', mysql.BIGINT(unsigned=True), primary_key=True, autoincrement=True),
        sa.Column('ip', mysql.VARBINARY(16), nullable=False, unique=True),
        sa.Column('first_seen_at', mysql.DATETIME(fsp=6), nullable=False),
        sa.Column('last_seen_at', mysql.DATETIME(fsp=6), nullable=False),
        sa.Column('public_blacklist_listed', sa.Boolean(), nullable=True),
        sa.Column('public_blacklist_checked_at', mysql.DATETIME(fsp=6), nullable=True),
        sa.CheckConstraint('OCTET_LENGTH(ip) IN (4, 16)', name='ck_blocked_ip_length'),
        mysql_engine='InnoDB',
    )
    op.create_index('idx_blocked_last_seen', 'blocked_ips', ['last_seen_at'])
    op.create_table(
        'dangerous_ips',
        sa.Column('id', mysql.BIGINT(unsigned=True), primary_key=True, autoincrement=True),
        sa.Column('ip', mysql.VARBINARY(16), nullable=False, unique=True),
        sa.Column('added_at', mysql.DATETIME(fsp=6), nullable=False),
        sa.CheckConstraint('OCTET_LENGTH(ip) IN (4, 16)', name='ck_dangerous_ip_length'),
        mysql_engine='InnoDB',
    )


def downgrade():
    op.drop_table('dangerous_ips')
    op.drop_index('idx_blocked_last_seen', table_name='blocked_ips')
    op.drop_table('blocked_ips')
