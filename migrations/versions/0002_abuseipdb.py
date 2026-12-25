"""Add AbuseIPDB results to blocked IPs.

Revision ID: 0002_abuseipdb
Revises: 0001_initial_lists
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import mysql

revision = '0002_abuseipdb'
down_revision = '0001_initial_lists'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('blocked_ips', sa.Column('abuseipdb_score', mysql.TINYINT(unsigned=True), nullable=True))
    op.add_column('blocked_ips', sa.Column('abuseipdb_checked_at', mysql.DATETIME(fsp=6), nullable=True))
    op.create_check_constraint('ck_blocked_abuseipdb_score', 'blocked_ips', 'abuseipdb_score BETWEEN 0 AND 100')


def downgrade():
    op.drop_constraint('ck_blocked_abuseipdb_score', 'blocked_ips', type_='check')
    op.drop_column('blocked_ips', 'abuseipdb_checked_at')
    op.drop_column('blocked_ips', 'abuseipdb_score')
