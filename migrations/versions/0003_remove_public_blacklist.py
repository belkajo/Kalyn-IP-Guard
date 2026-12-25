"""Remove the unused public blacklist fields.

Revision ID: 0003_remove_public_blacklist
Revises: 0002_abuseipdb
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import mysql

revision = '0003_remove_public_blacklist'
down_revision = '0002_abuseipdb'
branch_labels = None
depends_on = None


def upgrade():
    op.drop_column('blocked_ips', 'public_blacklist_listed')
    op.drop_column('blocked_ips', 'public_blacklist_checked_at')


def downgrade():
    # Recreate the schema only. The dropped values cannot be recovered here.
    op.add_column('blocked_ips', sa.Column('public_blacklist_listed', sa.Boolean(), nullable=True))
    op.add_column('blocked_ips', sa.Column('public_blacklist_checked_at', mysql.DATETIME(fsp=6), nullable=True))
