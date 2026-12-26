"""Track the last confirmed Cloudflare list item ID.

Revision ID: 0005_cloudflare_item_id
Revises: 0004_link_dangerous_ips
"""

from alembic import op
import sqlalchemy as sa

revision = '0005_cloudflare_item_id'
down_revision = '0004_link_dangerous_ips'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('blocked_ips', sa.Column('cloudflare_item_id', sa.String(32), nullable=True))


def downgrade():
    op.drop_column('blocked_ips', 'cloudflare_item_id')
