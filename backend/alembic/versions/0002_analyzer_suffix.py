"""Store the JavaScript parser hint from upload metadata."""

import sqlalchemy as sa

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("reviews", sa.Column("analyzer_suffix", sa.String(8), nullable=True))


def downgrade():
    op.drop_column("reviews", "analyzer_suffix")
