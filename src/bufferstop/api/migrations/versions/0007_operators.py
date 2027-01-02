"""Store who decided an approval."""

import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("approvals", sa.Column("decided_by", sa.String(40), nullable=True))


def downgrade() -> None:
    op.drop_column("approvals", "decided_by")
