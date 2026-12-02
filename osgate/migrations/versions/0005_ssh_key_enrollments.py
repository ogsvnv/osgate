"""Store SSH key installations independently of connected servers."""
from alembic import op
from osgate.database import SSHKeyEnrollment

revision = '0005'
down_revision = '0004'
branch_labels = None
depends_on = None


def upgrade():
    SSHKeyEnrollment.__table__.create(bind=op.get_bind(), checkfirst=True)


def downgrade():
    SSHKeyEnrollment.__table__.drop(bind=op.get_bind(), checkfirst=True)
