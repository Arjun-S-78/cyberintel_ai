"""realtime watchlist and threat alerts

Revision ID: 0002
Revises: 0001
"""
from alembic import op
import sqlalchemy as sa

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "watchlist_rules",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("keyword", sa.String(length=128), nullable=False),
        sa.Column("min_risk_score", sa.Integer(), nullable=False),
        sa.Column("kev_only", sa.Boolean(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_watchlist_rules")),
    )
    op.create_index(op.f("ix_watchlist_rules_keyword"), "watchlist_rules", ["keyword"], unique=False)

    op.create_table(
        "threat_alerts",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("rule_id", sa.UUID(), nullable=False),
        sa.Column("source", sa.String(length=16), nullable=False),
        sa.Column("external_id", sa.String(length=64), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("priority_tier", sa.String(length=24), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("is_read", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("source IN ('nvd','kev','attack')", name=op.f("ck_threat_alerts_source")),
        sa.ForeignKeyConstraint(
            ["rule_id"],
            ["watchlist_rules.id"],
            name=op.f("fk_threat_alerts_rule_id_watchlist_rules"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_threat_alerts")),
        sa.UniqueConstraint("rule_id", "source", "external_id", name="rule_doc"),
    )
    op.create_index("ix_threat_alerts_created_at", "threat_alerts", ["created_at"], unique=False)
    op.create_index(op.f("ix_threat_alerts_rule_id"), "threat_alerts", ["rule_id"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_threat_alerts_rule_id"), table_name="threat_alerts")
    op.drop_index("ix_threat_alerts_created_at", table_name="threat_alerts")
    op.drop_table("threat_alerts")
    op.drop_index(op.f("ix_watchlist_rules_keyword"), table_name="watchlist_rules")
    op.drop_table("watchlist_rules")
