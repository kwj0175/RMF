"""initial schema

Revision ID: 0001
Revises:
Create Date: 2026-03-02

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0001"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "scan_results",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("check_id", sa.String(10), nullable=False),
        sa.Column("date", sa.DateTime(timezone=True), nullable=False),
        sa.Column("control_family", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("check_target", sa.Text(), nullable=False),
        sa.Column("discussion", sa.Text(), nullable=True),
        sa.Column("check_content", sa.Text(), nullable=True),
        sa.Column("fix_text", sa.Text(), nullable=True),
        sa.Column("severity", sa.String(10), nullable=False),
        sa.Column("port", sa.ARRAY(sa.Integer()), nullable=True),
        sa.Column("service", sa.ARRAY(sa.Text()), nullable=True),
        sa.Column("protocol", sa.ARRAY(sa.Text()), nullable=True),
        sa.Column("threat", sa.ARRAY(sa.Text()), nullable=True),
        sa.Column("ttp", sa.ARRAY(sa.Text()), nullable=True),
        sa.Column("files_checked", sa.ARRAY(sa.Text()), nullable=True),
        sa.Column("detect_status", sa.String(10), nullable=False),
        sa.Column("detect_detail", JSONB(), nullable=True),
        sa.Column("remediate_status", sa.String(10), nullable=False),
        sa.Column("remediate_detail", JSONB(), nullable=True),
        sa.Column("raw_json", JSONB(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=True,
        ),
        sa.Column("content_hash", sa.CHAR(64), nullable=True),
        sa.Column("blockchain_tx_id", sa.String(128), nullable=True),
        sa.Column("chain_anchored_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("chain_network", sa.String(50), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_scan_results_check_id", "scan_results", ["check_id"])
    op.create_index("ix_scan_results_detect_status", "scan_results", ["detect_status"])
    op.create_index("ix_scan_results_severity", "scan_results", ["severity"])
    op.create_index("ix_scan_results_date", "scan_results", ["date"], postgresql_ops={"date": "DESC"})
    op.create_index(
        "ix_scan_results_control_family",
        "scan_results",
        ["control_family"],
        postgresql_using="gin",
    )
    op.create_index(
        "ix_scan_results_ttp",
        "scan_results",
        ["ttp"],
        postgresql_using="gin",
    )


def downgrade() -> None:
    op.drop_table("scan_results")
