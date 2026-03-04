from datetime import datetime

from sqlalchemy import ARRAY, CHAR, DateTime, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.database import Base

# result JSON ->DB 테이블 구조 정의
class ScanResult(Base):
    __tablename__ = "scan_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    check_id: Mapped[str] = mapped_column(String(10), nullable=False, index=True)

    # 최상위 필드
    date: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    control_family: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False)
    check_target: Mapped[str] = mapped_column(Text, nullable=False)
    discussion: Mapped[str | None] = mapped_column(Text)
    check_content: Mapped[str | None] = mapped_column(Text)
    fix_text: Mapped[str | None] = mapped_column(Text)

    # payload 필드
    severity: Mapped[str] = mapped_column(String(10), nullable=False, index=True)
    port: Mapped[list[int] | None] = mapped_column(ARRAY(Integer))
    service: Mapped[list[str] | None] = mapped_column(ARRAY(Text))
    protocol: Mapped[list[str] | None] = mapped_column(ARRAY(Text))
    threat: Mapped[list[str] | None] = mapped_column(ARRAY(Text))
    ttp: Mapped[list[str] | None] = mapped_column(ARRAY(Text))
    files_checked: Mapped[list[str] | None] = mapped_column(ARRAY(Text))

    # detect 결과
    detect_status: Mapped[str] = mapped_column(String(10), nullable=False, index=True)
    detect_detail: Mapped[dict | None] = mapped_column(JSONB)

    # remediate 결과
    remediate_status: Mapped[str] = mapped_column(String(10), nullable=False)
    remediate_detail: Mapped[dict | None] = mapped_column(JSONB)

    # 원본 JSON
    raw_json: Mapped[dict] = mapped_column(JSONB, nullable=False)

    # 메타
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    # 블록체인 앵커링 (Phase 3, NULL 허용)
    content_hash: Mapped[str | None] = mapped_column(CHAR(64))
    blockchain_tx_id: Mapped[str | None] = mapped_column(String(128))
    chain_anchored_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    chain_network: Mapped[str | None] = mapped_column(String(50))
