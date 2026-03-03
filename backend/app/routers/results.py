from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.scan_result import ScanResult
from app.schemas.scan_result import ScanResultOut, ScanResultSummary

router = APIRouter(prefix="/api/results", tags=["results"])


@router.get("", response_model=list[ScanResultSummary])
async def list_results(
    severity: str | None = Query(None, description="high|medium|low"),
    detect_status: str | None = Query(None, description="PASS|FAIL"),
    category: str | None = Query(None, description="계정 관리|파일 및 디렉토리 관리|서비스 관리|패치 관리|로그 관리"),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(ScanResult).order_by(ScanResult.check_id)

    if severity:
        stmt = stmt.where(ScanResult.severity == severity.lower())
    if detect_status:
        stmt = stmt.where(ScanResult.detect_status == detect_status.upper())
    if category:
        from app.services.stats import CATEGORY_RANGES
        r = CATEGORY_RANGES.get(category)
        if r:
            ids = [f"U-{n:02d}" for n in r]
            stmt = stmt.where(ScanResult.check_id.in_(ids))

    result = await db.execute(stmt)
    return result.scalars().all()


@router.get("/{check_id}", response_model=ScanResultOut)
async def get_result(check_id: str, db: AsyncSession = Depends(get_db)):
    check_id = check_id.upper()
    stmt = select(ScanResult).where(ScanResult.check_id == check_id)
    result = await db.execute(stmt)
    row = result.scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail=f"{check_id} not found")
    return row
