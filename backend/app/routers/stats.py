from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.schemas.scan_result import StatsOut
from app.services.stats import get_stats

router = APIRouter(prefix="/api/stats", tags=["stats"])


@router.get("", response_model=StatsOut)
async def statistics(db: AsyncSession = Depends(get_db)):
    return await get_stats(db)
