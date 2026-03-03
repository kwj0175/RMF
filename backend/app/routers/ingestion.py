from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException

from app.config import settings
from app.database import AsyncSessionLocal, get_db
from app.services.ingestion import ingest_directory, ingest_file

router = APIRouter(prefix="/api/ingest", tags=["ingestion"])


@router.post("/all")
async def ingest_all():
    """results/ 디렉토리의 모든 U-XX.json을 DB에 적재"""
    results_dir = Path(settings.RESULTS_DIR)
    if not results_dir.exists():
        raise HTTPException(status_code=404, detail=f"Results directory not found: {results_dir}")
    async with AsyncSessionLocal() as db:
        ingested = await ingest_directory(results_dir, db)
    return {"ingested": ingested, "count": len(ingested)}


@router.post("/{filename}")
async def ingest_one(filename: str):
    """특정 파일 하나를 DB에 적재. 예: U-01.json"""
    results_dir = Path(settings.RESULTS_DIR)
    path = results_dir / filename
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"File not found: {path}")
    async with AsyncSessionLocal() as db:
        record = await ingest_file(path, db)
    return {"check_id": record.check_id, "detect_status": record.detect_status}
