import hashlib
import json
import re
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.scan_result import ScanResult
from app.schemas.scan_result import ScanResultIn


def _check_id_from_filename(filename: str) -> str:
    """'U-01.json' → 'U-01'"""
    match = re.match(r"(U-\d+)", filename)
    if not match:
        raise ValueError(f"Cannot extract check_id from filename: {filename}")
    return match.group(1)


def _extract_phase(results: list, phase: str) -> tuple[str, dict]:
    for item in results:
        if item.phase == phase:
            status = item.status
            detail = item.model_dump(exclude={"phase", "status"})
            return status, detail
    return "SKIPPED", {}


def _compute_hash(raw: dict) -> str:
    canonical = json.dumps(raw, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


async def ingest_file(path: Path, db: AsyncSession) -> ScanResult:
    """JSON 파일 하나를 읽어 DB에 upsert."""
    check_id = _check_id_from_filename(path.name)
    raw = json.loads(path.read_text(encoding="utf-8"))
    parsed = ScanResultIn.model_validate(raw)

    detect_status, detect_detail = _extract_phase(parsed.results, "detect")
    remediate_status, remediate_detail = _extract_phase(parsed.results, "remediate")
    content_hash = _compute_hash(raw)

    # 기존 레코드 조회 (check_id 기준 upsert)
    stmt = select(ScanResult).where(ScanResult.check_id == check_id)
    result = await db.execute(stmt)
    record = result.scalar_one_or_none()

    if record is None:
        record = ScanResult(check_id=check_id)
        db.add(record)

    record.date = parsed.date
    record.control_family = parsed.control_family
    record.check_target = parsed.check_target
    record.discussion = parsed.discussion
    record.check_content = parsed.check_content
    record.fix_text = parsed.fix_text
    record.severity = parsed.payload.severity
    record.port = parsed.payload.port or []
    record.service = parsed.payload.service or []
    record.protocol = parsed.payload.protocol or []
    record.threat = parsed.payload.threat or []
    record.ttp = parsed.payload.TTP or []
    record.files_checked = parsed.payload.files_checked or []
    record.detect_status = detect_status
    record.detect_detail = detect_detail
    record.remediate_status = remediate_status
    record.remediate_detail = remediate_detail
    record.raw_json = raw
    record.content_hash = content_hash

    await db.commit()
    await db.refresh(record)
    return record


async def ingest_directory(results_dir: Path, db: AsyncSession) -> list[str]:
    """results/ 디렉토리의 모든 U-XX.json 파일을 일괄 적재."""
    ingested = []
    for json_file in sorted(results_dir.glob("U-*.json")):
        try:
            await ingest_file(json_file, db)
            ingested.append(json_file.name)
        except Exception as e:
            # 개별 파일 오류는 스킵하고 계속 진행
            print(f"[ingest] Skip {json_file.name}: {e}")
    return ingested
