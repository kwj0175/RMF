from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.scan_result import ScanResult
from app.schemas.scan_result import StatsOut

# KISA 2021 가이드 기준 카테고리 매핑 (U-번호가 비순차적이므로 set 사용)
CATEGORY_RANGES = {
    "계정 관리":            {1, 2, 3, 4, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54},
    "파일 및 디렉토리 관리": {5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 55, 56, 57, 58, 59},
    "서비스 관리":          {19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33,
                             34, 35, 36, 37, 38, 39, 40, 41, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71},
    "패치 관리":            {42},
    "로그 관리":            {43, 72},
}


def _check_id_to_num(check_id: str) -> int:
    """'U-01' → 1"""
    return int(check_id.split("-")[1])


def _categorize(check_id: str) -> str:
    num = _check_id_to_num(check_id)
    for category, r in CATEGORY_RANGES.items():
        if num in r:
            return category
    return "기타"


async def get_stats(db: AsyncSession) -> StatsOut:
    stmt = select(ScanResult)
    result = await db.execute(stmt)
    rows = result.scalars().all()

    total = len(rows)
    pass_count = sum(1 for r in rows if r.detect_status == "PASS")
    fail_count = sum(1 for r in rows if r.detect_status == "FAIL")
    skipped_count = sum(1 for r in rows if r.detect_status == "SKIPPED")

    by_severity: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    by_category: dict[str, dict[str, int]] = {}

    for r in rows:
        sev = r.severity.lower()
        if sev in by_severity:
            by_severity[sev] += 1

        cat = _categorize(r.check_id)
        if cat not in by_category:
            by_category[cat] = {"total": 0, "pass": 0, "fail": 0, "skipped": 0}
        by_category[cat]["total"] += 1
        if r.detect_status == "PASS":
            by_category[cat]["pass"] += 1
        elif r.detect_status == "SKIPPED":
            by_category[cat]["skipped"] += 1
        else:
            by_category[cat]["fail"] += 1

    return StatsOut(
        total=total,
        pass_count=pass_count,
        fail_count=fail_count,
        skipped_count=skipped_count,
        high=by_severity["high"],
        medium=by_severity["medium"],
        low=by_severity["low"],
        by_category=by_category,
    )
