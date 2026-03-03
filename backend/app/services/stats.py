from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.scan_result import ScanResult
from app.schemas.scan_result import StatsOut

# KISA 가이드 기준 카테고리 매핑
CATEGORY_RANGES = {
    "계정 관리": range(1, 10),        # U-01 ~ U-09
    "파일 및 디렉토리 관리": range(10, 23),  # U-10 ~ U-22
    "서비스 관리": range(23, 59),      # U-23 ~ U-58
    "패치 관리": range(59, 60),        # U-59
    "로그 관리": range(60, 72),        # U-60 ~ U-71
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

    by_severity: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    by_category: dict[str, dict[str, int]] = {}

    for r in rows:
        sev = r.severity.lower()
        if sev in by_severity:
            by_severity[sev] += 1

        cat = _categorize(r.check_id)
        if cat not in by_category:
            by_category[cat] = {"total": 0, "pass": 0, "fail": 0}
        by_category[cat]["total"] += 1
        if r.detect_status == "PASS":
            by_category[cat]["pass"] += 1
        else:
            by_category[cat]["fail"] += 1

    return StatsOut(
        total=total,
        pass_count=pass_count,
        fail_count=fail_count,
        high=by_severity["high"],
        medium=by_severity["medium"],
        low=by_severity["low"],
        by_category=by_category,
    )
