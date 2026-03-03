from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.database import Base, engine
from app.routers import ingestion, results, stats


@asynccontextmanager
async def lifespan(app: FastAPI):
    # DB 테이블 자동 생성 (Alembic 미사용 시 폴백)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield


app = FastAPI(
    title="RMF Dashboard API",
    version="0.1.0",
    description="KISA 기술적 취약점 점검 결과 관리 API",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:4173", "http://localhost:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(results.router)
app.include_router(ingestion.router)
app.include_router(stats.router)


@app.get("/health")
async def health():
    return {"status": "ok"}
