#!/usr/bin/env bash
# RMF 대시보드 시작 스크립트

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"

cd "$ROOT_DIR"

echo "[RMF] Starting services..."
docker compose up -d --build

echo ""
echo "[RMF] Waiting for backend to be ready..."
for i in $(seq 1 30); do
  if curl -sf http://localhost:8000/health > /dev/null 2>&1; then
    echo "[RMF] Backend is ready."
    break
  fi
  sleep 2
done

echo ""
echo "[RMF] Ingesting results from Ubuntu/results/..."
curl -sf -X POST http://localhost:8000/api/ingest/all | python3 -m json.tool || true

echo ""
echo "==================================="
echo " RMF Dashboard URLs"
echo "==================================="
echo " Frontend : http://localhost:4173"
echo " Backend  : http://localhost:8000/docs"
echo " Grafana  : http://localhost:8030  (admin/admin)"
echo "==================================="
