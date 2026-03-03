FROM python:3.11-slim

WORKDIR /app

RUN pip install uv

COPY pyproject.toml .
# uv pip compile: pyproject.toml → requirements.txt 변환 후 설치
RUN uv pip compile pyproject.toml -o requirements.txt && \
    uv pip install --system --no-cache -r requirements.txt

COPY . .

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--reload"]
