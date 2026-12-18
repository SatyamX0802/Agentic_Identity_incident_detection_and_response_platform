# AIIR Platform — single container for Google Cloud Run (FastAPI API + built React UI).
# Build from the repository root:  docker build -f deploy/Dockerfile -t aiir-platform .
# State is in process memory: run exactly one worker and one instance (see deploy/deploy.sh).

# --- Stage 1: build the React + TypeScript + Tailwind frontend ---
FROM node:20-alpine AS frontend-builder
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/tsconfig.json frontend/vite.config.ts frontend/tailwind.config.js frontend/postcss.config.js frontend/index.html ./
COPY frontend/src ./src
RUN npm run build

# --- Stage 2: Python 3.12 runtime ---
FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8080 \
    STATIC_DIR=/app/static
WORKDIR /app

COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/app ./app
COPY --from=frontend-builder /build/frontend/dist ./static

# Non-root runtime user. No credentials or key files are ever copied into the image:
# Google APIs use the Cloud Run service identity (ADC); Microsoft secrets come from Secret Manager.
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin appuser \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python3 -c "import urllib.request,os; urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','8080')+'/healthz', timeout=3)" || exit 1

# --workers 1 is mandatory: all state (cases, approvals, audit) lives in this one process.
CMD ["sh", "-c", "exec uvicorn app.main:create_app --factory --host 0.0.0.0 --port ${PORT:-8080} --workers 1 --proxy-headers --forwarded-allow-ips='*' --timeout-graceful-shutdown 20"]
