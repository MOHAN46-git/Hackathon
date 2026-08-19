# AURA API — Production Dockerfile
#
# Security properties:
#   - python:3.12-slim base (minimal attack surface)
#   - Non-root user (aura) for runtime
#   - No .env file copied into image
#   - No development dependencies in production image
#   - Health check via /health endpoint
#   - Only port 8000 exposed
#   - curl installed only for health check (minimal)

FROM python:3.12-slim AS base

# Prevent Python from writing .pyc files and enable unbuffered output
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Install only curl for the health check (no dev tools)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Create non-root application user
RUN groupadd --gid 1001 aura && \
    useradd --uid 1001 --gid aura --shell /bin/bash --create-home aura

WORKDIR /app

# ── Dependencies stage ────────────────────────────────────────────────────────
FROM base AS deps

# Copy only dependency definition files first (layer caching)
COPY pyproject.toml ./

# Install production dependencies only
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir .

# ── Application stage ─────────────────────────────────────────────────────────
FROM base AS app

# Copy installed packages from deps stage
COPY --from=deps /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY --from=deps /usr/local/bin /usr/local/bin

# Copy application source (NOT .env, NOT tests, NOT dev configs)
COPY app/ ./app/
COPY alembic/ ./alembic/
COPY alembic.ini ./

# Set ownership to non-root user
RUN chown -R aura:aura /app

# Switch to non-root user
USER aura

# Health check
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
