FROM python:3.12-slim

WORKDIR /app

# Prevent Python from writing .pyc files and enable unbuffered logging
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CERT_IN_WATCH_DB=/data/cert_in_watch.db

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy application source code
COPY cert_in_watch/ ./cert_in_watch/
COPY scripts/ ./scripts/

# Create persistent data volume for SQLite storage
RUN mkdir -p /data
VOLUME ["/data"]

EXPOSE 8787

# Healthcheck for container orchestrators (Render, Fly.io, Railway, Docker, K8s)
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/health')" || exit 1

# Start the FastAPI web service & dashboard
CMD ["uvicorn", "cert_in_watch.api:app", "--host", "0.0.0.0", "--port", "8787"]
