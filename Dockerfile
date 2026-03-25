# Hardened container image — no root, minimal attack surface
FROM python:3.11-slim

# Install security updates at build time
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy requirements first (layer caching)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .

ENV PORT=8080
EXPOSE 8080

# Healthcheck
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8080/health')"

# Run as non-root (OPA constraint compliance)
RUN adduser --disabled-password --gecos "" appuser
USER appuser

CMD ["python", "app.py"]
