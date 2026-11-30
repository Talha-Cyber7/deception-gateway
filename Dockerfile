FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LISTEN_HOST=0.0.0.0 \
    ADMIN_HOST=0.0.0.0 \
    GATEWAY_DATA_DIR=/app/data

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY gateway ./gateway
COPY config.yaml .
RUN useradd --create-home --uid 10001 gateway && mkdir -p /app/data && chown gateway /app/data
USER gateway

# 8090: MCP proxy (public). 8091: dashboard + admin API - publish it on 127.0.0.1 only:
#   docker run -p 8090:8090 -p 127.0.0.1:8091:8091 -e TARGET_MCP_URL=http://host.docker.internal:3000/mcp ...
EXPOSE 8090 8091
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('ADMIN_PORT', '8091') + '/healthz', timeout=2)"
CMD ["python", "-m", "gateway"]
