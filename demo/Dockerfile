FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    UPSTREAM_HOST=0.0.0.0 \
    UPSTREAM_PORT=3000

WORKDIR /demo
RUN pip install --no-cache-dir "mcp>=2.3"
COPY upstream_server.py agent.py ./
RUN useradd --create-home --uid 10001 demo
USER demo

EXPOSE 3000
CMD ["python", "upstream_server.py"]
