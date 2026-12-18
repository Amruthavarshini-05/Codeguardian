# Orchestrator (external ingress). Build from repo root:
#   docker build -f services/orchestrator/Dockerfile -t orchestrator:dev .
# It needs every agent package importable for in-process fallback and the graph.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY requirements/base.txt requirements/base.txt
RUN pip install -r requirements/base.txt
COPY common/ common/
COPY rag/ rag/
COPY mcp_servers/ mcp_servers/
COPY services/ services/
RUN python -m rag.ingest --local >/dev/null \
 && useradd -m -u 10001 appuser && mkdir -p /data /work && chown -R appuser /app /data /work
USER appuser
ENV CG_DATA_DIR=/data CG_WORKSPACE=/work PORT=8000
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"
CMD ["sh", "-c", "exec uvicorn services.orchestrator.main:app --host 0.0.0.0 --port ${PORT} --proxy-headers"]
