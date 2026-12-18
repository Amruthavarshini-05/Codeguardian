# report_validator_agent (A2A agent service). Build from the repository root:
#   docker build -f services/report_validator_agent/Dockerfile -t report-validator-agent:dev .
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY requirements/base.txt requirements/base.txt
RUN pip install -r requirements/base.txt
ENV SERVICE=report_validator_agent
COPY common/ common/
COPY rag/ rag/
COPY mcp_servers/__init__.py mcp_servers/__init__.py
COPY services/__init__.py services/__init__.py
COPY services/report_validator_agent/ services/report_validator_agent/
RUN python -m rag.ingest --local >/dev/null \
 && useradd -m -u 10001 appuser && mkdir -p /data /work && chown -R appuser /app /data /work
USER appuser
ENV CG_DATA_DIR=/data CG_WORKSPACE=/work PORT=8000
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"
CMD ["sh", "-c", "exec uvicorn services.${SERVICE}.main:app --host 0.0.0.0 --port ${PORT} --proxy-headers"]
