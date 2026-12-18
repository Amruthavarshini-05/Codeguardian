# repo-mcp (MCP server, streamable HTTP at /mcp). Build from repo root:
#   docker build -f mcp_servers/repo_mcp/Dockerfile -t repo-mcp:dev .
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements/base.txt requirements/base.txt
RUN pip install -r requirements/base.txt
ENV SERVER=repo_mcp
COPY common/ common/
COPY mcp_servers/__init__.py mcp_servers/__init__.py
COPY mcp_servers/repo_mcp/ mcp_servers/repo_mcp/
RUN useradd -m -u 10001 appuser && mkdir -p /data /work && chown -R appuser /app /data /work
USER appuser
ENV CG_DATA_DIR=/data CG_WORKSPACE=/work PORT=8000
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"
CMD ["sh", "-c", "exec python -m mcp_servers.${SERVER}.server"]
