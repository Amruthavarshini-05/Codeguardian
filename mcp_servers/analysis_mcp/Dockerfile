# analysis-mcp (build from repo root: docker build -f mcp_servers/analysis_mcp/Dockerfile .): bundles semgrep, bandit, ruff, pip-audit and gitleaks. Runs analysers on cloned
# code but never executes repository code. Give it no outbound network except PyPI/OSV for pip-audit.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
ARG GITLEAKS_VERSION=8.24.2
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates git \
 && curl -sSfL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    | tar -xz -C /usr/local/bin gitleaks \
 && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements/base.txt requirements/analysis.txt requirements/semgrep.txt requirements/
RUN pip install -r requirements/base.txt -r requirements/analysis.txt
# Semgrep in an isolated virtualenv (it pins a different mcp version); exposed on PATH
RUN python -m venv /opt/semgrep && /opt/semgrep/bin/pip install -r requirements/semgrep.txt \
 && ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep
COPY common/ common/
COPY mcp_servers/__init__.py mcp_servers/__init__.py
COPY mcp_servers/analysis_mcp/ mcp_servers/analysis_mcp/
RUN useradd -m -u 10001 appuser && mkdir -p /data /work && chown -R appuser /app /data /work
USER appuser
ENV CG_DATA_DIR=/data CG_WORKSPACE=/work PORT=8000
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"
CMD ["python", "-m", "mcp_servers.analysis_mcp.server"]
