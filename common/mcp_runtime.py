"""Client and server helpers for the MCP servers.

* `MCPToolClient("repo").call("read_file", repo=..., path=...)`
  - if REPO_MCP_URL (etc.) is set, calls the tool over MCP streamable HTTP;
  - otherwise imports the server module and calls the tool function in-process
    (single-process mode for tests, CLI and evaluation).
* `serve(mcp, name)` runs a FastMCP server with streamable HTTP, a /health route and
  internal-token authentication.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import importlib
import json
from typing import Any

from .config import get_settings
from .logging import correlation_id, get_logger
from .security import issue_token, verify_token

log = get_logger("mcp")

_SERVERS = {
    "repo": ("repo_mcp_url", "mcp_servers.repo_mcp.server"),
    "analysis": ("analysis_mcp_url", "mcp_servers.analysis_mcp.server"),
    "github": ("github_mcp_url", "mcp_servers.github_mcp.server"),
}


class MCPError(RuntimeError):
    pass


def _parse_result(result: Any) -> Any:
    if getattr(result, "isError", False):
        texts = [getattr(c, "text", "") for c in result.content]
        raise MCPError("; ".join(texts) or "MCP tool error")
    structured = getattr(result, "structuredContent", None)
    if structured is not None:
        if isinstance(structured, dict) and set(structured) == {"result"}:
            return structured["result"]
        return structured
    texts = [getattr(c, "text", "") for c in result.content]
    joined = "\n".join(texts)
    try:
        return json.loads(joined)
    except json.JSONDecodeError:
        return joined


def _run_coro(coro: Any) -> Any:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(1) as pool:  # called from inside a loop
        return pool.submit(asyncio.run, coro).result()


class MCPToolClient:
    def __init__(self, server: str) -> None:
        attr, module = _SERVERS[server]
        self.server = server
        self.url = getattr(get_settings(), attr)
        self._module_name = module
        self._module = None

    # ---- transport: in-process ----
    def _local(self, tool: str, args: dict) -> Any:
        if self._module is None:
            self._module = importlib.import_module(self._module_name)
        fn = getattr(self._module, tool, None)
        if fn is None:
            raise MCPError(f"{self.server}-mcp has no tool {tool}")
        return fn(**args)

    # ---- transport: MCP streamable HTTP ----
    async def _remote(self, tool: str, args: dict) -> Any:
        from mcp import ClientSession
        from mcp.client.streamable_http import streamablehttp_client

        headers = {"X-Correlation-Id": correlation_id.get()}
        token = issue_token(f"{self.server}-mcp")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        async with streamablehttp_client(self.url, headers=headers, timeout=60,
                                         sse_read_timeout=900) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await session.call_tool(tool, args)
                return _parse_result(result)

    def call(self, tool: str, **args: Any) -> Any:
        import time

        from .metrics import MCP_CALLS, MCP_DURATION

        start, status = time.perf_counter(), "error"
        try:
            result = self._local(tool, args) if not self.url else _run_coro(self._remote(tool, args))
            status = "ok"
            return result
        finally:
            MCP_CALLS.labels(self.server, tool, status).inc()
            MCP_DURATION.labels(self.server, tool).observe(time.perf_counter() - start)

    def list_tools(self) -> list[str]:
        if not self.url:
            mod = importlib.import_module(self._module_name)
            return sorted(t.name for t in mod.mcp._tool_manager.list_tools())

        async def _lt() -> list[str]:
            from mcp import ClientSession
            from mcp.client.streamable_http import streamablehttp_client

            async with streamablehttp_client(self.url) as (r, w, _):
                async with ClientSession(r, w) as s:
                    await s.initialize()
                    return sorted(t.name for t in (await s.list_tools()).tools)

        return _run_coro(_lt())


def serve(mcp: Any, name: str, port: int = 8000) -> None:
    """Run a FastMCP server over streamable HTTP with health check and token auth."""
    import uvicorn
    from starlette.requests import Request
    from starlette.responses import JSONResponse, Response

    from .metrics import PrometheusMiddleware, metrics_payload

    @mcp.custom_route("/health", methods=["GET"])
    async def health(_: Request) -> JSONResponse:  # noqa: ARG001
        return JSONResponse({"status": "ok", "server": name})

    @mcp.custom_route("/metrics", methods=["GET"])
    async def metrics(_: Request) -> Response:  # noqa: ARG001
        body, ctype = metrics_payload()
        return Response(body, media_type=ctype)

    raw_app = mcp.streamable_http_app()
    app = PrometheusMiddleware(raw_app, app_name=name, routes_owner=raw_app)

    async def auth_app(scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] == "http" and scope["path"] not in {"/health", "/metrics"}:
            hdrs = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
            token = hdrs.get("authorization", "").removeprefix("Bearer ").strip() or None
            if not verify_token(token, name):
                resp = JSONResponse({"error": "unauthorised"}, status_code=401)
                await resp(scope, receive, send)
                return
        await app(scope, receive, send)

    uvicorn.run(auth_app, host="0.0.0.0", port=port, log_level="info")
