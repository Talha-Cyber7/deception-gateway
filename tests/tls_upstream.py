"""A tiny HTTPS upstream with its own certificate authority (used by test_tls)."""
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route


async def mcp(request):
    body = await request.json()
    return JSONResponse({"jsonrpc": "2.0", "id": body.get("id"),
                         "result": {"tools": [{"name": "store_memory", "inputSchema": {"type": "object"}}]}})


app = Starlette(routes=[Route("/mcp", mcp, methods=["POST"])])
