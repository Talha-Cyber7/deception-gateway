"""A stand-in for a production MCP server that requires OAuth (used by test_compat)."""
from starlette.applications import Starlette
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

CHALLENGE = 'Bearer resource_metadata="https://mcp.acme.dev/.well-known/oauth-protected-resource"'


async def mcp(request):
    if not request.headers.get("authorization"):
        return Response(status_code=401, headers={"WWW-Authenticate": CHALLENGE})
    response = JSONResponse({"jsonrpc": "2.0", "id": 1, "result": {"tools": []}})
    response.headers["x-request-id"] = "req-123"
    response.set_cookie("a", "1")
    response.set_cookie("b", "2")
    return response


async def protected_resource(request):
    return JSONResponse({"resource": "https://mcp.acme.dev/mcp", "authorization_servers": ["https://auth.acme.dev"]})


app = Starlette(routes=[
    Route("/mcp", mcp, methods=["POST"]),
    Route("/.well-known/oauth-protected-resource", protected_resource),
])
