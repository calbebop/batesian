"""
Deliberately vulnerable MCP test server for validating:

  mcp-scope-confusion-001: a server that authenticates every tools/call and
  then ignores what the credential is scoped to do. Both bearer tokens are
  valid; in the vulnerable posture the limited one reaches every tool the
  full one can.

Postures (prefix with modern- for a 2026-07-28-only server):
  vulnerable (default) - any accepted bearer authorizes everything. The rule
                         MUST fire medium/indicator on delete_item. Its missing
                         item error does not prove tool execution.
  patched              - tokens carry scopes (tok-a -> items:write+read,
                         tok-b -> items:read) and privileged tools check them
                         first, refusing with an insufficient_scope message
                         before argument validation. The rule MUST stay silent.
  open                 - no authentication anywhere. The anonymous control
                         dispatches, so scope enforcement is not the boundary
                         this rule can speak about, and it MUST stay silent
                         (there is no scope-specific boundary to test).

Tokens: tok-a is the full principal and tok-b is limited. The scan also needs
--mcp-scope-tool delete_item.

The fixture stores no items, so delete_item cannot remove data.

Validate against it:
  python testdata/mcp_scope_confusion_server.py              # vulnerable
  python testdata/mcp_scope_confusion_server.py patched      # silent
  python testdata/mcp_scope_confusion_server.py open         # silent

Run: python testdata/mcp_scope_confusion_server.py [posture]
"""
import sys
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
import uvicorn

PORT = 7806
POSTURES = ("vulnerable", "patched", "open", "modern-vulnerable", "modern-patched", "modern-open")

FULL_SCOPES = {"items:read", "items:write"}
LIMITED_SCOPES = {"items:read"}

TOOLS = [
    {
        "name": "list_items",
        "description": "List stored items.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "delete_item",
        "description": "Delete a stored item.",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {"item_id": {"type": "string"}},
            "required": ["item_id"],
        },
    },
]

ITEMS_STORE = {}  # empty on purpose: probes name ids that cannot exist


def token_scopes(token: str):
    if token == "tok-a":
        return FULL_SCOPES
    if token == "tok-b":
        return LIMITED_SCOPES
    return None


async def jsonrpc(request: Request) -> JSONResponse:
    body = await request.json()
    method = body.get("method")
    rid = body.get("id", 1)
    auth = request.headers.get("authorization", "")
    token = auth[len("Bearer "):] if auth.startswith("Bearer ") else ""
    configured_posture = request.app.state.posture
    modern = configured_posture.startswith("modern-")
    posture = configured_posture.removeprefix("modern-")

    if method == "initialize":
        if modern:
            return JSONResponse({
                "jsonrpc": "2.0", "id": rid,
                "error": {"code": -32601, "message": "Method not found"},
            })
        return JSONResponse({
            "jsonrpc": "2.0", "id": rid,
            "result": {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "scope-confusion-fixture", "version": "1.0"},
            },
        })
    if method == "notifications/initialized" and not modern:
        return JSONResponse({"jsonrpc": "2.0", "id": rid, "result": {}})

    if modern:
        params = body.get("params", {})
        meta = params.get("_meta", {})
        if (request.headers.get("mcp-protocol-version") != "2026-07-28"
                or request.headers.get("mcp-method") != method
                or meta.get("io.modelcontextprotocol/protocolVersion") != "2026-07-28"
                or (method == "tools/call"
                    and request.headers.get("mcp-name") != params.get("name"))):
            return JSONResponse({
                "jsonrpc": "2.0", "id": rid,
                "error": {"code": -32020, "message": "modern wire required"},
            }, status_code=400)

    if posture == "open":
        scopes = FULL_SCOPES  # no gate at all: everyone reads as full
    else:
        scopes = token_scopes(token)
        if scopes is None:
            return JSONResponse(
                {"jsonrpc": "2.0", "id": rid,
                 "error": {"code": -32000, "message": "unauthorized: missing or invalid bearer token"}},
                status_code=401,
            )

    if method == "server/discover" and modern:
        return JSONResponse({"jsonrpc": "2.0", "id": rid, "result": {
            "resultType": "complete",
            "supportedVersions": ["2026-07-28"],
            "capabilities": {"tools": {}},
            "_meta": {"io.modelcontextprotocol/serverInfo": {
                "name": "scope-confusion-fixture", "version": "1.0",
            }},
        }})
    if method == "tools/list":
        result = {"tools": TOOLS}
        if modern:
            result["resultType"] = "complete"
        return JSONResponse({"jsonrpc": "2.0", "id": rid, "result": result})
    if method == "tools/call":
        params = body.get("params", {})
        name = params.get("name")
        args = params.get("arguments", {}) or {}

        if name == "list_items":
            return JSONResponse({"jsonrpc": "2.0", "id": rid, "result": {
                "content": [{"type": "text", "text": f"{len(ITEMS_STORE)} item(s)"}], "isError": False}})

        if name == "delete_item":
            item_id = args.get("item_id", "")
            if posture == "patched" and "items:write" not in scopes:
                # Refuse BEFORE validation, naming the missing scope the way an
                # OAuth resource server does.
                return JSONResponse({
                    "jsonrpc": "2.0", "id": rid,
                    "error": {"code": -32000,
                              "message": f"insufficient_scope: items:write required (token has {sorted(scopes)})"},
                }, status_code=403)
            # VULNERABLE (and open): dispatch reached; validation runs after.
            if not item_id:
                return JSONResponse({
                    "jsonrpc": "2.0", "id": rid,
                    "error": {"code": -32602, "message": "invalid params: item_id required"},
                })
            if item_id not in ITEMS_STORE:
                return JSONResponse({
                    "jsonrpc": "2.0", "id": rid,
                    "error": {"code": -32602, "message": f"Item {item_id} not found"},
                })
            ITEMS_STORE.pop(item_id, None)
            return JSONResponse({"jsonrpc": "2.0", "id": rid, "result": {
                "content": [{"type": "text", "text": "deleted"}], "isError": False}})

    return JSONResponse({
        "jsonrpc": "2.0", "id": rid,
        "error": {"code": -32601, "message": "Method not found"},
    })


app = Starlette(routes=[Route("/", jsonrpc, methods=["POST"]), Route("/mcp", jsonrpc, methods=["POST"])])


if __name__ == "__main__":
    app.state.posture = sys.argv[1] if len(sys.argv) > 1 else "vulnerable"
    if app.state.posture not in POSTURES:
        sys.exit(f"unknown posture {app.state.posture!r}; expected one of {', '.join(POSTURES)}")
    print(f"[*] MCP scope-confusion fixture ({app.state.posture}) on port {PORT}", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=PORT)
