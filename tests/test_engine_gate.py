"""Engine Gate: cause-separated evidence tests for CONS-01's stdio engine decision.

This is a PERMANENT regression guard, not a throwaway migration script. It
separates the engine-gate's two possible failure causes into independent
tests with distinct remedies:

  - ``test_registry_stdio_output_matches_frozen_golden`` /
    ``test_registry_http_output_matches_frozen_golden``: registry.py's
    output, on the fastmcp engine for each transport, must equal the frozen
    golden contract. FAILURE HERE MEANS registry.py IS WRONG -- fix it,
    never fall back on this cause, never record a decision.
  - ``test_stdio_registration_has_50_tools``: the stdio surface keeps its
    50-tool count. (The SDK-engine comparison was retired in Phase 13: mcp 2
    removed the SDK's bundled FastMCP; fastmcp is the single engine.)

Golden immutability is enforced independently of git-diff windows via
embedded SHA-256 hashes -- an accidentally regenerated-and-committed
fixture fails these forever, not just within one commit's diff.

Runtime/protocol compatibility on the REAL, selected-engine production
server (not just fake-tools schema snapshots) is proven by the
``test_real_stdio_server_*`` tests appended in Task 3.
"""
import asyncio
import hashlib
import json
import types
from functools import lru_cache
from typing import Any, Dict, Tuple
from unittest.mock import AsyncMock, MagicMock

from fastmcp import Client
from fastmcp import FastMCP as PrefectFastMCP
from mcp_types import TextContent

from src.fortigate_mcp.registry import register_tools
from src.fortigate_mcp.server import FortiGateMCPServer
from tests.test_tool_schema_snapshot import HTTP_GOLDEN, STDIO_GOLDEN, _normalize_schema

# Computed from the committed fixtures (originally Phase 3 Plan 03; resynced
# in Phase 15 and Phase 16 when the goldens were deliberately regenerated, the
# latter to the final 47/48 v1.2 surface) -- if either assertion below fails at creation time, the
# goldens changed outside a sanctioned regeneration and the byte-frozen
# contract is broken.
# Superseded (v1.2 / 47-48 tools, before list_zones + list_dhcp_servers, issue #9):
#   STDIO "785809c6c92bca57035095d4d7cb5c6010901497fb6c626d28a2d81aa362f999"
#   HTTP  "63104b1a3874ad264117477a9acdc4e297f1014b460dd4f510a5d919de8fdeea"
# Regeneration was additive only (0 removed, 0 changed, 2 added per transport).
# Superseded (52 unique / 49-50 tools, before policy_lookup):
#   STDIO "3df0d7ac036d0b5037ad2bbf4a083f71a6d3907502d0568f55ab8290c9cdcf2d"
#   HTTP  "f59efb88cd948a292dc7db4ef1b4f7569dcb877b709569c8c8cdb29cee439ea8"
# Regeneration was additive only (0 removed, 0 changed, 1 added per transport).
STDIO_GOLDEN_SHA256 = "0bd63653e28b5c0efd5e9528350f588fd729ac1ae9372aaaf1cfeb4c7c9ba78f"
HTTP_GOLDEN_SHA256 = "f068879e479cb1990def86c93ade5c3b42448dc11a820b64ad4ec03682ba68f3"


def _fake_tools():
    """Lightweight fake `tools` object, identical in shape to test_registry.py's
    (duplicated locally on purpose -- no cross-import between test files)."""
    fake = types.SimpleNamespace(
        device_tools=MagicMock(),
        firewall_tools=MagicMock(),
        network_tools=MagicMock(),
        routing_tools=MagicMock(),
        virtual_ip_tools=MagicMock(),
        security_tools=MagicMock(),
        admin_tools=MagicMock(),
        fortigate_manager=MagicMock(devices={}, failed_devices={}),
        # allow_writes=True: this file proves engine/schema equivalence, not
        # gating semantics (owned by tests/test_write_gate.py).
        config=types.SimpleNamespace(
            server=types.SimpleNamespace(
                name="test", version="1.0.0", host="0.0.0.0", port=8814, allow_writes=True
            )
        ),
        host="127.0.0.1",
        port=8814,
        path="/fortigate-mcp",
        _tests_passed=None,
        logger=MagicMock(),
    )

    # get_policy_detail_async is awaited -- MUST be an AsyncMock, not a plain
    # MagicMock attribute (not awaitable, raises TypeError).
    fake.firewall_tools.get_policy_detail_async = AsyncMock(
        return_value=[TextContent(type="text", text="SENTINEL-async")]
    )

    return fake


def _prefect_stdio_snapshot() -> Dict[str, Dict[str, Any]]:
    """stdio registration on fastmcp.FastMCP.

    fastmcp>=3.2.0 removed the dict-returning ``get_tools()`` in favor of
    the public ``list_tools()`` -> ``list[FunctionTool]``.
    """
    mcp = PrefectFastMCP("engine-gate-prefect-stdio")
    register_tools(mcp, _fake_tools(), transport="stdio")

    async def _get() -> Dict[str, Any]:
        tools = await mcp.list_tools()
        return {tool.name: tool.to_mcp_tool() for tool in tools}

    mcp_tools = asyncio.run(_get())
    return {name: {"inputSchema": _normalize_schema(t.input_schema)} for name, t in mcp_tools.items()}


def _prefect_http_snapshot() -> Dict[str, Dict[str, Any]]:
    """(c) http registration on fastmcp.FastMCP (unchanged by this plan)."""
    mcp = PrefectFastMCP("engine-gate-prefect-http")
    register_tools(mcp, _fake_tools(), transport="http")

    async def _get() -> Dict[str, Any]:
        tools = await mcp.list_tools()
        return {tool.name: tool.to_mcp_tool() for tool in tools}

    mcp_tools = asyncio.run(_get())
    return {name: {"inputSchema": _normalize_schema(t.input_schema)} for name, t in mcp_tools.items()}


@lru_cache(maxsize=1)
def _snapshots() -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    """Build the stdio/http registry-driven snapshots once per session."""
    return _prefect_stdio_snapshot(), _prefect_http_snapshot()


def _load_golden(path) -> Dict[str, Dict[str, Any]]:
    return json.loads(path.read_text())


# --- Golden immutability guards ----------------------------------------------


def test_stdio_golden_sha256_frozen() -> None:
    assert hashlib.sha256(STDIO_GOLDEN.read_bytes()).hexdigest() == STDIO_GOLDEN_SHA256


def test_http_golden_sha256_frozen() -> None:
    assert hashlib.sha256(HTTP_GOLDEN.read_bytes()).hexdigest() == HTTP_GOLDEN_SHA256


# --- Cause-separated gate tests -----------------------------------------------


def test_registry_stdio_output_matches_frozen_golden() -> None:
    """FAILURE = registry.py bug. Fix registry.py; do NOT fall back; do NOT record a decision."""
    prefect_stdio, _ = _snapshots()
    assert prefect_stdio == _load_golden(STDIO_GOLDEN)


def test_registry_http_output_matches_frozen_golden() -> None:
    """FAILURE = registry.py bug (http transport). Fix registry.py; do NOT fall back; do NOT record a decision."""
    _, prefect_http = _snapshots()
    assert prefect_http == _load_golden(HTTP_GOLDEN)


def test_stdio_registration_has_50_tools() -> None:
    prefect_stdio, _ = _snapshots()
    assert len(prefect_stdio) == 50


# --- Runtime compatibility on the REAL, selected-engine production server --
# (Schema equality proves shape, not behavior -- these prove a full
# in-memory MCP session against the actual FortiGateMCPServer object.)


def test_real_stdio_server_serves_full_mcp_session(tmp_config_path) -> None:
    """A real FortiGateMCPServer serves a full in-memory MCP session: initialize,
    list_tools matching the frozen stdio golden's name set, and a sync tool call."""

    async def _run():
        server = FortiGateMCPServer(tmp_config_path)
        async with Client(server.mcp) as client:
            tools = await client.list_tools()
            assert len(tools) == 50
            assert {t.name for t in tools} == set(json.loads(STDIO_GOLDEN.read_text()).keys())

            result = await client.call_tool("list_devices", {})
            assert "default" in result.content[0].text

    asyncio.run(_run())


def test_real_stdio_server_dict_payload_roundtrip(tmp_config_path, monkeypatch) -> None:
    """A dict-payload create tool round-trips through the same real session,
    proving runtime dispatch (not just schema equality) on the selected engine."""
    # create_static_route is a write tool: this real server's ServerConfig
    # now defaults allow_writes=False (SEC-01), so the env override is
    # required for this round-trip to reach the mocked target at all.
    monkeypatch.setenv("FORTIGATE_MCP_ALLOW_WRITES", "1")

    async def _run():
        server = FortiGateMCPServer(tmp_config_path)
        mock_create = MagicMock(return_value=[TextContent(type="text", text="SENTINEL-route")])
        monkeypatch.setattr(server.routing_tools, "create_static_route_from_payload", mock_create)

        route_data = {"dst": "10.0.0.0/24", "gateway": "10.0.0.1", "distance": 10}
        async with Client(server.mcp) as client:
            result = await client.call_tool(
                "create_static_route", {"device_id": "default", "route_data": route_data}
            )

        mock_create.assert_called_once_with("default", route_data, None)
        assert result.content[0].text == "SENTINEL-route"

    asyncio.run(_run())
