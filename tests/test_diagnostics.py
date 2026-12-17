"""Wire contracts, validation, redaction and dispatch gates for diagnostics."""
import base64
import json
import types
from unittest.mock import MagicMock

import httpx
import pytest
import respx
from fastmcp import Client, FastMCP

from src.fortigate_mcp.config.models import AuthConfig, FortiGateDeviceConfig
from src.fortigate_mcp.core.fortigate import FortiGateAPI, FortiGateAPIError, FortiGateManager
from src.fortigate_mcp.diagnostics import MAX_CAPTURE_BYTES, ROUTING_PROTOCOLS
from src.fortigate_mcp.registry import register_tools
from src.fortigate_mcp.tools.diagnostics import DiagnosticTools

BASE = "https://198.51.100.10:443/api/v2"
PCAP = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")


@pytest.fixture
def manager():
    return FortiGateManager({
        "madrid": FortiGateDeviceConfig(host="198.51.100.10", api_token="test-token"),
        "toronto": FortiGateDeviceConfig(host="198.51.100.20", api_token="other-token"),
    }, AuthConfig())


@pytest.fixture
def api(manager):
    return manager.get_device("madrid")


@respx.mock
def test_log_filters_paging_and_device_scope(manager):
    filters = ["srcip==192.0.2.1", "_metadata.timestamp>=1724740200000"]
    route = respx.get(BASE + "/log/disk/traffic/forward").respond(
        200, json={"results": [{"srcip": "192.0.2.1"}] * 3})
    result = DiagnosticTools(manager).read_firewall_logs(
        "madrid", source="disk", limit=2, offset=4, filters=filters, vdom="branch")
    payload = json.loads(result[0].text)
    assert payload["device_id"] == "madrid" and payload["vdom"] == "branch"
    assert payload["data"]["returned"] == 2 and payload["data"]["next_offset"] == 6
    params = route.calls.last.request.url.params
    assert params.get_list("filter") == filters
    assert params["start"] == "4" and params["rows"] == "2" and params["vdom"] == "branch"
    assert route.calls.last.request.headers["Authorization"] == "Bearer test-token"


@pytest.mark.parametrize("kwargs", [
    {"source": "../cmdb"}, {"log_type": "../cmdb"}, {"subtype": "../system"},
    {"limit": 0}, {"limit": 501}, {"limit": True}, {"offset": -1},
    {"filters": ["x\ny"]}, {"filters": [""]}, {"filters": ["x"] * 11},
])
@respx.mock
def test_invalid_logs_make_no_request(api, kwargs):
    with pytest.raises(ValueError):
        api.get_firewall_logs(**kwargs)
    assert not respx.calls


@respx.mock
def test_logs_empty_and_unexpected_response(api):
    route = respx.get(BASE + "/log/memory/traffic/forward")
    route.respond(200, json={"results": []})
    assert api.get_firewall_logs()["next_offset"] is None
    route.respond(200, json={"status": "error"})
    with pytest.raises(FortiGateAPIError):
        api.get_firewall_logs()


@pytest.mark.parametrize("protocol", ROUTING_PROTOCOLS)
@respx.mock
def test_routing_protocols_nested_secrets(manager, protocol):
    route = respx.get(BASE + f"/cmdb/router/{protocol}").respond(200, json={
        "results": {"router-id": "192.0.2.1", "neighbor": [
            {"ip": "192.0.2.2", "password": "secret-bgp", "authentication-key": "secret-ospf",
             "md5-keys": [{"key-string": "secret-md5"}], "auth-string": "secret-rip",
             "auth-password-l1": "secret-isis1", "auth-password-l2": "secret-isis2",
             "ipsec-keys": [{"auth-key": "secret-auth", "enc-key": "secret-enc"}]}]}})
    text = DiagnosticTools(manager).get_dynamic_routing_config("madrid", protocol, "branch")[0].text
    assert "192.0.2.2" in text and "***REDACTED***" in text
    assert "secret-" not in text
    assert route.calls.last.request.url.params["vdom"] == "branch"


@respx.mock
def test_invalid_protocol_and_vdom_rejected(api):
    with pytest.raises(ValueError):
        api.get_dynamic_routing_config("../../system/admin")
    with pytest.raises(ValueError):
        api.get_dynamic_routing_config("bgp", vdom="../root")
    assert not respx.calls


@respx.mock
def test_capture_workflow(api):
    inventory = respx.get(BASE + "/service/sniffer").respond(200, json={"results": []})
    schemas = respx.get(BASE + "/service/sniffer/schemas").respond(200, json={"results": {"remaining-capacity": 5}})
    start = respx.post(BASE + "/service/sniffer/start").respond(200, json={"results": {"id": "trace-1", "status": "success"}})
    stop = respx.post(BASE + "/service/sniffer/stop").respond(200, json={"results": {"status": "success"}})
    download = respx.post(BASE + "/service/sniffer/download").respond(200, content=PCAP)
    assert api.get_packet_capture_capabilities(vdom="branch")["results"]["remaining-capacity"] == 5
    api.start_packet_capture("trace-1", "wan1", 20, "192.0.2.1", 443, 6, "branch")
    body = json.loads(start.calls.last.request.content)
    assert body == {"id": "trace-1", "name": "trace-1", "interface": "wan1", "count": "20",
                    "verbosity": "3", "filters": {"net": "192.0.2.1/32", "port": "443", "protocol": "6"}}
    api.stop_packet_capture("trace-1", "branch")
    data = api.download_packet_capture("trace-1", "branch")
    assert base64.b64decode(data["data"]) == PCAP and data["size_bytes"] == len(PCAP)
    for route in (inventory, schemas, start, stop, download):
        assert route.calls.last.request.url.params["vdom"] == "branch"
        assert route.calls.last.request.headers["Authorization"] == "Bearer test-token"
    assert json.loads(stop.calls.last.request.content) == {"id": "trace-1"}
    assert json.loads(download.calls.last.request.content) == {"id": "trace-1"}


@pytest.mark.parametrize("kwargs", [
    {"capture_id": "../x"}, {"interface": "wan1; reboot"}, {"count": 0},
    {"count": 1001}, {"count": True}, {"network": "x; reboot"},
    {"port": 65536}, {"protocol": 256},
])
@respx.mock
def test_invalid_capture_rejected_without_request(api, kwargs):
    args = dict(capture_id="trace-1", interface="wan1", network="192.0.2.1") | kwargs
    with pytest.raises(ValueError):
        api.start_packet_capture(**args)
    assert not respx.calls


@respx.mock
def test_unfiltered_or_duplicate_capture_rejected(api):
    with pytest.raises(ValueError):
        api.start_packet_capture("trace-1", "wan1")
    inventory = respx.get(BASE + "/service/sniffer").respond(200, json={"results": [{"id": "trace-1"}]})
    with pytest.raises(ValueError, match="already exists"):
        api.start_packet_capture("trace-1", "wan1", network="192.0.2.1")
    assert len(respx.calls) == 1 and inventory.called


@pytest.mark.parametrize("content", [b'{"status":"error"}', b"<html>login</html>", b"", PCAP + b"x" * MAX_CAPTURE_BYTES])
@respx.mock
def test_capture_download_rejects_invalid_and_oversized_data(api, content):
    respx.post(BASE + "/service/sniffer/download").respond(200, content=content)
    with pytest.raises(FortiGateAPIError):
        api.download_packet_capture("trace-1")


@pytest.mark.parametrize("status", [401, 403, 404, 500])
@respx.mock
def test_api_errors_are_not_empty_success(manager, status):
    respx.get(BASE + "/cmdb/router/bgp").respond(status, json={"error": "denied"})
    result = DiagnosticTools(manager).get_dynamic_routing_config("madrid", "bgp")[0].text
    assert "error" in result.lower() or "failed" in result.lower()
    respx.post(BASE + "/service/sniffer/download").respond(status, content=b"test-token")
    with pytest.raises(FortiGateAPIError) as exc:
        manager.get_device("madrid").download_packet_capture("trace-1")
    assert exc.value.status_code == status and "test-token" not in str(exc.value)


@pytest.mark.parametrize("transport", ["stdio", "http"])
@pytest.mark.parametrize("allowed", [False, True])
async def test_capture_dispatch_gate_and_new_readers(manager, transport, allowed, monkeypatch):
    monkeypatch.delenv("FORTIGATE_MCP_ALLOW_WRITES", raising=False)
    diagnostics = MagicMock(spec=DiagnosticTools)
    from mcp_types import TextContent
    for name in ("start_packet_capture", "stop_packet_capture", "read_firewall_logs",
                 "get_dynamic_routing_config", "list_packet_captures",
                 "get_packet_capture_capabilities", "download_packet_capture"):
        getattr(diagnostics, name).return_value = [TextContent(type="text", text="ok")]
    holder = types.SimpleNamespace(diagnostic_tools=diagnostics,
                                  config=types.SimpleNamespace(server=types.SimpleNamespace(allow_writes=allowed)))
    mcp = FastMCP("diagnostics-test")
    register_tools(mcp, holder, transport)
    async with Client(mcp) as client:
        for name, args in [
            ("read_firewall_logs", {"device_id": "madrid"}),
            ("get_dynamic_routing_config", {"device_id": "madrid", "protocol": "bgp"}),
            ("list_packet_captures", {"device_id": "madrid"}),
            ("get_packet_capture_capabilities", {"device_id": "madrid"}),
            ("download_packet_capture", {"device_id": "madrid", "capture_id": "trace-1"}),
        ]:
            result = await client.call_tool(name, args, raise_on_error=False)
            assert not result.is_error
            getattr(diagnostics, name).assert_called_once()
        for name, args in [
            ("start_packet_capture", {"device_id": "madrid", "capture_id": "trace-1", "interface": "wan1", "port": 443}),
            ("stop_packet_capture", {"device_id": "madrid", "capture_id": "trace-1"}),
        ]:
            result = await client.call_tool(name, args, raise_on_error=False)
            assert result.is_error is not allowed
            assert getattr(diagnostics, name).call_count == int(allowed)
