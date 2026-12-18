"""Tests for the policy_lookup tool (monitor/firewall/policy-lookup)."""
import httpx
import pytest
import respx

from src.fortigate_mcp.config.models import AuthConfig, FortiGateDeviceConfig
from src.fortigate_mcp.core.fortigate import FortiGateAPI, FortiGateManager
from src.fortigate_mcp.tools.monitor import MonitorTools
from src.fortigate_mcp.validation import validate_policy_lookup

BASE_URL = "https://198.51.100.10:443/api/v2"
LOOKUP = "/monitor/firewall/policy-lookup"
ROUTE = "/monitor/router/lookup"
SETTINGS = "/cmdb/system/settings"
NOT_SUPPORTED = "not supported on this FortiOS version"

MATCH = {"results": {"match": True, "policy_id": 164, "matched_policy_type": "policy",
                     "policy_action": "accept"}}
POLICY = {"results": [{
    "policyid": 164, "name": "ALLOW-APP", "status": "enable", "action": "accept",
    "srcintf": [{"name": "port2"}], "dstintf": [{"name": "port1"}],
    "srcaddr": [{"name": "NET-APP"}], "dstaddr": [{"name": "GRP-DB"}, {"name": "H-DB-01"}],
    "service": [{"name": "TCP-6000-12000"}], "schedule": "always", "nat": "disable",
    "comments": "CHANGE-1",
}]}


def _manager():
    config = FortiGateDeviceConfig(host="198.51.100.10", api_token="test-token-not-real",
                                   vdom="root")
    manager = FortiGateManager(
        {}, AuthConfig(require_auth=False, api_tokens=[], allowed_origins=["*"])
    )
    manager.devices["test_device"] = FortiGateAPI("test_device", config)
    return manager


def _router(mode="profile-based"):
    router = respx.mock(base_url=BASE_URL, assert_all_called=False, assert_all_mocked=True)
    router.get(SETTINGS).mock(
        return_value=httpx.Response(200, json={"results": {"ngfw-mode": mode}})
    )
    return router


def _params(router, path):
    """Query parameters of the calls to `path` (read inside the router context:
    respx clears the recorded calls on exit)."""
    return [dict(c.request.url.params) for c in router.calls
            if c.request.url.path.endswith(path)]


def _policy_calls(router):
    return [c for c in router.calls if "/cmdb/firewall/" in c.request.url.path]


class TestValidatePolicyLookup:
    def test_tcp_flow(self):
        params = validate_policy_lookup("10.0.0.1", "10.0.0.2", "tcp", 443, 40000, "port2")
        assert params == {"sourceip": "10.0.0.1", "dest": "10.0.0.2", "protocol": "6",
                          "destport": "443", "sourceport": "40000", "srcintf": "port2"}

    def test_protocol_numbers_and_icmp(self):
        assert validate_policy_lookup("10.0.0.1", "10.0.0.2", "UDP", 53)["protocol"] == "17"
        assert validate_policy_lookup("10.0.0.1", "10.0.0.2", 47)["protocol"] == "47"
        icmp = validate_policy_lookup("10.0.0.1", "10.0.0.2", "icmp")
        assert icmp["protocol"] == "1"
        assert icmp["icmptype"] == "8" and icmp["icmpcode"] == "0"
        assert "destport" not in icmp

    def test_ipv6(self):
        params = validate_policy_lookup("2001:db8::1", "2001:db8::2", "tcp", 443)
        assert params["ipv6"] == "true" and params["dest"] == "2001:db8::2"

    @pytest.mark.parametrize("args, field", [
        (("10.0.0.300", "10.0.0.2", "tcp", 443), "source_ip"),
        (("10.0.0.1", "host.example", "tcp", 443), "destination_ip"),
        (("10.0.0.0/24", "10.0.0.2", "tcp", 443), "source_ip"),
        (("10.0.0.1", "2001:db8::2", "tcp", 443), "same IP version"),
        (("10.0.0.1", "10.0.0.2", "gre", 443), "protocol"),
        (("10.0.0.1", "10.0.0.2", 0, None), "protocol"),
        (("10.0.0.1", "10.0.0.2", "tcp", None), "destination_port is required"),
        (("10.0.0.1", "10.0.0.2", "sctp", None), "destination_port is required"),
        (("10.0.0.1", "10.0.0.2", "tcp", 70000), "destination_port"),
        (("10.0.0.1", "10.0.0.2", "tcp", True), "destination_port"),
        (("10.0.0.1", "10.0.0.2", "tcp", 443, 0), "source_port"),
        (("10.0.0.1", "10.0.0.2", "tcp", 443, None, "port1\r\nX"), "source_interface"),
    ])
    def test_rejections_name_the_field(self, args, field):
        with pytest.raises(ValueError) as exc:
            validate_policy_lookup(*args)
        assert field in str(exc.value)
        assert "\r\n" not in str(exc.value)


class TestPolicyLookupTool:
    def setup_method(self):
        self.tools = MonitorTools(_manager())

    def test_match_with_source_interface_renders_policy(self):
        with _router() as router:
            router.get(LOOKUP).mock(return_value=httpx.Response(200, json=MATCH))
            router.get("/cmdb/firewall/policy/164").mock(
                return_value=httpx.Response(200, json=POLICY)
            )
            text = self.tools.policy_lookup(
                "test_device", "10.193.10.5", "10.115.38.57", "tcp", 6013,
                source_interface="port2",
            )[0].text
            assert _params(router, LOOKUP) == [{
                "srcintf": "port2", "sourceip": "10.193.10.5", "dest": "10.115.38.57",
                "protocol": "6", "destport": "6013", "vdom": "root",
            }]
            assert not _params(router, ROUTE)
        assert "Flow: tcp 10.193.10.5 -> 10.115.38.57:6013" in text
        assert "Ingress interface: port2" in text and "derived" not in text
        assert "Result: policy 164 (policy), action accept" in text
        assert "Policy 164: ALLOW-APP" in text
        assert "Interfaces: port2 -> port1" in text
        assert "Destination: GRP-DB, H-DB-01" in text
        assert "Service: TCP-6000-12000" in text
        assert "Comments: CHANGE-1" in text

    def test_source_interface_derived_from_route(self):
        with _router() as router:
            router.get(ROUTE).mock(return_value=httpx.Response(200, json={"results": {
                "success": True, "network": "10.193.0.0/17", "gateway": "10.210.201.17",
                "interface": "port2"}}))
            router.get(LOOKUP).mock(return_value=httpx.Response(200, json=MATCH))
            router.get("/cmdb/firewall/policy/164").mock(
                return_value=httpx.Response(200, json=POLICY)
            )
            text = self.tools.policy_lookup(
                "test_device", "10.193.10.5", "10.115.38.57", destination_port=6013
            )[0].text
            assert _params(router, ROUTE) == [{"destination": "10.193.10.5", "vdom": "root"}]
            assert _params(router, LOOKUP)[0]["srcintf"] == "port2"
        assert "Ingress interface: port2 (derived from 10.193.0.0/17" in text
        assert "via 10.210.201.17" in text and "symmetric routing assumed" in text

    def test_route_without_interface_asks_for_source_interface(self):
        with _router() as router:
            router.get(ROUTE).mock(
                return_value=httpx.Response(200, json={"results": {"success": False}})
            )
            text = self.tools.policy_lookup(
                "test_device", "10.193.10.5", "10.115.38.57", "tcp", 443
            )[0].text
            assert len(_params(router, ROUTE)) == 1
            assert not _params(router, LOOKUP)
        assert "pass source_interface" in text

    def test_ha_secondary_empty_route_asks_for_source_interface(self):
        # Real response of an HA secondary unit (FortiOS 7.4): empty results.
        with _router() as router:
            router.get(ROUTE).mock(return_value=httpx.Response(200, json={"results": {}}))
            text = self.tools.policy_lookup(
                "test_device", "10.193.10.5", "10.115.38.57", "tcp", 6013
            )[0].text
            assert len(_params(router, ROUTE)) == 1
            assert not _params(router, LOOKUP)
        assert "HA secondary" in text and "pass source_interface" in text

    def test_route_lookup_404_asks_for_source_interface(self):
        with _router() as router:
            router.get(ROUTE).mock(return_value=httpx.Response(404, json={}))
            text = self.tools.policy_lookup(
                "test_device", "10.193.10.5", "10.115.38.57", "tcp", 443
            )[0].text
            assert len(_params(router, ROUTE)) == 1
            assert not _params(router, LOOKUP)
        assert "pass source_interface" in text
        assert NOT_SUPPORTED not in text

    def test_route_interface_is_validated(self):
        with _router() as router:
            router.get(ROUTE).mock(return_value=httpx.Response(
                200, json={"results": {"success": True, "interface": "port1\r\nX"}}
            ))
            text = self.tools.policy_lookup(
                "test_device", "10.193.10.5", "10.115.38.57", "tcp", 443
            )[0].text
            assert len(_params(router, ROUTE)) == 1
            assert not _params(router, LOOKUP)
        assert "\r\nX" not in text and "interface" in text

    def test_no_match_is_implicit_deny_without_detail_call(self):
        with _router() as router:
            router.get(LOOKUP).mock(
                return_value=httpx.Response(200, json={"results": {"match": False}})
            )
            text = self.tools.policy_lookup(
                "test_device", "10.0.0.1", "10.0.0.2", "udp", 53, source_interface="port1"
            )[0].text
            assert len(_params(router, LOOKUP)) == 1
            assert not _policy_calls(router)
        assert "implicit deny" in text

    def test_policy_zero_is_implicit_deny(self):
        with _router() as router:
            router.get(LOOKUP).mock(return_value=httpx.Response(
                200, json={"results": {"match": True, "policy_id": 0, "policy_action": "deny"}}
            ))
            text = self.tools.policy_lookup(
                "test_device", "10.0.0.1", "10.0.0.2", "tcp", 22, source_interface="port1"
            )[0].text
            assert len(_params(router, LOOKUP)) == 1
            assert not _policy_calls(router)
        assert "implicit deny" in text

    def test_device_not_evaluating_is_reported(self):
        with _router() as router:
            router.get(LOOKUP).mock(return_value=httpx.Response(
                200, json={"results": {"success": False, "error_code": -3}}
            ))
            text = self.tools.policy_lookup(
                "test_device", "10.0.0.1", "10.0.0.2", "tcp", 22, source_interface="port9"
            )[0].text
        assert "did not evaluate the flow" in text
        assert "error_code=-3" in text and "implicit deny" not in text

    def test_icmp_sends_echo_request(self):
        with _router() as router:
            router.get(LOOKUP).mock(return_value=httpx.Response(200, json={"results": {}}))
            text = self.tools.policy_lookup(
                "test_device", "10.0.0.1", "10.0.0.2", "icmp", source_interface="port1"
            )[0].text
            params = _params(router, LOOKUP)[0]
        assert params["protocol"] == "1" and params["icmptype"] == "8"
        assert params["icmpcode"] == "0" and "destport" not in params
        assert "Flow: icmp 10.0.0.1 -> 10.0.0.2" in text and "echo request" in text

    def test_ipv6_route_and_lookup(self):
        with _router() as router:
            router.get(ROUTE).mock(return_value=httpx.Response(
                200, json={"results": {"success": True, "interface": "port3"}}
            ))
            router.get(LOOKUP).mock(return_value=httpx.Response(200, json={"results": {}}))
            self.tools.policy_lookup("test_device", "2001:db8::1", "2001:db8::2", "tcp", 443)
            assert _params(router, ROUTE)[0]["ipv6"] == "true"
            lookup = _params(router, LOOKUP)[0]
        assert lookup["ipv6"] == "true" and lookup["srcintf"] == "port3"

    def test_policy_based_vdom_reads_security_policy(self):
        with _router("policy-based") as router:
            router.get(LOOKUP).mock(return_value=httpx.Response(200, json=MATCH))
            detail = router.get("/cmdb/firewall/security-policy/164").mock(
                return_value=httpx.Response(200, json=POLICY)
            )
            text = self.tools.policy_lookup(
                "test_device", "10.0.0.1", "10.0.0.2", "tcp", 443, source_interface="port2"
            )[0].text
            assert detail.called
        assert "Policy 164: ALLOW-APP" in text

    def test_detail_failure_keeps_the_verdict(self):
        with _router() as router:
            router.get(LOOKUP).mock(return_value=httpx.Response(200, json=MATCH))
            router.get("/cmdb/firewall/policy/164").mock(
                return_value=httpx.Response(403, json={})
            )
            text = self.tools.policy_lookup(
                "test_device", "10.0.0.1", "10.0.0.2", "tcp", 443, source_interface="port2"
            )[0].text
        assert "Result: policy 164 (policy), action accept" in text
        assert "could not be read" in text

    def test_non_firewall_policy_type_skips_detail(self):
        with _router() as router:
            router.get(LOOKUP).mock(return_value=httpx.Response(200, json={"results": {
                "match": True, "policy_id": 7, "matched_policy_type": "proxy",
                "policy_action": "accept"}}))
            text = self.tools.policy_lookup(
                "test_device", "10.0.0.1", "10.0.0.2", "tcp", 443, source_interface="port2"
            )[0].text
            assert len(_params(router, LOOKUP)) == 1
            assert not _policy_calls(router)
        assert "Result: policy 7 (proxy), action accept" in text
        assert "not fetched" in text

    def test_lookup_404_is_not_supported(self):
        with _router() as router:
            router.get(LOOKUP).mock(return_value=httpx.Response(404, json={}))
            text = self.tools.policy_lookup(
                "test_device", "10.0.0.1", "10.0.0.2", "tcp", 443, source_interface="port2"
            )[0].text
        assert NOT_SUPPORTED in text

    def test_invalid_input_never_contacts_device(self):
        with _router() as router:
            text = self.tools.policy_lookup("test_device", "10.0.0.1", "10.0.0.2", "tcp")[0].text
            assert not router.calls
        assert "destination_port is required" in text

    def test_unknown_device(self):
        text = self.tools.policy_lookup("nope", "10.0.0.1", "10.0.0.2", "tcp", 443)[0].text
        assert "not found" in text
