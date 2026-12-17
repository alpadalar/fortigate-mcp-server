"""
FortiGate API management for the MCP server.

This module provides the core FortiGate API integration:
- Device connection management
- Authentication handling
- API session management
- Request/response processing
- Error handling and recovery
"""
import time
import base64
from typing import Dict, Any, Optional, List, cast
import httpx
import json
from pydantic import SecretStr
from ..config.models import FortiGateDeviceConfig, AuthConfig
from ..validation import (
    scrub_secrets,
    validate_interface_name,
    validate_numeric_id,
    validate_object_name,
    validate_vdom,
)
from .logging import get_logger, log_api_call
from ..diagnostics import (
    ROUTING_PROTOCOLS, LOG_SUBTYPES, MAX_CAPTURE_BYTES, bounded_int,
    capture_id as validate_capture_id, capture_filters,
)

class FortiGateAPIError(Exception):
    """Custom exception for FortiGate API errors."""
    
    def __init__(self, message: str, status_code: Optional[int] = None, 
                 device_id: Optional[str] = None):
        super().__init__(message)
        self.status_code = status_code
        self.device_id = device_id

class FortiGateAPI:
    """FortiGate API client for individual device communication.
    
    Handles all HTTP communication with a single FortiGate device:
    - Authentication management
    - Request/response processing
    - Error handling and retries
    - Session management
    """
    
    def __init__(self, device_id: str, config: FortiGateDeviceConfig):
        """Initialize FortiGate API client.
        
        Args:
            device_id: Unique identifier for this device
            config: Device configuration including connection details
        """
        self.device_id = device_id
        self.config = config
        self.logger = get_logger(f"device.{device_id}")
        # vdom -> "profile-based" | "policy-based" (see _get_ngfw_mode)
        self._ngfw_mode_cache: Dict[str, str] = {}

        # SEC-04: explicit opt-out of TLS verification is a deliberate,
        # logged operator/caller choice -- fires at construction time for
        # both config-loaded devices and devices added at runtime, since
        # both paths construct a FortiGateAPI here.
        if not config.verify_ssl:
            self.logger.warning(
                f"Device {device_id}: TLS certificate verification is DISABLED "
                f"(verify_ssl=False) -- this connection is exposed to "
                f"man-in-the-middle tampering"
            )

        # Build base URL (IPv6 literals must be bracketed in the URL authority --
        # a validated host containing ':' can only be an IPv6 literal, since
        # validate_host rejects embedded :port for IPv4/hostnames)
        host_part = f"[{config.host}]" if ":" in config.host else config.host
        self.base_url = f"https://{host_part}:{config.port}/api/v2"

        # Setup authentication headers
        self.headers = {
            "Content-Type": "application/json",
            "Accept": "application/json"
        }

        # Device's own secret set, used ONLY to scrub untrusted error text
        # (CONF-03) -- never used to build the request itself.
        self._own_secrets: set = set()

        if config.api_token:
            self.headers["Authorization"] = f"Bearer {config.api_token.get_secret_value()}"
            self.auth_method = "token"
        elif config.username and config.password:
            self.auth_method = "basic"
            self._basic_auth = (config.username, config.password.get_secret_value())
        else:
            raise ValueError(f"Device {device_id}: Either api_token or username/password must be provided")

        if config.api_token:
            self._own_secrets.add(config.api_token.get_secret_value())
        if config.password:
            self._own_secrets.add(config.password.get_secret_value())

        self.logger.info(f"Initialized FortiGate API client (auth: {self.auth_method})")
    
    def _make_request(
        self,
        method: str,
        endpoint: str,
        params: Optional[Dict] = None,
        data: Optional[Dict] = None,
        vdom: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Make HTTP request to FortiGate API.

        Args:
            method: HTTP method (GET, POST, PUT, DELETE)
            endpoint: API endpoint path (without /api/v2 prefix)
            params: Query parameters
            data: Request body data
            vdom: Virtual Domain (uses device default if not specified)
            extra_headers: Additional request headers (never authentication)
            
        Returns:
            API response as dictionary
            
        Raises:
            FortiGateAPIError: If API request fails
        """
        # Build URL
        url = f"{self.base_url}/{endpoint.lstrip('/')}"

        # Setup parameters
        if not params:
            params = {}
        # None-checked fallback: an explicit "" override must be validated
        # and rejected, never silently swapped for the device default.
        resolved_vdom = self.config.vdom if vdom is None else vdom
        params["vdom"] = validate_vdom(resolved_vdom)
        
        # Setup authentication
        auth = None
        if self.auth_method == "basic":
            auth = self._basic_auth
        
        start_time = time.time()
        
        try:
            with httpx.Client(
                verify=self.config.verify_ssl,
                timeout=self.config.timeout,
                auth=auth,
                follow_redirects=False,
            ) as client:
                response = client.request(
                    method=method,
                    url=url,
                    headers={**(extra_headers or {}), **self.headers},
                    params=params,
                    json=data if data else None
                )
                
                duration_ms = (time.time() - start_time) * 1000
                log_api_call(self.logger, method, endpoint, response.status_code, duration_ms)
                
                # Handle error responses
                if response.status_code >= 400:
                    error_msg = f"API request failed: {response.status_code}"
                    try:
                        error_data = response.json()
                        if "error" in error_data:
                            error_msg += f" - {error_data['error']}"
                    except Exception:
                        error_msg += f" - {response.text}"

                    # error_msg is built from an UNTRUSTED response body -- a
                    # device, proxy, or middlebox can echo the request's
                    # Authorization header back in an error body. Scrub
                    # before this text can reach FortiGateAPIError / MCP output.
                    error_msg = scrub_secrets(error_msg, self._own_secrets)

                    raise FortiGateAPIError(
                        error_msg,
                        status_code=response.status_code,
                        device_id=self.device_id
                    )
                
                # Parse response
                try:
                    return cast(Dict[str, Any], response.json())
                except json.JSONDecodeError:
                    # Some endpoints may return empty responses
                    return {"status": "success"}
                
        except httpx.RequestError as e:
            duration_ms = (time.time() - start_time) * 1000
            log_api_call(self.logger, method, endpoint, None, duration_ms)
            # httpx exception messages can embed request details -- scrub
            # before this text can reach FortiGateAPIError / MCP output.
            raise FortiGateAPIError(
                scrub_secrets(f"Network error: {str(e)}", self._own_secrets),
                device_id=self.device_id
            )
        except FortiGateAPIError:
            # Already scrubbed and well-formed (raised inside the try block
            # above) -- re-raise as-is, do not let the catch-all below
            # re-wrap it.
            raise
        except Exception as e:
            # Catch-all for any exception NOT covered by the two branches
            # above (e.g. an unexpected error from response.json() on the
            # success path, or any future httpx/library exception type that
            # isn't a RequestError subclass). Without this, such an
            # exception would propagate to tools/base.py's
            # `error_msg = str(error)` completely unscrubbed -- that path
            # builds MCP tool-response content directly and has no
            # TokenRedactionFilter fallback (that filter only touches log
            # records, not tool-response content).
            duration_ms = (time.time() - start_time) * 1000
            log_api_call(self.logger, method, endpoint, None, duration_ms)
            raise FortiGateAPIError(
                scrub_secrets(f"Unexpected error: {e}", self._own_secrets),
                device_id=self.device_id,
            )

    def _validated_endpoint(
        self, prefix: str, identifier: str, field_name: str, numeric: bool = False
    ) -> str:
        """Validate `identifier` and build a safe REST path segment.

        Args:
            prefix: fixed, trusted path prefix (e.g. "cmdb/firewall/policy").
            identifier: caller-supplied identifier to validate before
                interpolation into the REST path.
            field_name: caller-facing field name for validator error messages.
            numeric: if True, validate as a numeric ID (policy_id/route_id);
                otherwise validate as an object name (address/service/vip name).

        Returns:
            "{prefix}/{safe_id}" -- safe to interpolate into a REST path.

        Raises:
            ValueError: if `identifier` fails validation.
        """
        safe_id = (
            validate_numeric_id(identifier, field_name)
            if numeric
            else validate_object_name(identifier, field_name)
        )
        return f"{prefix}/{safe_id}"

    def test_connection(self) -> bool:
        """Test connection to FortiGate device.
        
        Returns:
            True if connection successful, False otherwise
        """
        try:
            self.get_system_status()
            return True
        except Exception as e:
            self.logger.error(f"Connection test failed: {e}")
            return False
    
    # System endpoints
    def get_system_status(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get system status information."""
        return self._make_request("GET", "monitor/system/status", vdom=vdom)
    
    def get_system_interface(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get system interface information."""
        return self._make_request("GET", "monitor/system/interface", vdom=vdom)
    
    def get_vdoms(self) -> Dict[str, Any]:
        """Get list of Virtual Domains."""
        return self._make_request("GET", "cmdb/system/vdom")
    
    # Interface endpoints
    def get_interfaces(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get interface configuration."""
        return self._make_request("GET", "cmdb/system/interface", vdom=vdom)
    
    def get_interface_status(self, interface_name: str, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get specific interface status."""
        # Dedicated dot-permitting grammar (VLAN subinterfaces like
        # "port1.100" are valid) -- NOT validate_object_name. Sent via
        # httpx params= (not a raw query string) so it is auto-encoded too.
        safe_name = validate_interface_name(interface_name)
        # monitor/system/interface's filter parameter is `interface_name`, NOT
        # `interface`. FortiOS silently IGNORES unknown query parameters and
        # answers 200 with the full interface set, so the previous
        # `{"interface": ...}` spelling looked like it worked while actually
        # returning every physical port on the device -- the caller's
        # requested name was never applied. Verified live against FortiOS
        # v7.6.7: `interface=VLAN_20` -> 12 physical ports;
        # `interface_name=VLAN_20` -> results {}.
        #
        # include_vlan/include_aggregate are required for the filter to be
        # able to MATCH anything beyond a physical port: this endpoint omits
        # VLAN and aggregate interfaces by default, so
        # `interface_name=VLAN_20` alone answers 200 with an EMPTY results
        # object. Both flags are sent unconditionally -- a caller asking for
        # a specific interface by name always wants that interface resolved,
        # whatever its type. Verified live: `interface_name=VLAN_20` +
        # `include_vlan=true` -> results {"VLAN_20": {...}}.
        return self._make_request(
            "GET",
            "monitor/system/interface",
            params={
                "interface_name": safe_name,
                "include_vlan": "true",
                "include_aggregate": "true",
            },
            vdom=vdom,
        )

    # Firewall policy endpoints
    def _get_ngfw_mode(self, vdom: Optional[str] = None) -> str:
        """Return the vdom's ``ngfw-mode`` ("profile-based" or "policy-based").

        Read from ``cmdb/system/settings`` and cached per vdom for the life of
        this client. Any failure (permissions, network, malformed body) falls
        back to "profile-based" -- the FortiOS default -- and is NOT cached,
        so a transient error does not pin the wrong endpoint.
        """
        # Validate first and outside the try: a malformed (e.g. CR/LF-bearing)
        # vdom raises here and is never logged.
        resolved = validate_vdom(self.config.vdom if vdom is None else vdom)
        cached = self._ngfw_mode_cache.get(resolved)
        if cached is not None:
            return cached
        try:
            response = self._make_request("GET", "cmdb/system/settings", vdom=resolved)
            results = response.get("results") if isinstance(response, dict) else None
            if isinstance(results, list) and results:
                results = results[0]
            mode = results.get("ngfw-mode") if isinstance(results, dict) else None
        except Exception as e:
            self.logger.warning(
                f"Could not read ngfw-mode for vdom {resolved!r}; "
                f"assuming profile-based: {scrub_secrets(repr(str(e)), self._own_secrets)}"
            )
            return "profile-based"
        if mode not in ("profile-based", "policy-based"):
            return "profile-based"
        mode_str = str(mode)
        self._ngfw_mode_cache[resolved] = mode_str
        return mode_str

    def _policy_base(self, vdom: Optional[str] = None) -> str:
        """cmdb path for IPv4 policies: security-policy in NGFW policy-based vdoms."""
        if self._get_ngfw_mode(vdom) == "policy-based":
            return "cmdb/firewall/security-policy"
        return "cmdb/firewall/policy"

    def _policy_endpoint(self, policy_id: str, vdom: Optional[str]) -> str:
        # Validate BEFORE the (possibly network-bound) mode lookup so a
        # malformed id is rejected without any request leaving the client.
        validate_numeric_id(policy_id, "policy_id")
        return self._validated_endpoint(self._policy_base(vdom), policy_id, "policy_id", numeric=True)

    def get_firewall_policies(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get firewall policies."""
        return self._make_request("GET", self._policy_base(vdom), vdom=vdom)
    
    def create_firewall_policy(self, policy_data: Dict[str, Any], vdom: Optional[str] = None) -> Dict[str, Any]:
        """Create new firewall policy."""
        return self._make_request("POST", self._policy_base(vdom), data=policy_data, vdom=vdom)
    
    def update_firewall_policy(self, policy_id: str, policy_data: Dict[str, Any], vdom: Optional[str] = None) -> Dict[str, Any]:
        """Update existing firewall policy."""
        endpoint = self._policy_endpoint(policy_id, vdom)
        return self._make_request("PUT", endpoint, data=policy_data, vdom=vdom)

    def get_firewall_policy_detail(self, policy_id: str, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get detailed information for a specific firewall policy."""
        endpoint = self._policy_endpoint(policy_id, vdom)
        return self._make_request("GET", endpoint, vdom=vdom)

    def delete_firewall_policy(self, policy_id: str, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Delete firewall policy."""
        endpoint = self._policy_endpoint(policy_id, vdom)
        return self._make_request("DELETE", endpoint, vdom=vdom)
    
    # Address object endpoints
    def get_address_objects(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get address objects."""
        return self._make_request("GET", "cmdb/firewall/address", vdom=vdom)
    
    def create_address_object(self, address_data: Dict[str, Any], vdom: Optional[str] = None) -> Dict[str, Any]:
        """Create new address object."""
        return self._make_request("POST", "cmdb/firewall/address", data=address_data, vdom=vdom)
    
    def update_address_object(self, address_name: str, address_data: Dict[str, Any], vdom: Optional[str] = None) -> Dict[str, Any]:
        """Update existing address object."""
        endpoint = self._validated_endpoint("cmdb/firewall/address", address_name, "address_name")
        return self._make_request("PUT", endpoint, data=address_data, vdom=vdom)

    def delete_address_object(self, address_name: str, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Delete address object."""
        endpoint = self._validated_endpoint("cmdb/firewall/address", address_name, "address_name")
        return self._make_request("DELETE", endpoint, vdom=vdom)
    
    # Service object endpoints
    def get_service_objects(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get service objects."""
        return self._make_request("GET", "cmdb/firewall.service/custom", vdom=vdom)
    
    def create_service_object(self, service_data: Dict[str, Any], vdom: Optional[str] = None) -> Dict[str, Any]:
        """Create new service object."""
        return self._make_request("POST", "cmdb/firewall.service/custom", data=service_data, vdom=vdom)
    
    def update_service_object(self, service_name: str, service_data: Dict[str, Any], vdom: Optional[str] = None) -> Dict[str, Any]:
        """Update existing service object."""
        endpoint = self._validated_endpoint("cmdb/firewall.service/custom", service_name, "service_name")
        return self._make_request("PUT", endpoint, data=service_data, vdom=vdom)

    def delete_service_object(self, service_name: str, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Delete service object."""
        endpoint = self._validated_endpoint("cmdb/firewall.service/custom", service_name, "service_name")
        return self._make_request("DELETE", endpoint, vdom=vdom)
    
    # Routing endpoints
    def get_static_routes(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get static routes."""
        return self._make_request("GET", "cmdb/router/static", vdom=vdom)
    
    def create_static_route(self, route_data: Dict[str, Any], vdom: Optional[str] = None) -> Dict[str, Any]:
        """Create new static route."""
        return self._make_request("POST", "cmdb/router/static", data=route_data, vdom=vdom)
    
    def update_static_route(self, route_id: str, route_data: Dict[str, Any], vdom: Optional[str] = None) -> Dict[str, Any]:
        """Update existing static route."""
        endpoint = self._validated_endpoint("cmdb/router/static", route_id, "route_id", numeric=True)
        return self._make_request("PUT", endpoint, data=route_data, vdom=vdom)

    def delete_static_route(self, route_id: str, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Delete static route."""
        endpoint = self._validated_endpoint("cmdb/router/static", route_id, "route_id", numeric=True)
        return self._make_request("DELETE", endpoint, vdom=vdom)

    def get_static_route_detail(self, route_id: str, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get detailed information for a specific static route."""
        endpoint = self._validated_endpoint("cmdb/router/static", route_id, "route_id", numeric=True)
        return self._make_request("GET", endpoint, vdom=vdom)
    
    def get_routing_table(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get routing table."""
        return self._make_request("GET", "monitor/router/ipv4", vdom=vdom)
    
    def _diagnostic_request(self, method: str, endpoint: str, **kwargs: Any) -> Dict[str, Any]:
        """Require structured success; never turn a JSON API error into empty data."""
        response = self._make_request(method, endpoint, **kwargs)
        if not isinstance(response, dict) or "results" not in response:
            raise FortiGateAPIError("Unexpected diagnostic API response: missing results")
        result = response["results"]
        if (
            response.get("status") in ("error", "fail", "failed")
            or response.get("httpStatus") in ("error", "fail", "failed")
            or (isinstance(response.get("status"), int) and response["status"] >= 400)
            or (isinstance(result, dict) and result.get("status") in ("error", "fail", "failed"))
        ):
            raise FortiGateAPIError("FortiGate reported a diagnostic API failure")
        return response

    def get_firewall_logs(
        self, source: str = "memory", log_type: str = "traffic", subtype: str = "forward",
        limit: int = 100, offset: int = 0, filters: Optional[List[str]] = None,
        vdom: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Read one bounded page of FortiOS logs; filters are ANDed by FortiOS."""
        if source not in ("memory", "disk", "fortianalyzer"):
            raise ValueError("source must be memory, disk or fortianalyzer")
        if log_type not in LOG_SUBTYPES or subtype not in LOG_SUBTYPES[log_type]:
            raise ValueError("Unsupported log type/subtype combination")
        bounded_int(limit, "limit", 1, 500)
        bounded_int(offset, "offset", 0, 1000000)
        if filters is not None and (
            not isinstance(filters, list) or len(filters) > 10 or any(
                not isinstance(f, str) or not f.strip() or len(f) > 512
                or any(ord(c) < 32 or ord(c) == 127 for c in f) for f in filters
            )
        ):
            raise ValueError("filters must contain at most 10 non-empty expressions, each at most 512 characters")
        params: Dict[str, Any] = {"rows": limit, "start": offset}
        if filters:
            params["filter"] = filters
        response = self._diagnostic_request(
            "GET", f"log/{source}/{log_type}/{subtype}", params=params, vdom=vdom,
        )
        if not isinstance(response.get("results"), list):
            raise FortiGateAPIError("Unexpected log response: expected a results array; log search may be unavailable or still running")
        entries = response["results"]
        return {
            "results": entries[:limit], "returned": min(len(entries), limit),
            "offset": offset, "limit": limit,
            "next_offset": offset + limit if len(entries) >= limit else None,
            "note": "Filters are evaluated by FortiOS. next_offset is a paging hint, not a total count.",
        }

    def get_dynamic_routing_config(self, protocol: str, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Read a protocol's CMDB configuration, including nested neighbors/areas."""
        if protocol not in ROUTING_PROTOCOLS:
            raise ValueError(f"protocol must be one of {', '.join(ROUTING_PROTOCOLS)}")
        return self._diagnostic_request("GET", f"cmdb/router/{protocol}", vdom=vdom)

    def list_packet_captures(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        return self._diagnostic_request("GET", "service/sniffer", vdom=vdom)

    def get_packet_capture_capabilities(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        return self._diagnostic_request("GET", "service/sniffer/schemas", vdom=vdom)

    def start_packet_capture(
        self, capture_id: str, interface: str, count: int = 100,
        network: Optional[str] = None, port: Optional[int] = None,
        protocol: Optional[int] = None, vdom: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Start a filtered capture with a finite packet count (FortiOS >=7.4.2)."""
        identifier = validate_capture_id(capture_id)
        validate_interface_name(interface)
        bounded_int(count, "count", 1, 1000)
        filters = capture_filters(network, port, protocol)
        # Do not restart or overwrite an existing operator capture.
        existing = self.list_packet_captures(vdom=vdom).get("results")
        if not isinstance(existing, list):
            raise FortiGateAPIError("Unexpected capture inventory; refusing to start a capture")
        if any(isinstance(entry, dict) and entry.get("id") == identifier for entry in existing):
            raise ValueError("capture_id already exists; choose a new capture_id")
        return self._diagnostic_request("POST", "service/sniffer/start", data={
            "id": identifier, "name": identifier, "interface": interface,
            "count": str(count), "verbosity": "3", "filters": filters,
        }, vdom=vdom)

    def stop_packet_capture(self, capture_id: str, vdom: Optional[str] = None) -> Dict[str, Any]:
        return self._diagnostic_request("POST", "service/sniffer/stop",
                                  data={"id": validate_capture_id(capture_id)}, vdom=vdom)

    def download_packet_capture(self, capture_id: str, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Stream a size-capped PCAP, returning base64 without writing server files."""
        identifier = validate_capture_id(capture_id)
        resolved_vdom = validate_vdom(self.config.vdom if vdom is None else vdom)
        endpoint = "service/sniffer/download"
        started = time.time()
        try:
            with httpx.Client(
                verify=self.config.verify_ssl, timeout=self.config.timeout,
                auth=self._basic_auth if self.auth_method == "basic" else None,
                follow_redirects=False,
            ) as client:
                with client.stream(
                    "POST", f"{self.base_url}/{endpoint}",
                    headers={**self.headers, "Accept": "application/octet-stream"},
                    params={"vdom": resolved_vdom}, json={"id": identifier},
                ) as response:
                    log_api_call(self.logger, "POST", endpoint, response.status_code,
                                 (time.time() - started) * 1000)
                    if response.status_code != 200:
                        raise FortiGateAPIError(
                            f"Capture download failed: HTTP {response.status_code}",
                            status_code=response.status_code, device_id=self.device_id,
                        )
                    content = bytearray()
                    for chunk in response.iter_bytes(chunk_size=65536):
                        content.extend(chunk)
                        if len(content) > MAX_CAPTURE_BYTES:
                            raise FortiGateAPIError("Capture exceeds the 1 MiB download limit; use a smaller capture or download through FortiGate GUI")
                    if content[:4] not in (
                        b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
                        b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a",
                    ) or len(content) < 24:
                        raise FortiGateAPIError("Capture download did not return a valid PCAP/PCAPNG header; capture may be unavailable")
            return {
                "capture_id": identifier, "filename": f"{identifier}.pcap",
                "encoding": "base64", "size_bytes": len(content),
                "data": base64.b64encode(content).decode("ascii"),
            }
        except FortiGateAPIError:
            raise
        except Exception as exc:
            raise FortiGateAPIError(
                scrub_secrets(f"Capture download failed: {exc}", self._own_secrets),
                device_id=self.device_id,
            ) from None

    # Virtual IP endpoints
    def get_virtual_ips(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get virtual IPs."""
        return self._make_request("GET", "cmdb/firewall/vip", vdom=vdom)
    
    def create_virtual_ip(self, vip_data: Dict[str, Any], vdom: Optional[str] = None) -> Dict[str, Any]:
        """Create new virtual IP."""
        return self._make_request("POST", "cmdb/firewall/vip", data=vip_data, vdom=vdom)
    
    def update_virtual_ip(self, vip_name: str, vip_data: Dict[str, Any], vdom: Optional[str] = None) -> Dict[str, Any]:
        """Update existing virtual IP."""
        endpoint = self._validated_endpoint("cmdb/firewall/vip", vip_name, "vip_name")
        return self._make_request("PUT", endpoint, data=vip_data, vdom=vdom)

    def delete_virtual_ip(self, vip_name: str, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Delete virtual IP."""
        endpoint = self._validated_endpoint("cmdb/firewall/vip", vip_name, "vip_name")
        return self._make_request("DELETE", endpoint, vdom=vdom)

    def get_virtual_ip_detail(self, vip_name: str, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get detailed information for a specific virtual IP."""
        endpoint = self._validated_endpoint("cmdb/firewall/vip", vip_name, "vip_name")
        return self._make_request("GET", endpoint, vdom=vdom)

    # Security profile endpoints
    def get_antivirus_profiles(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get antivirus profiles."""
        return self._make_request("GET", "cmdb/antivirus/profile", vdom=vdom)

    def get_ips_sensors(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get IPS sensors."""
        return self._make_request("GET", "cmdb/ips/sensor", vdom=vdom)

    def get_webfilter_profiles(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get web filter profiles."""
        return self._make_request("GET", "cmdb/webfilter/profile", vdom=vdom)

    def get_application_lists(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get application control profiles."""
        return self._make_request("GET", "cmdb/application/list", vdom=vdom)

    # System admin endpoints
    def get_admin_accounts(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get system administrator accounts.

        Note: `system/admin` is a global-scope (non-VDOM) FortiOS object, but
        `_make_request` unconditionally injects a `vdom` query param on every
        request (mirrors the existing `get_vdoms()` precedent for other
        global objects). Whether FortiOS silently no-ops this param for
        `system/admin` is unverified against a live device -- Phase 9
        completed without resolving it, so it is carried forward as a
        release-checklist verification item (before public release: verify
        on a live multi-VDOM device; if FortiOS rejects the param, suppress
        the vdom query param for this endpoint here at the API layer).
        """
        return self._make_request("GET", "cmdb/system/admin", vdom=vdom)

    # SSL-VPN endpoints
    def get_sslvpn_settings(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get SSL-VPN settings.

        SINGLETON endpoint: the response's "results" value is a single dict
        object, never a list -- callers must not list-index it.
        """
        return self._make_request("GET", "cmdb/vpn.ssl/settings", vdom=vdom)

    def get_sslvpn_portals(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get SSL-VPN web portals.

        The response's "results" value is a list of portal objects, each
        potentially carrying a nested bookmark-group/bookmarks structure.
        """
        return self._make_request("GET", "cmdb/vpn.ssl.web/portal", vdom=vdom)

    # Local-in policy endpoints
    def get_local_in_policies(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get IPv4 local-in policies (device-destined traffic rules).

        IPv4 only -- IPv6 local-in-policy6 is deferred per VIS-F3.
        """
        return self._make_request("GET", "cmdb/firewall/local-in-policy", vdom=vdom)

    # Config-object visibility endpoints (Phase 15)
    def get_address_groups(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get address groups; results is a list of group objects with a member list."""
        return self._make_request("GET", "cmdb/firewall/addrgrp", vdom=vdom)

    def get_service_groups(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get service groups; results is a list of group objects with a member list."""
        return self._make_request("GET", "cmdb/firewall.service/group", vdom=vdom)

    def get_recurring_schedules(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get recurring schedules; results is a list of schedule objects (day, start, end)."""
        return self._make_request("GET", "cmdb/firewall.schedule/recurring", vdom=vdom)

    def get_onetime_schedules(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get one-time schedules; results is a list of schedule objects (start, end)."""
        return self._make_request("GET", "cmdb/firewall.schedule/onetime", vdom=vdom)

    def get_schedule_groups(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get schedule groups; results is a list of group objects with a member list."""
        return self._make_request("GET", "cmdb/firewall.schedule/group", vdom=vdom)

    def get_ip_pools(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get IP pools; results is a list of pool objects (type, startip, endip)."""
        return self._make_request("GET", "cmdb/firewall/ippool", vdom=vdom)

    def get_zones(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get firewall zones (cmdb/system/zone)."""
        return self._make_request("GET", "cmdb/system/zone", vdom=vdom)

    def get_dhcp_servers(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get DHCP server scopes (cmdb/system.dhcp/server -- note the dotted path)."""
        return self._make_request("GET", "cmdb/system.dhcp/server", vdom=vdom)

    def get_central_snat_maps(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get central SNAT map entries; results is a list of policy-like objects."""
        return self._make_request("GET", "cmdb/firewall/central-snat-map", vdom=vdom)

    # Monitor visibility endpoints (Phase 15)
    def get_system_resource_usage(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get resource usage; results is a dict keyed by resource name, each a list of interval buckets."""
        return self._make_request("GET", "monitor/system/resource/usage", vdom=vdom)

    def get_license_status(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get license/contract status; results is a dict keyed by service name."""
        return self._make_request("GET", "monitor/license/status", vdom=vdom)

    def get_ha_peers(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get HA peers; an empty results list means standalone (the tool layer decides)."""
        return self._make_request("GET", "monitor/system/ha-peer", vdom=vdom)

    def get_arp_table(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get the ARP table; results is a list of entries (ip, mac, interface)."""
        return self._make_request("GET", "monitor/network/arp", vdom=vdom)

    def get_dhcp_leases(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get DHCP leases; results is a list of lease entries (ip, mac, interface)."""
        return self._make_request("GET", "monitor/system/dhcp", vdom=vdom)


    # IPsec and session monitor endpoints (Phase 16)
    def get_ipsec_tunnels(self, vdom: Optional[str] = None) -> Dict[str, Any]:
        """Get IPsec tunnel status; results is a list of tunnels with proxyid lists."""
        return self._make_request("GET", "monitor/vpn/ipsec", vdom=vdom)

    # Session filters honored by the monitor/firewall/sessions json_filter
    # (verified on FortiOS 7.4.12). "protocol" is not filterable there and is
    # applied client-side by MonitorTools.
    _SESSION_JSON_FILTER_KEYS = ("srcaddr", "dstaddr", "srcport", "dstport")

    def get_firewall_sessions(
        self,
        count: int,
        filters: Optional[Dict[str, str]] = None,
        vdom: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Get active firewall sessions.

        FortiOS 7.x filters sessions only through monitor/firewall/sessions,
        queried the way the GUI does it: POST with a json_filter body and
        "X-HTTP-Method-Override: GET" (a read, not a write). The query
        parameters of the legacy monitor/firewall/session endpoint are
        silently ignored by FortiOS 7.4, so that endpoint is used only as a
        fallback when the new one does not exist (404/405, e.g. FortiOS 6.0).

        Callers must pass pre-validated values; see
        validation.validate_session_filters.
        """
        filters = dict(filters or {})
        try:
            return self._get_firewall_sessions_json_filter(count, filters, vdom)
        except FortiGateAPIError as e:
            if e.status_code not in (404, 405):
                raise
        params: Dict[str, Any] = {"count": count}
        params.update(filters)
        return self._make_request("GET", "monitor/firewall/session", params=params, vdom=vdom)

    def _get_firewall_sessions_json_filter(
        self, count: int, filters: Dict[str, str], vdom: Optional[str]
    ) -> Dict[str, Any]:
        """Query monitor/firewall/sessions with device-side json_filter groups (ANDed)."""
        params: Dict[str, Any] = {
            "ip_version": filters.get("ip_version", "ipv4"),
            "start": 0,
            "count": count,
            "summary": "true",
        }
        groups = []
        for key in self._SESSION_JSON_FILTER_KEYS:
            if key not in filters:
                continue
            wire_key = key
            if key in ("srcaddr", "dstaddr") and ":" in filters[key]:
                wire_key = f"{key}6"
            groups.append({
                "filters": [{"key": wire_key, "operator": "exact",
                             "pattern": filters[key], "negate": False}],
                "logic": "or",
            })
        return self._make_request(
            "POST",
            "monitor/firewall/sessions",
            params=params,
            data={"json_filter": groups},
            vdom=vdom,
            extra_headers={"X-HTTP-Method-Override": "GET"},
        )


class FortiGateManager:
    """Manager for multiple FortiGate devices.
    
    Handles device registration, connection management, and provides
    unified access to multiple FortiGate devices.
    """
    
    def __init__(self, devices: Dict[str, FortiGateDeviceConfig], auth_config: AuthConfig):
        """Initialize FortiGate manager.
        
        Args:
            devices: Dictionary of device configurations
            auth_config: Authentication configuration
        """
        self.devices: Dict[str, FortiGateAPI] = {}
        # Devices whose FortiGateAPI construction raised during startup,
        # mapped to the error string. Startup continues past a single
        # device failure (so one misconfigured device doesn't take down
        # the whole server), but this dict makes the failure visible to
        # health_check/get_server_info instead of requiring an operator to
        # grep logs -- list_devices()/self.devices alone would silently
        # under-report the configured device count.
        self.failed_devices: Dict[str, str] = {}
        self.auth_config = auth_config
        self.logger = get_logger("fortigate_manager")

        # Initialize devices
        for device_id, config in devices.items():
            try:
                self.devices[device_id] = FortiGateAPI(device_id, config)
                self.logger.info(f"Initialized device: {device_id}")
            except Exception as e:
                self.logger.error(f"Failed to initialize device {device_id}: {e}")
                self.failed_devices[device_id] = str(e)
    
    def get_device(self, device_id: str) -> FortiGateAPI:
        """Get FortiGate API client for a device.
        
        Args:
            device_id: Device identifier
            
        Returns:
            FortiGateAPI client instance
            
        Raises:
            ValueError: If device not found
        """
        if device_id not in self.devices:
            raise ValueError(f"Device '{device_id}' not found")
        return self.devices[device_id]
    
    def list_devices(self) -> List[str]:
        """List all registered device IDs.
        
        Returns:
            List of device identifiers
        """
        return list(self.devices.keys())
    
    def add_device(self, device_id: str, host: str, port: int = 443,
                   username: Optional[str] = None, password: Optional[str] = None,
                   api_token: Optional[str] = None, vdom: str = "root",
                   verify_ssl: bool = False, timeout: int = 30) -> None:
        """Add a new device to the manager.
        
        Args:
            device_id: Unique identifier for the device
            host: Device IP address or hostname
            port: HTTPS port
            username: Username for authentication
            password: Password for authentication
            api_token: API token for authentication
            vdom: Virtual Domain name
            verify_ssl: Whether to verify SSL certificates
            timeout: Request timeout in seconds
        """
        if device_id in self.devices:
            raise ValueError(f"Device '{device_id}' already exists")
        
        # Create device configuration
        device_config = FortiGateDeviceConfig(
            host=host,
            port=port,
            username=username,
            password=SecretStr(password) if password is not None else None,
            api_token=SecretStr(api_token) if api_token is not None else None,
            vdom=vdom,
            verify_ssl=verify_ssl,
            timeout=timeout
        )
        
        # Create API client
        self.devices[device_id] = FortiGateAPI(device_id, device_config)
        # A device that failed at startup is absent from self.devices, so
        # re-adding it with corrected settings succeeds -- clear the stale
        # failure entry, otherwise health_check/health//health report
        # "degraded" forever for a now-working device.
        self.failed_devices.pop(device_id, None)
        self.logger.info(f"Added device: {device_id}")

    def remove_device(self, device_id: str) -> None:
        """Remove a device from the manager.

        Also clears a startup-failure entry for the device, so an operator
        can retire a device that never initialized without restarting the
        process.

        Args:
            device_id: Device identifier to remove
        """
        if device_id in self.failed_devices:
            del self.failed_devices[device_id]
            if device_id not in self.devices:
                self.logger.info(f"Cleared failed device: {device_id}")
                return
        if device_id not in self.devices:
            raise ValueError(f"Device '{device_id}' not found")

        del self.devices[device_id]
        self.logger.info(f"Removed device: {device_id}")
    
    def test_all_connections(self) -> Dict[str, bool]:
        """Test connections to all devices.
        
        Returns:
            Dictionary mapping device IDs to connection status
        """
        results = {}
        for device_id, api_client in self.devices.items():
            try:
                results[device_id] = api_client.test_connection()
            except Exception as e:
                self.logger.error(f"Connection test failed for {device_id}: {e}")
                results[device_id] = False
        return results
