"""Log, dynamic-routing and persistent packet-capture MCP tools."""
from typing import Any, List, Optional

from mcp_types import TextContent as Content

from .base import FortiGateTool
from ..validation import redact_sensitive_fields


class DiagnosticTools(FortiGateTool):
    """Diagnostics scoped to an explicitly selected device and VDOM."""

    def _run(self, method: str, device_id: str, vdom: Optional[str], **kwargs: Any) -> List[Content]:
        try:
            self._validate_device_exists(device_id)
            api = self._get_device_api(device_id)
            result = redact_sensitive_fields(getattr(api, method)(vdom=vdom, **kwargs))
            return self._format_response({
                "device_id": device_id,
                "vdom": api.config.vdom if vdom is None else vdom,
                "data": result,
            })
        except Exception as exc:
            # A missing capture or log store can also cause 404; avoid claiming
            # every such response proves an unsupported FortiOS release.
            return self._handle_error(method.replace("_", " "), device_id, exc)

    def read_firewall_logs(
        self, device_id: str, source: str = "memory", log_type: str = "traffic",
        subtype: str = "forward", limit: int = 100, offset: int = 0,
        filters: Optional[List[str]] = None, vdom: Optional[str] = None,
    ) -> List[Content]:
        return self._run("get_firewall_logs", device_id, vdom, source=source,
                         log_type=log_type, subtype=subtype, limit=limit,
                         offset=offset, filters=filters)

    def get_dynamic_routing_config(self, device_id: str, protocol: str, vdom: Optional[str] = None) -> List[Content]:
        return self._run("get_dynamic_routing_config", device_id, vdom, protocol=protocol)

    def list_packet_captures(self, device_id: str, vdom: Optional[str] = None) -> List[Content]:
        return self._run("list_packet_captures", device_id, vdom)

    def get_packet_capture_capabilities(self, device_id: str, vdom: Optional[str] = None) -> List[Content]:
        return self._run("get_packet_capture_capabilities", device_id, vdom)

    def start_packet_capture(
        self, device_id: str, capture_id: str, interface: str, count: int = 100,
        network: Optional[str] = None, port: Optional[int] = None,
        protocol: Optional[int] = None, vdom: Optional[str] = None,
    ) -> List[Content]:
        return self._run("start_packet_capture", device_id, vdom,
                         capture_id=capture_id, interface=interface, count=count,
                         network=network, port=port, protocol=protocol)

    def stop_packet_capture(self, device_id: str, capture_id: str, vdom: Optional[str] = None) -> List[Content]:
        return self._run("stop_packet_capture", device_id, vdom, capture_id=capture_id)

    def download_packet_capture(self, device_id: str, capture_id: str, vdom: Optional[str] = None) -> List[Content]:
        return self._run("download_packet_capture", device_id, vdom, capture_id=capture_id)
