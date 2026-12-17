"""Input contracts shared by diagnostic API methods and MCP schemas."""
import re
from ipaddress import ip_network


ROUTING_PROTOCOLS = ("bgp", "ospf", "ospf6", "rip", "ripng", "isis")
LOG_SUBTYPES = {
    "traffic": ("forward", "local", "multicast", "sniffer"),
    "event": ("system", "vpn", "router", "user", "ha", "wanopt", "wireless"),
    "utm": ("virus", "webfilter", "ips", "app-ctrl", "anomaly", "dns", "dlp", "ssl"),
}
MAX_CAPTURE_BYTES = 1024 * 1024


def bounded_int(value: int, name: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer from {minimum} to {maximum}")
    return value


def capture_id(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value):
        raise ValueError("capture_id must contain 1-64 letters, digits, underscores or hyphens")
    return value


def capture_filters(network: str | None, port: int | None, protocol: int | None) -> dict:
    filters = {}
    if network is not None:
        try:
            if not isinstance(network, str):
                raise ValueError
            filters["net"] = str(ip_network(network, strict=False))
        except ValueError:
            raise ValueError("network must be an IPv4/IPv6 address or CIDR") from None
    if port is not None:
        filters["port"] = str(bounded_int(port, "port", 1, 65535))
    if protocol is not None:
        filters["protocol"] = str(bounded_int(protocol, "protocol", 0, 255))
    if not filters:
        raise ValueError("Specify at least one network, port or protocol capture filter")
    return filters
