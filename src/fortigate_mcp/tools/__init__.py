"""FortiGate MCP tools implementation."""

from .base import FortiGateTool
from .device import DeviceTools
from .firewall import FirewallTools
from .network import NetworkTools
from .routing import RoutingTools
from .virtual_ip import VirtualIPTools
from .admin import AdminTools
from .security import SecurityTools
from .objects import ObjectTools
from .monitor import MonitorTools
from .diagnostics import DiagnosticTools
from .vpn import VPNTools

__all__ = [
    "FortiGateTool",
    "DeviceTools",
    "FirewallTools",
    "NetworkTools",
    "RoutingTools",
    "VirtualIPTools",
    "AdminTools",
    "SecurityTools",
    "ObjectTools",
    "MonitorTools",
    "DiagnosticTools",
    "VPNTools",
]
