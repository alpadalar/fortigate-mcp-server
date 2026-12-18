"""
Response formatters for FortiGate MCP.

This module provides utilities for formatting FortiGate API responses
into structured MCP content. It acts as a bridge between raw API data
and user-friendly formatted output.
"""
import json
from typing import Any, Dict, List, Optional
from mcp_types import TextContent as Content
from .templates import FortiGateTemplates

class FortiGateFormatters:
    """Formatter collection for FortiGate resources.
    
    Provides static methods for converting FortiGate API responses
    into MCP Content objects with appropriate formatting.
    """
    
    @staticmethod
    def format_devices(devices_data: Dict[str, Dict[str, Any]]) -> List[Content]:
        """Format device list response.
        
        Args:
            devices_data: Dictionary of device information
            
        Returns:
            List containing formatted Content object
        """
        formatted_text = FortiGateTemplates.device_list(devices_data)
        return [Content(type="text", text=formatted_text)]
    
    @staticmethod
    def format_device_status(device_id: str, status_data: Dict[str, Any]) -> List[Content]:
        """Format device status response.
        
        Args:
            device_id: Device identifier
            status_data: Raw status data from FortiGate API
            
        Returns:
            List containing formatted Content object
        """
        formatted_text = FortiGateTemplates.device_status(device_id, status_data)
        return [Content(type="text", text=formatted_text)]
    
    @staticmethod
    def format_firewall_policies(policies_data: Dict[str, Any]) -> List[Content]:
        """Format firewall policies response.
        
        Args:
            policies_data: Raw policies data from FortiGate API
            
        Returns:
            List containing formatted Content object
        """
        formatted_text = FortiGateTemplates.firewall_policies(policies_data)
        return [Content(type="text", text=formatted_text)]
    
    @staticmethod
    def format_firewall_policy_detail(policy_data: Dict[str, Any], device_id: str,
                                    address_objects: Optional[Dict[str, Any]] = None,
                                    service_objects: Optional[Dict[str, Any]] = None) -> List[Content]:
        """Format detailed firewall policy response.
        
        Args:
            policy_data: Raw policy detail data from FortiGate API
            device_id: Device identifier
            address_objects: Address objects data for resolution
            service_objects: Service objects data for resolution
            
        Returns:
            List containing formatted Content object
        """
        formatted_text = FortiGateTemplates.firewall_policy_detail(
            policy_data, device_id, address_objects, service_objects
        )
        return [Content(type="text", text=formatted_text)]
    
    @staticmethod
    def format_address_objects(addresses_data: Dict[str, Any]) -> List[Content]:
        """Format address objects response.
        
        Args:
            addresses_data: Raw address objects data from FortiGate API
            
        Returns:
            List containing formatted Content object
        """
        formatted_text = FortiGateTemplates.address_objects(addresses_data)
        return [Content(type="text", text=formatted_text)]
    
    @staticmethod
    def format_service_objects(services_data: Dict[str, Any]) -> List[Content]:
        """Format service objects response.
        
        Args:
            services_data: Raw service objects data from FortiGate API
            
        Returns:
            List containing formatted Content object
        """
        formatted_text = FortiGateTemplates.service_objects(services_data)
        return [Content(type="text", text=formatted_text)]
    
    @staticmethod
    def format_virtual_ips(vips_data: Dict[str, Any]) -> List[Content]:
        """Format virtual IPs response.
        
        Args:
            vips_data: Raw virtual IPs data from FortiGate API
            
        Returns:
            List containing formatted Content object
        """
        formatted_text = FortiGateTemplates.virtual_ips(vips_data)
        return [Content(type="text", text=formatted_text)]
    
    @staticmethod
    def format_virtual_ip_detail(vip_data: Dict[str, Any]) -> List[Content]:
        """Format virtual IP detail response.
        
        Args:
            vip_data: Raw virtual IP detail data from FortiGate API
            
        Returns:
            List containing formatted Content object
        """
        formatted_text = FortiGateTemplates.virtual_ip_detail(vip_data)
        return [Content(type="text", text=formatted_text)]
    
    @staticmethod
    def format_routing_table(routing_data: Dict[str, Any]) -> List[Content]:
        """Format routing table response.
        
        Args:
            routing_data: Raw routing table data from FortiGate API
            
        Returns:
            List containing formatted Content object
        """
        formatted_text = FortiGateTemplates.routing_table(routing_data)
        return [Content(type="text", text=formatted_text)]
    
    @staticmethod
    def format_static_routes(routes_data: Dict[str, Any]) -> List[Content]:
        """Format static routes response.
        
        Args:
            routes_data: Raw static routes data from FortiGate API
            
        Returns:
            List containing formatted Content object
        """
        formatted_text = FortiGateTemplates.static_routes(routes_data)
        return [Content(type="text", text=formatted_text)]
    
    @staticmethod
    def format_interfaces(interfaces_data: Dict[str, Any]) -> List[Content]:
        """Format interfaces response.
        
        Args:
            interfaces_data: Raw interfaces data from FortiGate API
            
        Returns:
            List containing formatted Content object
        """
        formatted_text = FortiGateTemplates.interfaces(interfaces_data)
        return [Content(type="text", text=formatted_text)]
    
    @staticmethod
    def format_vdoms(vdoms_data: Dict[str, Any]) -> List[Content]:
        """Format VDOMs response.
        
        Args:
            vdoms_data: Raw VDOMs data from FortiGate API
            
        Returns:
            List containing formatted Content object
        """
        formatted_text = FortiGateTemplates.vdoms(vdoms_data)
        return [Content(type="text", text=formatted_text)]
    
    @staticmethod
    def format_operation_result(operation: str, device_id: str, success: bool,
                              details: Optional[str] = None, 
                              error: Optional[str] = None) -> List[Content]:
        """Format operation result.
        
        Args:
            operation: Name of the operation performed
            device_id: Target device identifier
            success: Whether the operation succeeded
            details: Additional details about the operation
            error: Error message if operation failed
            
        Returns:
            List containing formatted Content object
        """
        formatted_text = FortiGateTemplates.operation_result(
            operation, device_id, success, details, error
        )
        return [Content(type="text", text=formatted_text)]
    
    @staticmethod
    def format_health_status(status: str, details: Dict[str, Any]) -> List[Content]:
        """Format health check status.
        
        Args:
            status: Overall health status
            details: Health check details
            
        Returns:
            List containing formatted Content object
        """
        formatted_text = FortiGateTemplates.health_status(status, details)
        return [Content(type="text", text=formatted_text)]
    
    @staticmethod
    def format_security_profiles(data: Dict[str, Any]) -> List[Content]:
        """Format security profiles response.

        Args:
            data: Per-category security profile status dict (see
                FortiGateTemplates.security_profiles for the exact shape)

        Returns:
            List containing formatted Content object
        """
        formatted_text = FortiGateTemplates.security_profiles(data)
        return [Content(type="text", text=formatted_text)]

    @staticmethod
    def format_admin_accounts(data: Dict[str, Any]) -> List[Content]:
        """Format administrator accounts response.

        Args:
            data: Raw admin accounts data from FortiGate API

        Returns:
            List containing formatted Content object
        """
        formatted_text = FortiGateTemplates.admin_accounts(data)
        return [Content(type="text", text=formatted_text)]

    @staticmethod
    def format_sslvpn_settings(data: Dict[str, Any],
                             portals_data: Optional[Dict[str, Any]] = None) -> List[Content]:
        """Format SSL-VPN settings response.

        Args:
            data: Raw SSL-VPN settings data from FortiGate API (singleton)
            portals_data: Optional SSL-VPN web portal list data used to
                render a bookmarks section

        Returns:
            List containing formatted Content object
        """
        formatted_text = FortiGateTemplates.sslvpn_settings(data, portals_data)
        return [Content(type="text", text=formatted_text)]

    @staticmethod
    def format_local_in_policies(data: Dict[str, Any]) -> List[Content]:
        """Format local-in policies response.

        Args:
            data: Raw local-in policies data from FortiGate API

        Returns:
            List containing formatted Content object
        """
        formatted_text = FortiGateTemplates.local_in_policies(data)
        return [Content(type="text", text=formatted_text)]

    @staticmethod
    def format_address_groups(data: Dict[str, Any]) -> List[Content]:
        """Format address groups response."""
        return [Content(type="text", text=FortiGateTemplates.address_groups(data))]

    @staticmethod
    def format_service_groups(data: Dict[str, Any]) -> List[Content]:
        """Format service groups response."""
        return [Content(type="text", text=FortiGateTemplates.service_groups(data))]

    @staticmethod
    def format_schedules(data: Dict[str, Any]) -> List[Content]:
        """Format schedules response."""
        return [Content(type="text", text=FortiGateTemplates.schedules(data))]

    @staticmethod
    def format_ip_pools(data: Dict[str, Any]) -> List[Content]:
        """Format ip pools response."""
        return [Content(type="text", text=FortiGateTemplates.ip_pools(data))]

    @staticmethod
    def format_zones(data: Dict[str, Any]) -> List[Content]:
        """Format firewall zones response."""
        return [Content(type="text", text=FortiGateTemplates.zones(data))]

    @staticmethod
    def format_dhcp_servers(data: Dict[str, Any]) -> List[Content]:
        """Format DHCP server scopes response."""
        return [Content(type="text", text=FortiGateTemplates.dhcp_servers(data))]

    @staticmethod
    def format_central_snat_maps(data: Dict[str, Any]) -> List[Content]:
        """Format central snat maps response."""
        return [Content(type="text", text=FortiGateTemplates.central_snat_maps(data))]

    @staticmethod
    def format_system_resources(data: Dict[str, Any]) -> List[Content]:
        """Format system resources response."""
        return [Content(type="text", text=FortiGateTemplates.system_resources(data))]

    @staticmethod
    def format_license_status(data: Dict[str, Any]) -> List[Content]:
        """Format license status response."""
        return [Content(type="text", text=FortiGateTemplates.license_status(data))]

    @staticmethod
    def format_ha_status(data: Dict[str, Any]) -> List[Content]:
        """Format ha status response."""
        return [Content(type="text", text=FortiGateTemplates.ha_status(data))]

    @staticmethod
    def format_arp_table(data: Dict[str, Any]) -> List[Content]:
        """Format arp table response."""
        return [Content(type="text", text=FortiGateTemplates.arp_table(data))]

    @staticmethod
    def format_dhcp_leases(data: Dict[str, Any]) -> List[Content]:
        """Format dhcp leases response."""
        return [Content(type="text", text=FortiGateTemplates.dhcp_leases(data))]

    @staticmethod
    def format_ipsec_tunnels(data: Dict[str, Any]) -> List[Content]:
        """Format ipsec tunnels response."""
        return [Content(type="text", text=FortiGateTemplates.ipsec_tunnels(data))]

    @staticmethod
    def format_firewall_sessions(data: Dict[str, Any]) -> List[Content]:
        """Format firewall sessions response."""
        return [Content(type="text", text=FortiGateTemplates.firewall_sessions(data))]

    @staticmethod
    def format_policy_lookup(data: Dict[str, Any]) -> List[Content]:
        """Format policy lookup response."""
        return [Content(type="text", text=FortiGateTemplates.policy_lookup(data))]

    @staticmethod
    def format_policy_hygiene(data: Dict[str, Any]) -> List[Content]:
        """Format policy hygiene response."""
        return [Content(type="text", text=FortiGateTemplates.policy_hygiene(data))]

    @staticmethod
    def format_json_response(data: Any, title: Optional[str] = None) -> List[Content]:
        """Format JSON response data.
        
        Args:
            data: Data to format as JSON
            title: Optional title for the response
            
        Returns:
            List containing formatted Content object
        """
        if title:
            formatted_text = f"{title}\n\n{json.dumps(data, indent=2, ensure_ascii=False)}"
        else:
            formatted_text = json.dumps(data, indent=2, ensure_ascii=False)
        
        return [Content(type="text", text=formatted_text)]
    
    @staticmethod
    def format_error_response(operation: str, device_id: str, error: str) -> List[Content]:
        """Format error response.
        
        Args:
            operation: Name of the operation that failed
            device_id: Target device identifier
            error: Error message
            
        Returns:
            List containing formatted Content object
        """
        error_data = {
            "operation": operation,
            "device_id": device_id,
            "error": error,
            "status": "failed"
        }
        return FortiGateFormatters.format_json_response(error_data, "Error")

    @staticmethod
    def format_connection_test(device_id: str, success: bool, error: Optional[str] = None) -> List[Content]:
        """Format connection test result.
        
        Args:
            device_id: Device identifier
            success: Whether connection test succeeded
            error: Error message if connection failed
            
        Returns:
            List containing formatted Content object
        """
        if success:
            formatted_text = f"✅ Connection test successful for device '{device_id}'"
        else:
            formatted_text = f"❌ Connection test failed for device '{device_id}'"
            if error:
                formatted_text += f"\nError: {error}"
        
        return [Content(type="text", text=formatted_text)]
