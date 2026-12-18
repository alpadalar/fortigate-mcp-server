"""
Tool definitions and descriptions for FortiGate MCP tools.

This module contains the descriptions and metadata for all MCP tools
provided by the FortiGate MCP server. These descriptions are used
for tool registration and help documentation.
"""

# Device Management Tool Descriptions
LIST_DEVICES_DESC = """
List the identifiers of all registered FortiGate devices.

This tool returns the device IDs of every FortiGate currently registered with
the MCP server. Use get_device_status with a specific device ID to retrieve
that device's system, connection, and configuration details.

Returns:
- The registered device IDs
"""

GET_DEVICE_STATUS_DESC = """
Get detailed system status information for a specific FortiGate device.

This tool retrieves comprehensive system information from a FortiGate device,
including hardware details, software version, hostname, and operational status.

Parameters:
- device_id: Identifier of the FortiGate device to query

Returns:
- Device model and serial number
- Software version and build
- System hostname
- Current operational status
- Virtual Domain information
"""

TEST_DEVICE_CONNECTION_DESC = """
Test network connectivity to a specific FortiGate device.

This tool performs a connection test to verify that the MCP server can
successfully communicate with the specified FortiGate device.

Parameters:
- device_id: Identifier of the FortiGate device to test

Returns:
- Connection status (success/failure)
- Response time information
- Error details if connection fails
"""

ADD_DEVICE_DESC = """
Add a new FortiGate device to the MCP server.

This tool registers a new FortiGate device with the server, configuring
connection parameters and authentication credentials.

Parameters:
- device_id: Unique identifier for the new device
- host: IP address or hostname of the FortiGate device
- port: HTTPS port (default: 443)
- username: Username for authentication (if not using API token)
- password: Password for authentication (if not using API token)
- api_token: API token for authentication (preferred method)
- vdom: Virtual Domain name (default: "root")
- verify_ssl: Whether to verify SSL certificates (default: false)
- timeout: Connection timeout in seconds (default: 30)

Returns:
- Registration status
- Device configuration summary
"""

REMOVE_DEVICE_DESC = """
Remove a FortiGate device from the MCP server.

This tool unregisters a FortiGate device from the server, removing
all associated configuration and terminating active connections.

Parameters:
- device_id: Identifier of the device to remove

Returns:
- Removal status confirmation
"""

DISCOVER_VDOMS_DESC = """
Discover and list all Virtual Domains (VDOMs) on a FortiGate device.

This tool queries the specified FortiGate device to retrieve information
about all configured Virtual Domains, including their status and settings.

Parameters:
- device_id: Identifier of the FortiGate device to query

Returns:
- List of VDOMs with their configuration
- VDOM status (enabled/disabled)
- Resource allocation information
"""

# Firewall Policy Tool Descriptions
LIST_FIREWALL_POLICIES_DESC = """
List all firewall policies configured on a FortiGate device.

This tool retrieves and displays all firewall security policies from the
specified device and Virtual Domain, showing traffic control rules and settings.

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Policy ID and name
- Source and destination addresses
- Services and ports
- Action (allow/deny)
- Policy status (enabled/disabled)
"""

CREATE_FIREWALL_POLICY_DESC = """
Create a new firewall policy on a FortiGate device.

This tool adds a new security policy to control traffic flow through
the FortiGate device, defining rules for source, destination, and services.

Parameters:
- device_id: Identifier of the FortiGate device
- policy_data: Policy configuration as JSON object
- vdom: Virtual Domain name (optional, uses device default)

Policy data should include:
- name: Policy name
- srcintf: Source interface(s)
- dstintf: Destination interface(s)
- srcaddr: Source address object(s)
- dstaddr: Destination address object(s)
- service: Service object(s)
- action: accept or deny

Returns:
- Creation status
- Policy ID assigned
- Configuration summary
"""

UPDATE_FIREWALL_POLICY_DESC = """
Update an existing firewall policy on a FortiGate device.

This tool modifies the configuration of an existing firewall policy,
allowing changes to rules, addresses, services, and other settings.

Parameters:
- device_id: Identifier of the FortiGate device
- policy_id: ID of the policy to update
- policy_data: Updated policy configuration as JSON object
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Update status
- Configuration changes applied
"""

DELETE_FIREWALL_POLICY_DESC = """
Delete a firewall policy from a FortiGate device.

This tool removes an existing firewall policy from the device configuration,
permanently deleting the specified security rule.

Parameters:
- device_id: Identifier of the FortiGate device
- policy_id: ID of the policy to delete
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Deletion status confirmation
"""

# Network Objects Tool Descriptions
LIST_ADDRESS_OBJECTS_DESC = """
List all address objects configured on a FortiGate device.

This tool retrieves all network address objects defined on the device,
including IP addresses, subnets, ranges, and FQDN objects.

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Object name and type
- IP address or subnet configuration
- Comments and descriptions
"""

CREATE_ADDRESS_OBJECT_DESC = """
Create a new address object on a FortiGate device.

This tool adds a new network address object that can be used in
firewall policies and other security rules.

Parameters:
- device_id: Identifier of the FortiGate device
- address_data: Address object configuration as JSON
- vdom: Virtual Domain name (optional, uses device default)

Address data should include:
- name: Object name
- type: ipmask, iprange, or fqdn
- subnet: IP/netmask (for ipmask type)
- start-ip/end-ip: IP range (for iprange type)
- fqdn: Domain name (for fqdn type)
- comment: Optional description

Returns:
- Creation status
- Object configuration summary
"""

LIST_SERVICE_OBJECTS_DESC = """
List all service objects configured on a FortiGate device.

This tool retrieves all network service objects defined on the device,
including TCP/UDP port definitions and protocol specifications.

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Service name and protocol
- Port configurations
- Comments and descriptions
"""

CREATE_SERVICE_OBJECT_DESC = """
Create a new service object on a FortiGate device.

This tool adds a new network service object that defines protocols
and ports for use in firewall policies.

Parameters:
- device_id: Identifier of the FortiGate device
- service_data: Service object configuration as JSON
- vdom: Virtual Domain name (optional, uses device default)

Service data should include:
- name: Service name
- protocol: TCP, UDP, or ICMP
- tcp-portrange: TCP port range (for TCP)
- udp-portrange: UDP port range (for UDP)
- comment: Optional description

Returns:
- Creation status
- Service configuration summary
"""

# Virtual IP Tool Descriptions
LIST_VIRTUAL_IPS_DESC = """
List all Virtual IPs configured on a FortiGate device.

This tool retrieves all Virtual IP objects defined on the device,
including port forwarding configurations and NAT mappings.

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Virtual IP name and configuration
- External and mapped IP addresses
- Port forwarding settings
- Interface assignments
"""

CREATE_VIRTUAL_IP_DESC = """
Create a new Virtual IP on a FortiGate device.

This tool adds a new Virtual IP object that can be used for
port forwarding, NAT, and external access to internal services.

Parameters:
- device_id: Identifier of the FortiGate device
- name: Virtual IP name
- extip: External IP address
- mappedip: Mapped internal IP address
- extintf: External interface name
- portforward: Enable/disable port forwarding (default: disable)
- protocol: Protocol type (tcp/udp, default: tcp)
- extport: External port (optional)
- mappedport: Mapped port (optional)
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Creation status
- Virtual IP configuration summary
"""

UPDATE_VIRTUAL_IP_DESC = """
Update an existing Virtual IP on a FortiGate device.

This tool modifies the configuration of an existing Virtual IP object,
allowing changes to IP addresses, ports, or other settings.

Parameters:
- device_id: Identifier of the FortiGate device
- name: Name of the Virtual IP to update
- vip_data: Updated configuration as JSON
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Update status
- Configuration changes applied
"""

GET_VIRTUAL_IP_DETAIL_DESC = """
Get detailed information for a specific Virtual IP.

This tool retrieves comprehensive configuration details for a
specific Virtual IP object, including all settings and mappings.

Parameters:
- device_id: Identifier of the FortiGate device
- name: Name of the Virtual IP to query
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Complete Virtual IP configuration
- Port forwarding details
- Interface assignments
- Status information
"""

DELETE_VIRTUAL_IP_DESC = """
Delete a Virtual IP from a FortiGate device.

This tool removes an existing Virtual IP object from the device
configuration. Note that Virtual IPs in use by policies cannot be deleted.

Parameters:
- device_id: Identifier of the FortiGate device
- name: Name of the Virtual IP to delete
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Deletion status confirmation
"""

# Enhanced Routing Tool Descriptions
UPDATE_STATIC_ROUTE_DESC = """
Update an existing static route on a FortiGate device.

This tool modifies the configuration of an existing static route,
allowing changes to destination, gateway, or other settings.

Parameters:
- device_id: Identifier of the FortiGate device
- route_id: ID of the route to update
- route_data: Updated configuration as JSON
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Update status
- Configuration changes applied
"""

DELETE_STATIC_ROUTE_DESC = """
Delete a static route from a FortiGate device.

This tool removes an existing static route from the device
configuration.

Parameters:
- device_id: Identifier of the FortiGate device
- route_id: ID of the route to delete
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Deletion status confirmation
"""

GET_STATIC_ROUTE_DETAIL_DESC = """
Get detailed information for a specific static route.

This tool retrieves comprehensive configuration details for a
specific static route, including all settings and status.

Parameters:
- device_id: Identifier of the FortiGate device
- route_id: ID of the route to query
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Complete route configuration
- Gateway and interface details
- Status information
"""

# Routing Tool Descriptions
LIST_STATIC_ROUTES_DESC = """
List all static routes configured on a FortiGate device.

This tool retrieves all manually configured static routes from the
device's routing table, showing destination networks and gateways.

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Route destinations and gateways
- Interface assignments
- Administrative distances
- Route status (enabled/disabled)
"""

CREATE_STATIC_ROUTE_DESC = """
Create a new static route on a FortiGate device.

This tool adds a new static route to the device's routing configuration,
defining how traffic to specific networks should be forwarded.

Parameters:
- device_id: Identifier of the FortiGate device
- route_data: Route configuration as JSON
- vdom: Virtual Domain name (optional, uses device default)

Route data should include:
- dst: Destination network (IP/netmask)
- gateway: Next hop gateway IP
- device: Outgoing interface name
- distance: Administrative distance (optional)
- comment: Optional description

Returns:
- Creation status
- Route configuration summary
"""

GET_ROUTING_TABLE_DESC = """
Get the current routing table from a FortiGate device.

This tool retrieves the active routing table showing all routes
currently installed on the device, including static, dynamic, and connected routes.

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Active route entries
- Route sources (static, OSPF, BGP, etc.)
- Metrics and preferences
- Interface assignments
"""

LIST_INTERFACES_DESC = """
List all network interfaces configured on a FortiGate device.

This tool retrieves information about all network interfaces,
including physical ports, VLANs, and virtual interfaces.

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Interface names and types
- IP address configurations
- Interface status (up/down)
- VLAN and zone assignments
"""

GET_INTERFACE_STATUS_DESC = """
Get the current status of a specific network interface on a FortiGate device.

This tool retrieves live status information for a single named interface,
including its link state, IP address configuration, and related details.

Parameters:
- device_id: Identifier of the FortiGate device
- interface_name: Name of the specific interface to query
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Interface name
- Link status (up/down)
- IP address configuration
- Related interface detail fields
"""

# System Tool Descriptions
HEALTH_CHECK_DESC = """
Perform a comprehensive health check of the FortiGate MCP server.

This tool checks the overall health and status of the MCP server,
including device connectivity, service availability, and system resources.

Returns:
- Overall server health status
- Registered device count
- Service availability
- Performance metrics
- Error conditions if any
"""

GET_SERVER_INFO_DESC = """
Get detailed information about the FortiGate MCP server.

This tool provides comprehensive information about the server
configuration, capabilities, and current operational status.

Returns:
- Server version and build information
- Available tools and capabilities
- Configuration summary
- Runtime statistics
- API endpoints
"""

# Security & Admin Visibility Tool Descriptions (v1.1, read-only)
LIST_SECURITY_PROFILES_DESC = """
List security profile visibility across antivirus, IPS, web-filter, and
application-control categories on a FortiGate device (read-only).

Each of the 4 categories is queried and reported independently. An
authorization or licensing failure on one category is reported as a
distinct "query failed" status for that category only -- it is never
collapsed into the same rendering as a genuinely empty category, so an
auditor can always tell "not configured" apart from "could not query".

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Antivirus profile summaries (or a "query failed" status)
- IPS sensor summaries (or a "query failed" status)
- Web-filter profile summaries (or a "query failed" status)
- Application-control profile summaries (or a "query failed" status)
"""

LIST_ADMINS_DESC = """
List FortiGate system administrator accounts (read-only).

Note: cmdb/system/admin is documented by FortiOS as a global-scope
(non-VDOM) object; the vdom parameter is expected to be a no-op here
(mirrors the get_vdoms precedent for other global objects). Whether every
FortiOS version silently ignores an explicit vdom query param on this
endpoint is unverified against a live device -- carried forward as a
release-checklist verification item.

All secret-shaped fields (password/hash, ssh-public-key entries) are
replaced with a redaction marker before being returned -- raw credential
material is never present in the response.

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional; expected no-op on this global-scope endpoint, unverified live)

Returns:
- Administrator account names and profiles
- Trusted-host and access restrictions
- Two-factor authentication status

Password/hash and ssh-public-key fields are redacted upstream and never
rendered in the output (the display omits them entirely).
"""

GET_SSLVPN_SETTINGS_DESC = """
Get SSL-VPN settings and portal bookmarks from a FortiGate device (read-only).

This tool retrieves the SSL-VPN gateway settings (source interface,
tunnel/port range, TLS/cipher configuration) together with the
configured web portal bookmarks. If the portal bookmark query fails,
the settings are still returned (a partial, degraded result) rather
than failing the whole call.

Bookmark credential fields (logon-password, sso-password) are replaced
with a redaction marker before being returned.

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- SSL-VPN settings (source interface, tunnel/port range, cipher/TLS)
- Portal bookmark groups (if the portal query succeeded)
- Redacted bookmark credential fields
"""

LIST_LOCAL_IN_POLICIES_DESC = """
List IPv4 local-in policies (device-destined traffic rules) on a
FortiGate device (read-only).

IPv4 only -- IPv6 local-in-policy6 is not covered by this tool
(deferred to a future milestone).

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Local-in policy entries (device-destined traffic rules)
- Source/destination interface and address scoping
- Action (accept/deny) and logging status
"""

LIST_ADDRESS_GROUPS_DESC = """
List firewall address groups (members and comments) on a FortiGate device (read-only).

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Address group names with member counts and member names
- On HTTP 404: an error stating the endpoint is not supported on this FortiOS version
"""

LIST_SERVICE_GROUPS_DESC = """
List firewall service groups (members and comments) on a FortiGate device (read-only).

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Service group names with member counts and member names
- On HTTP 404: an error stating the endpoint is not supported on this FortiOS version
"""

LIST_SCHEDULES_DESC = """
List recurring, one-time and group schedules on a FortiGate device (read-only).

Each schedule table is queried independently: a failure on one is shown
for that category only and never hides the others.

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Recurring schedules (days, start, end)
- One-time schedules (start, end, expiration)
- Schedule groups and their members
- On HTTP 404: an error stating the endpoint is not supported on this FortiOS version
"""

LIST_IP_POOLS_DESC = """
List IP pools (NAT pools) on a FortiGate device (read-only).

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Pool name, type and address range
- Source range where configured
- On HTTP 404: an error stating the endpoint is not supported on this FortiOS version
"""

LIST_ZONES_DESC = """
List firewall zones on a FortiGate device (read-only).

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Zone name, member interfaces, intrazone traffic setting and description
- An interface-to-zone index showing which zone each interface belongs to
- On HTTP 404: an error stating the endpoint is not supported on this FortiOS version
"""

LIST_DHCP_SERVERS_DESC = """
List configured DHCP server scopes of a FortiGate device (read-only).

This lists scope configuration, not leases (use list_dhcp_leases for leases).

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Per server: id, interface, status, gateway, netmask, IP ranges, lease time, DNS and domain
- The number of reserved (static) addresses per server
- On HTTP 404: an error stating the endpoint is not supported on this FortiOS version
"""

LIST_CENTRAL_SNAT_MAPS_DESC = """
List central SNAT map entries on a FortiGate device (read-only).

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Entry id, status and interfaces
- Original/destination addresses, protocol and NAT IP pool
- On HTTP 404: an error stating the endpoint is not supported on this FortiOS version
"""

GET_SYSTEM_RESOURCES_DESC = """
Get the latest CPU, memory, session and setup-rate values of a FortiGate
device (read-only). Only the current value per resource is returned, never
the history.

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- One current value per resource
- On HTTP 404: an error stating the endpoint is not supported on this FortiOS version
"""

GET_LICENSE_STATUS_DESC = """
Get license and contract entitlement status of a FortiGate device (read-only).

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Entitlement name, status and expiry
- On HTTP 404: an error stating the endpoint is not supported on this FortiOS version
"""

GET_HA_STATUS_DESC = """
Get HA peer status of a FortiGate device (read-only).

A unit with no HA peers is reported as standalone, which is a normal
result and not an error.

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- HA mode (standalone or HA) and peer hostname, serial, priority, role
- On HTTP 404: an error stating the endpoint is not supported on this FortiOS version
"""

GET_ARP_TABLE_DESC = """
Get the ARP table of a FortiGate device (read-only).

Output contains MAC addresses and is sensitive.

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)
- interface: Only entries on this interface (optional)
- limit: Maximum entries to return (optional, default 100, maximum 500)

Returns:
- ARP entries (IP, MAC, interface, age)
- A 'Showing X of N' line when the result is capped
- On HTTP 404: an error stating the endpoint is not supported on this FortiOS version
"""

LIST_DHCP_LEASES_DESC = """
List DHCP leases of a FortiGate device (read-only).

Output contains MAC addresses and hostnames and is sensitive.

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)
- interface: Only entries on this interface (optional)
- limit: Maximum entries to return (optional, default 100, maximum 500)

Returns:
- DHCP leases (IP, MAC, hostname, interface, expiry)
- A 'Showing X of N' line when the result is capped
- On HTTP 404: an error stating the endpoint is not supported on this FortiOS version
"""

GET_IPSEC_TUNNEL_STATUS_DESC = """
Get IPsec VPN tunnel status of a FortiGate device (read-only).

Uses the monitor endpoint only. Pre-shared keys are never returned.

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- Per tunnel: name, remote gateway, status
- Per phase 2 selector: source/destination selectors, status, incoming/outgoing bytes
- On HTTP 404: an error stating the endpoint is not supported on this FortiOS version
"""

LIST_FIREWALL_SESSIONS_DESC = """
List active firewall sessions of a FortiGate device (read-only).

Output contains IP addresses of live traffic and is sensitive.

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)
- count: Maximum sessions to return (optional, default 20, maximum 200; larger values are rejected)
- srcaddr: Only sessions from this literal IPv4/IPv6 address (optional)
- dstaddr: Only sessions to this literal IPv4/IPv6 address (optional)
- srcport: Only sessions from this source port (optional, 1-65535)
- dstport: Only sessions to this destination port (optional, 1-65535)
- proto: Only this protocol (optional: tcp, udp, icmp, sctp or a number 1-255)

Returns:
- Sessions (protocol, source, destination, policy, duration, expiry)
- The requested limit, the number shown and a note when the limit was reached
- Invalid filters are rejected before the device is contacted
- On HTTP 404: an error stating the endpoint is not supported on this FortiOS version
"""

POLICY_LOOKUP_DESC = """
Ask a FortiGate device which firewall policy matches a flow (read-only).

The device evaluates the flow against its own policy table (monitor/firewall/policy-lookup),
so address groups, services, zones and policy order are applied exactly as configured.
No traffic is sent.

Parameters:
- device_id: Identifier of the FortiGate device
- source_ip: Source address of the flow (literal IPv4/IPv6 address)
- destination_ip: Destination address of the flow (same IP version as source_ip)
- protocol: tcp, udp, icmp, sctp or a number 1-255 (optional, default tcp; icmp is an echo request)
- destination_port: Destination port (required for tcp, udp and sctp; 1-65535)
- source_port: Source port (optional, 1-65535)
- source_interface: Interface the traffic arrives on (optional; when omitted it is taken from
  the device's route to source_ip, assuming symmetric routing; an HA secondary unit has no
  route lookup, so pass it there or query the primary)
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- The matched policy id, type and action, or that the flow hits the implicit deny
- The matched policy's configuration (interfaces, addresses, services, schedule, NAT)
- The ingress interface used and whether it was derived from the route
- Invalid parameters are rejected before the device is contacted
- On HTTP 404: an error stating the endpoint is not supported on this FortiOS version
"""

ANALYZE_POLICY_HYGIENE_DESC = """
Analyze the firewall policy base of a FortiGate device for hygiene issues (read-only).

Fetches firewall policies, addresses and address groups, then analyzes the fetched
configuration offline. Nothing is changed on the device.

Parameters:
- device_id: Identifier of the FortiGate device
- vdom: Virtual Domain name (optional, uses device default)

Returns:
- shadowed: policies fully covered by an earlier enabled policy
- duplicate: policies with an identical match and action
- any_any / permissive_any: accept policies with 'all' source/destination and service ALL
- disabled: disabled policies
- Summary counts and notes; a source (address/addrgrp) that could not be fetched is stated
- Shadowing is decided from names and address-group membership only (no subnet arithmetic)
- On HTTP 404 for policies: an error stating the endpoint is not supported on this FortiOS version
"""
