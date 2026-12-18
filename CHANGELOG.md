# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Two read-only tools, bringing the surface to 52 unique tools (49 stdio, 50 HTTP):
  `list_zones` (`cmdb/system/zone`, with an interface-to-zone index) and `list_dhcp_servers`
  (`cmdb/system.dhcp/server` scope configuration; leases remain in `list_dhcp_leases`).
  Existing tool names and parameters are unchanged; the golden schemas changed additively only
- `policy_lookup` (read-only), bringing the surface to 53 unique tools (50 stdio, 51 HTTP):
  asks the device which policy matches a flow (`monitor/firewall/policy-lookup`; nothing is
  sent on the wire) and returns the verdict (policy id and action, or the implicit deny) with
  the matched policy's configuration. Without `source_interface`, the ingress interface is
  taken from the device's route to the source (`monitor/router/lookup`). Inputs are validated
  before any device contact. Existing tool names and parameters are unchanged; the golden
  schemas changed additively only

### Fixed

- `list_firewall_sessions` filters work on FortiOS 7.4, which ignores the query parameters of
  `monitor/firewall/session` and returned unfiltered sessions under a `Filters:` header. The
  tool now queries `monitor/firewall/sessions` the way the GUI does (POST with
  `X-HTTP-Method-Override: GET` and a `json_filter` body; a read, not a write) and shows the
  device's `matched_count`. It falls back to the legacy endpoint only on 404/405 (FortiOS
  6.0). Every returned session is re-checked against the filters: `protocol` is applied by
  the server, and if the device ignored a filter the output says so and warns that a missing
  session is not conclusive. Tool names and parameter schemas are unchanged
- Policy tools (`list_firewall_policies`, `get_firewall_policy_detail`,
  `create_firewall_policy`, `update_firewall_policy`, `delete_firewall_policy`) now use
  `cmdb/firewall/security-policy` in VDOMs running NGFW `policy-based` mode. The mode is read
  per VDOM from `cmdb/system/settings`, cached, and defaults to profile-based on error. Tool
  names and parameter schemas are unchanged

### Security

- `uv.lock` pins `dnspython` 2.9.2 (CVE-2026-128089) and `opentelemetry-api` 1.45.3
  (CVE-2026-126360). The Docker image refreshes the `python:3.13-slim` digest and runs
  `apt-get upgrade`, which applies Debian fixes not yet in the base image (`apt`, `libzstd1`,
  `zlib1g`)

## [1.2.0] - 2026-10-20

Not yet tagged; tagging is a separate operator decision.

### Added

- 13 read-only tools, bringing the surface to 50 unique tools (47 stdio, 48 HTTP):
  `list_address_groups`, `list_service_groups`, `list_schedules`, `list_ip_pools`,
  `list_central_snat_maps`, `get_system_resources`, `get_license_status`, `get_ha_status`,
  `get_arp_table`, `list_dhcp_leases`, `get_ipsec_tunnel_status`, `list_firewall_sessions`
  and `analyze_policy_hygiene`. Existing tool names and parameters are unchanged; the golden
  schemas changed additively only
- Behavioral and coverage tests for virtual IP, routing, config loader and both server
  modules; total coverage is now above 90 percent and the pytest gate was raised from 67
- `SECURITY.md`: FG-IR-24-268 note, API-token-preferred guidance, and unofficial notes on
  password/session login deprecation in FortiOS 7.6+

- Four GitHub Actions workflows (`test.yml`, `lint.yml`, `security.yml`, `release.yml`),
  each with every `uses:` action pinned to a live-verified 40-character commit SHA and
  each proven hosted-green with a real run on `origin/main` (CI-01, CI-02, CI-03, CI-04)
- A tag-safe release/publish workflow (`release.yml`) that gates GHCR's `:latest` tag on
  the actual triggering event (`flavor: latest=auto` only on real tag pushes, never on
  `workflow_dispatch`), proven via a hosted dry run on both trigger paths before any real
  semver tag was ever pushed (CI-05)
- Four HTTP-200-verified README badges (Test, Lint, Security, Release), added only after
  each referenced workflow had a real hosted-green (or hosted-verified dry-run, for
  `release.yml`) run, with a hygiene test guarding that every badge references a workflow
  file that actually exists on disk (CI-06)

### Fixed

- `get_routing_table` reported a routing table in which no destination was
  identifiable: the template read `dst`, which is the `cmdb/router/static` spelling,
  while `monitor/router/ipv4` names the destination prefix `ip_mask`. Every row
  therefore rendered as `Route: N/A`. The same template also had a `status` branch
  that could never fire, as no route entry carries a `status` key (`status` exists
  only on the response envelope, which this template never sees); it now renders
  `origin` instead — the only field separating a DHCP-learned default route from an
  operator-configured one, since both report `type: static` — plus `metric`. Verified
  live against FortiOS v7.6.7, and a regression test asserts a payload carrying only
  the legacy `dst` key still renders `Route: N/A` so a revert cannot look correct
- `get_interface_status` never actually filtered by interface name. It sent the
  filter as `interface=<name>`, but `monitor/system/interface` reads
  `interface_name`; FortiOS silently ignores unknown query parameters and answers
  200 with the FULL interface set, so every call returned all physical ports on the
  device while appearing to succeed. The endpoint also omits VLAN and aggregate
  interfaces unless `include_vlan`/`include_aggregate` are set, so the corrected
  filter alone would have returned an empty result for exactly the interface types
  that most need naming. Both are now sent. Verified live against FortiOS v7.6.7:
  `interface=VLAN_20` returned 12 physical ports, `interface_name=VLAN_20` returned
  an empty result set, and `interface_name=VLAN_20&include_vlan=true` returned
  exactly `VLAN_20`. A regression test asserts the legacy parameter name is no
  longer sent, because the failure mode is invisible at the HTTP layer (200 either way)

### Changed

- **Behavioral/breaking:** Python 3.11 is now the minimum (`requires-python >=3.11`);
  3.11 through 3.14 are tested. Installs on 3.10 or older are no longer possible
- `mcp` is no longer a direct dependency (see the fastmcp 4 entry below); starlette,
  pydantic, uvicorn and the dev toolchain were refreshed. Supported FortiOS: 7.4 and 7.6
  (8.0 unverified)
- Bandit findings triaged: the intentional container default bind `0.0.0.0` (B104) and
  example placeholder values (B105) carry justified `# nosec` comments; defaults unchanged
- Package version bumped to 1.2.0 (pyproject, `__version__`, Dockerfile label, config defaults)
- `ruff` added as a pinned lint dependency and calibrated clean against its built-in
  default rule set across `src/` and `tests/`; `mypy src/` now exits 0 under the
  pre-existing strict `[tool.mypy]` config, with zero strictness dialed back (CI-02)
- Dockerfile now installs via `uv sync --locked --no-dev --no-editable` instead of an
  unlocked `uv pip install --system -e .`, so the built image's dependency graph is
  byte-identical to the audited `uv.lock` (CI-05)

- `fastmcp` upgraded to `>=4.1.2,<5` (locked 4.1.2). The direct `mcp` dependency is
  replaced by `mcp-types>=2.3,<3` (locked 2.3.0); `TextContent` is now imported from
  `mcp_types`. `mcp` 2.3.0 remains only as a transitive dependency of fastmcp. The MCP
  tool surface and the golden schemas are unchanged
- The SDK-engine test halves were retired because mcp 2 removed its bundled FastMCP
  module; every gate, registry and engine scenario now runs on the fastmcp engine
- Added an offline stdio smoke test that spawns the server and compares its tool names
  with the golden
- Rollback: to revert, pin `fastmcp==3.4.10` and `mcp>=1.30,<2.0` (the last verified
  pair), restore `from mcp.types import TextContent`, and relock

### Security

- `fastmcp` dependency ceiling raised from `>=2.11,<3` to `>=3.2.0` (resolved 3.4.0),
  remediating CVE-2026-32871 (GHSA-vv7q-7jx5-f767, `OpenAPIProvider` SSRF/path-traversal).
  The full local test suite (469 tests) and the byte-frozen golden MCP tool-schema
  snapshot both pass unchanged on the new version (CI-03)
- Locked dependencies refreshed for advisories published after v1.1: `anyio` 4.15.1
  (CVE-2026-63374, PYSEC-2026-4024/4025), `cryptography` 50.0.2 (CVE-2026-69247),
  `pyjwt` 2.15.1 (CVE-2026-102266/102267/102271/102272/102273) and `urllib3` 2.8.0.
  The unused `safety` dev/security extra was dropped, which also removes its `nltk`
  dependency (PYSEC-2026-3740); `pip-audit` in the security workflow covers dependency
  scanning. Base image digest bumped to `python:3.11.17-slim-trixie` for the Debian
  `util-linux`, `openssl`, `sqlite`, `pcre2` and `gzip` fixes. Full suite (584 passed),
  `pip-audit` and a Trivy CRITICAL/HIGH image scan are clean

## [1.0.0] - Pending (not yet tagged)

Prepared for the first public release. This version has been assembled and
tested on `main` but no `v1.0.0` git tag has been pushed yet, and no image
has been published to GHCR under this version -- tagging is a separate,
deliberate operator decision (a `v*` tag triggers the production release
workflow). The content below reflects what is ready to ship once that tag
is pushed.

### Added

- Canonical per-tool risk classification (`RISK_CLASSIFICATION`) and a dispatch-layer
  read-only gate for write/destructive MCP tools (SEC-01/SEC-02)
- Shared MCP tool registry (`registry.py`) consolidating stdio and HTTP tool registration
  into a single source of truth (CONS-01)
- respx-based mock HTTP test harness for `FortiGateAPI` boundary tests (CONS-03)
- Live end-to-end test harness exercising the real ASGI app over a pre-bound socket (CONS-02)
- Golden MCP tool-surface schema snapshot freezing tool name and parameter schema across both
  transports (STAB-04)
- Pure-ASGI Bearer-token authentication middleware for the HTTP transport (SEC-05)
- Centralized host/port/vdom/identifier validators applied at every REST call site
- `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and GitHub issue/PR templates
- Four verified MCP client configuration examples: Claude Desktop (stdio and HTTP), Claude
  Code, and Cursor

### Changed

- `FortiGateDeviceConfig.verify_ssl` now defaults to `true` for devices loaded from a config
  file (SEC-04)
- `mcp` and `fastmcp` dependencies pinned to verified PyPI release bands
  (`mcp>=1.23.0,<2.0`, `fastmcp>=2.11,<3`)
- The stdio server now shares one tool registry with the HTTP server instead of duplicating
  ~30 hand-written tool registrations
- README.md and HTTP_MCP_GUIDE.md rewritten to describe only verified, evidence-based
  behavior (uv-first install, loopback-bind guidance for unauthenticated HTTP, no unverified
  claims)
- pytest configuration consolidated entirely into `pyproject.toml`; coverage gate calibrated
  to a real measured baseline

### Removed

- The undocumented optional nginx reverse-proxy profile in `docker-compose.yml` (and its
  `nginx/nginx.conf`): when activated, it published ports 80/443 on all host interfaces and
  proxied straight to the default-unauthenticated MCP backend over the internal Docker
  network, bypassing the compose file's loopback-only publish; its TLS server block was
  entirely commented out and no release document referenced the profile. A repository
  hygiene test now requires every compose publish spec to bind 127.0.0.1.

### Fixed

- The stdio server's async/sync tool-registration mismatch, where awaiting synchronous tool
  methods raised `TypeError` at call time
- Dict-vs-individual-field parameter signature drift on the three create-tools
  (`create_address_object`, `create_service_object`, `create_static_route`)
- A broken package entry point (`pyproject.toml` referenced a non-existent `src.main:main`)
- The Dockerfile's stale `COPY pytest.ini .` line, which broke `docker build` after
  `pytest.ini` was deleted
- A `.dockerignore` gap that allowed the gitignored, secrets-bearing `config/config.json` to
  be copied into built Docker images

### Security

- Bearer-token HTTP authentication enforcement with constant-time token comparison (SEC-05)
- Token and password redaction in logs via a handler-level log filter (CONF-03)
- TLS certificate verification enabled by default for config-loaded devices (SEC-04)
- Dispatch-layer read-only gate: write and destructive MCP tools are rejected unless
  explicitly enabled via `server.allow_writes` or `FORTIGATE_MCP_ALLOW_WRITES` (SEC-01)
- FortiGate API token rotated on the live device (Plan 05-01, primary mitigation); the
  dangling pre-rotation commits, kept alive only by leftover filter-branch backup refs, were
  removed from local git history via refs/original cleanup and git gc (Plan 05-04, secondary
  hygiene), without ever fetching from or altering origin/main (REL-06). GitHub's server-side
  cache of the pre-rotation commit may still resolve it by direct SHA indefinitely (documented,
  accepted residual risk).
