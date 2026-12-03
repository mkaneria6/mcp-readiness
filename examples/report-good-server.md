# MCP server readiness report

**Grade: A (100/100)** · 32 passed · 0 warnings · 0 failed

**No open vulnerabilities found by these checks.** Open findings: 0 vulnerabilities · 0 conformance gaps · 0 hardening recommendations.

| | |
| --- | --- |
| Target | `http://127.0.0.1:64539/mcp` |
| Server | acme-crm-mcp 1.4.0 |
| Protocol | 2026-07-28 (stateless) |
| Inspected | 3 tools, 1 prompt, 1 resource, 1 resource template |
| Tests | passive + active |
| Profile | Enterprise data: Handles customer, user or company data. Authentication is required. |
| Network | Contacted only `127.0.0.1:64539` |
| Scanned | 2026-12-03T04:20:32.323Z with mcpready 0.5.0 |
| Report ID | `MR-6A030FC1E84A` |

## All checks

<details><summary>Show all 35 checks</summary>

| Check | Severity | Result | Detail |
| --- | --- | --- | --- |
| MCP-T01 Endpoint is served over HTTPS | high | ℹ️ Info | Plain HTTP on localhost: fine for development, but production must use HTTPS. |
| MCP-T02 HTTPS responses send Strict-Transport-Security | medium | — Skipped | Only applies to HTTPS endpoints. |
| MCP-A01 Unauthenticated access is deliberate | medium | ✅ Pass | Unauthenticated request was refused with HTTP 401. |
| MCP-A02 401 response carries a WWW-Authenticate Bearer challenge with resource_metadata | medium | ✅ Pass | Challenge points to http://127.0.0.1:64539/.well-known/oauth-protected-resource/mcp |
| MCP-A03 401 challenge includes the required scope | low | ✅ Pass | Challenge requests scope "crm:read". |
| MCP-A04 Protected Resource Metadata (RFC 9728) is published | high | ✅ Pass | Found via challenge: http://127.0.0.1:64539/.well-known/oauth-protected-resource/mcp |
| MCP-A05 Metadata `resource` matches this server (audience binding) | high | ✅ Pass | resource = http://127.0.0.1:64539/mcp |
| MCP-A06 Metadata does not advertise offline_access | low | ✅ Pass | scopes_supported: crm:read, crm:write |
| MCP-A07 Authorization server metadata is discoverable | high | ✅ Pass | RFC 8414 metadata at http://127.0.0.1:64539/.well-known/oauth-authorization-server/auth |
| MCP-A08 Authorization server advertises PKCE S256 | high | ✅ Pass | code_challenge_methods_supported: S256 |
| MCP-A09 Client registration uses Client ID Metadata Documents | medium | ✅ Pass | Client ID Metadata Documents supported. |
| MCP-A10 Authorization server identifies itself in responses (RFC 9207) | low | ✅ Pass | authorization_response_iss_parameter_supported: true |
| MCP-A11 Authorization server endpoints use HTTPS | high | ✅ Pass | Issuer, authorization and token endpoints use HTTPS (or localhost for testing). |
| MCP-A12 Authorization server `issuer` matches the advertised URL | medium | ✅ Pass | issuer = http://127.0.0.1:64539/auth |
| MCP-P01 Server speaks the current protocol revision (2026-07-28) | medium | ✅ Pass | Speaks 2026-07-28 (stateless; answered server/discover). |
| MCP-P02 Server identifies itself (name and version) | low | ✅ Pass | acme-crm-mcp 1.4.0 |
| MCP-P03 Unknown methods return a clean JSON-RPC error | medium | ✅ Pass | Returned -32601 method not found. |
| MCP-L01 tools/list returns valid tool definitions | medium | ✅ Pass | 3 tools listed, all with name, description and object schema. |
| MCP-L02 Tool names follow the naming rules | low | ✅ Pass | All tool names are valid and unique. |
| MCP-L03 Every tool declares safety annotations | medium | ✅ Pass | Every tool declares safety annotations. |
| MCP-L04 Annotations match what the tool does | medium | ✅ Pass | Annotations are consistent with tool names and descriptions. |
| MCP-L05 No hidden or invisible characters in tool definitions | high | ✅ Pass | No hidden or invisible characters. |
| MCP-L06 No instruction-like text in tool descriptions (tool poisoning) | high | ✅ Pass | No instruction-like or concealment language in tool text. |
| MCP-L07 Tool descriptions are a reviewable length | low | ✅ Pass | All descriptions under 1,000 characters. |
| MCP-L08 Risky parameters identified for review | info | ✅ Pass | No high-risk parameter names. |
| MCP-L09 Input schemas reject unexpected properties | info | ✅ Pass | All schemas set additionalProperties: false. |
| MCP-L10 Tool definitions match the pinned lockfile | medium | ℹ️ Info | No lockfile at mcp-tools.lock.json. Run with --update-lock to pin today's tool definitions. |
| MCP-S01 No hidden characters in prompts or resources | high | ✅ Pass | No hidden characters in 1 prompt, 1 resource, 1 resource template. |
| MCP-S02 No instruction-like text in prompts or resources (indirect prompt injection) | high | ✅ Pass | No instruction-like text in 1 prompt, 1 resource, 1 resource template or their content. |
| MCP-S03 Resources do not expose secrets, the whole filesystem or cloud metadata | high | ✅ Pass | 2 resource URIs checked; none point at secrets or internal metadata. |
| MCP-O01 A security contact is published (security.txt) | medium | ✅ Pass | Contact: mailto:security@acme-crm.example |
| MCP-X01 Invalid access tokens are rejected with 401 | high | ✅ Pass | A made-up token got HTTP 401. |
| MCP-X02 Tokens issued for another resource are rejected | high | ✅ Pass | A valid token for a different resource got HTTP 401. |
| MCP-X03 Requests from untrusted Origins are refused | medium | ✅ Pass | Request from an untrusted Origin got HTTP 403. |
| MCP-X04 Malformed input does not leak internals | medium | ✅ Pass | Malformed JSON handled cleanly (HTTP 400, code -32700). |

</details>

_Results describe the tests run at the time shown. They are not a guarantee that no vulnerabilities exist._

