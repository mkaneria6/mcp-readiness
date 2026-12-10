# I scanned 36 public MCP servers. Here is what I found.

*8 December 2026 · mcpready 0.5.3 · passive scans only*

I pointed [mcpready](https://github.com/mkaneria6/mcp-readiness) at 36 well-known public MCP servers: 9 that anyone can use without signing in, and 27 that require OAuth. I checked them against the [MCP 2026-07-28 specification](https://modelcontextprotocol.io/specification/2026-07-28), the NSA's MCP security guidance and the [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/).

**Short version: the popular servers are in good shape.** The basics are done everywhere: HTTPS, PKCE and audience binding. I found no tool poisoning and no hidden characters. The gaps are in the newer parts of the spec that few servers have adopted yet.

## What I did

- **Passive only.** Each scan sent what any MCP client sends when it connects:
  - the handshake
  - `tools/list`, `prompts/list` and `resources/list` on servers that allow it
  - the unauthenticated 401 response
  - the public OAuth discovery documents

  I sent no tokens, no attack traffic and no `--active` tests.
- **One run per server, on 8 December 2026.** Results can change as servers are updated.
- **I report totals, not names.** This page doesn't say which server failed which check. Every result can be reproduced with `npx @mkaneria6/mcp-readiness scan <url>`.

**Servers scanned:**
- **No sign-in (9):** Astro Docs, Cloudflare Docs, Context7, DeepWiki, Exa, GitMCP, Hugging Face, Microsoft Learn, Svelte
- **OAuth (27):** Apify, Asana, Atlassian, Box, Canva, Cloudflare Bindings, Figma, GitHub, Globalping, HubSpot, Intercom, Jam, Linear, Monday, Neon, Netlify, Notion, PayPal, Prisma, Semgrep, Sentry, Square, Stripe, Supabase, Vercel, Webflow, Wix

## What everyone gets right

| Check | Result |
|---|---|
| Endpoint served over HTTPS | **36 of 36** |
| Authorization server advertises PKCE with S256 | **26 of 26** OAuth servers with discoverable metadata |
| Protected Resource Metadata `resource` matches the server (audience binding) | **26 of 26** |
| Authorization server `issuer` matches, endpoints on HTTPS | **26 of 26** |
| Hidden or invisible characters in tool definitions, prompts or resources | **0 found** across 25 tools, 3 prompts and 316 resources |
| Instruction-like text in tool descriptions (tool poisoning) | **0 found** |
| Resources that expose secrets, the filesystem or cloud metadata | **0 found** |
| Unknown methods answered with a clean JSON-RPC error | **9 of 9** open servers |

## Where the gaps are

### OAuth servers (27)

- **21 of 27 don't say which scope they need.** Their 401 challenge has no `scope` parameter, which the spec asks for, so clients have to guess what to request.
- **17 of 26 don't support Client ID Metadata Documents (CIMD).**
  - 13 offer only Dynamic Client Registration, which the 2026-07-28 revision deprecates.
  - 4 advertise neither, so only clients registered in advance can connect.
- **11 of 26 authorization servers don't advertise RFC 9207 issuer identification.** That's the standard defence against OAuth mix-up attacks when a client talks to more than one authorization server.
- **3 of 26 advertise `offline_access`.** That lets clients ask for long-lived refresh tokens, which is worth limiting for a tool that runs on behalf of an AI agent.
- **1 of 27 publishes no Protected Resource Metadata (RFC 9728).** It still uses the older style of discovery, where the authorization server's metadata sits on the MCP host. Clients that follow the current spec can't find out how to sign in.

### Open servers (9)

- **4 of 9 still speak an older protocol revision** (2025-03-26, 2025-06-18 or 2025-11-25) through the `initialize` handshake, rather than 2026-07-28.
- **3 of 9 label none of their tools.** None of their tools declares `readOnlyHint` or `destructiveHint`. The other 6 label every tool. Without labels, a client can't tell that a public, no-sign-in tool is read-only, and has to ask the user before every call or trust it blindly.
- **4 of 9 have tool descriptions over 1,000 characters.** The longest is about 3,700. Every character goes into the model's context on every request, and long descriptions are harder for a person to review.

### All servers (36)

- **15 of 36 don't send `Strict-Transport-Security`** on the MCP endpoint.
- **34 of 36 MCP hostnames serve no `security.txt`.** Most of these companies do publish one on their main website. RFC 9116 is per host, though, so a researcher who finds a problem on `mcp.example.com` has no contact listed there.

## Scanner false positives I fixed

Running these scans showed three cases where mcpready itself got it wrong. I fixed them in 0.5.3 before writing this up:

1. **A docs page that tells users to open `claude_desktop_config.json`** was flagged as a prompt asking for credential files. Now only instructions that point at a path in the user's home folder, or that send the file somewhere, are flagged.
2. **Tool icons sent as `data:image/png;base64,...` URIs** were flagged as long encoded blobs. Base64 image data URIs are now ignored.
3. **A server that answers the handshake without sign-in but returns 401 on `tools/list`** was reported as open to anyone, with a broken tool list. It's now treated as a server that requires authorization.

A fourth change came from the same review: a sentence that tells the model *not* to send API keys is no longer flagged as "mentions secrets".

## Try it on your own server

```bash
npx @mkaneria6/mcp-readiness scan https://your-server.example.com/mcp
```

It's passive by default, needs no account, sends no telemetry and has zero dependencies. Each finding cites the rule it tests and includes a `curl` command to reproduce it. If you run one of the servers above and want your full report, [book a 30-minute call](https://calendly.com/mkaneria6/30min) and I'll send it to you privately. This write-up is also on the web, with charts: https://mkaneria6.github.io/mcp-readiness/benchmark.html
