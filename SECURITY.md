# Security policy

## Reporting a vulnerability

Please report security problems in mcpready privately through GitHub: open the repository's **Security** tab and click **Report a vulnerability**. Please don't open a public issue.

You will get an acknowledgement within 2 business days and a status update within 7 days. Once a fix ships, we credit reporters who want credit.

## Scope

- The `mcpready` CLI and GitHub Action in this repository.
- False negatives (a check that should have caught something) are welcome as regular issues unless they reveal a live vulnerability in someone else's server.

## Using mcpready responsibly

Passive scans read only what any MCP client reads when it connects. `--active` sends deliberately invalid requests: run it only against servers you own or have written permission to test.
