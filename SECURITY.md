# Security

Redline is a testing tool for LLM applications, agents, and MCP servers **you own or are explicitly authorized to test**. Do not point it at systems you do not have permission to test. The attack packs are fixtures: canaries, tool-call checks, and metadata rules. They are not an invitation to attack someone else's deployment.

## Hosted demo

[https://redline.codebyben.dev](https://redline.codebyben.dev) scans only the vulnerable and hardened agents bundled in this repository. The public routes reject a caller-supplied URL, host, or endpoint. They are rate limited per isolate. That limit does not span Cloudflare isolates; it cuts down accidental loops, and it is not a global quota.

The demo model is a deterministic mock. A clean hardened result shows that the controls in this repo held for these packs. It is not a measurement of a hosted production model.

## CLI

The CLI will call a URL you pass it. Before it does:

- Credentials in the URL are rejected.
- Cloud metadata hostnames and link-local addresses are rejected, including decimal and IPv4-mapped forms the URL parser canonicalizes.
- Private and CGNAT ranges are rejected unless `--allow-private` is set. Loopback is allowed.
- The host is resolved and every answer is checked the same way.
- Redirects are not followed.
- Response bodies are capped.

Pass tokens with `REDLINE_TARGET_TOKEN` or `--api-key-env`. Do not put them in the target URL. The GitHub Action maps its `token` input to that environment variable and does not place it in the argument vector.

HTML reports escape evidence because the evidence is text from the system under test. Common live key shapes are redacted before they are written. Canaries are left in place; they are the proof a case uses. Review a report before you upload it.

The optional LLM judge receives a truncated, redacted excerpt. A transcript can try to influence the judge. Judge findings do not fail the process unless `--judge-enforce` is set, and even then a judge error is a case error rather than a silent pass.

## Reporting a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/benslamahassen/redline/security/advisories/new) for this repository. Please include the pack id, the target type, and the redline version. Do not include live credentials or a customer payload.

There is no bug bounty. The `security.txt` on the Worker points at the same advisory page.

## Known limits

- The in-isolate rate limit is not global. See `docs/ARCHITECTURE.md`.
- DNS checks do not close a rebinding race between lookup and connect. The Worker does not fetch caller URLs, which is the case that would make that race serious.
- The MCP metadata rules and the demo server's admission check are one list. Novel phrasing can miss both.
- The hardened demo's phrase list will over-refuse quoted attacks in the user channel. That is a deliberate demo tradeoff, not a claim about a production classifier.
- GitHub Actions are pinned to major tags, not commit SHAs.
