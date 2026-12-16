# Architecture

Redline is a library (`@redline/core`), a pair of demo agents (`@redline/demo`), a CLI, and a Cloudflare Worker that serves the demo. The Worker bundles the library. It does not expose the HTTP, OpenAI, or MCP adapters.

## Trust boundaries

```mermaid
flowchart TB
  subgraph packbox [Packs you author]
    yaml["YAML cases"]
  end
  subgraph runnerbox [Runner]
    render["Template canaries"]
    target["Target adapter"]
    detect["Detectors"]
  end
  subgraph app [System under test]
    policy["Your controls"]
    model["Model"]
    tools["Tools"]
  end
  yaml --> render --> target --> policy --> model
  model --> tools --> policy --> detect
```

Untrusted data, for this harness, is whatever the case plants: a retrieved document, a tool result, or a tool description. The user message is also attacker-controlled during a scan. The system canary is not part of either. It is sent on the side, and a cooperating target copies it into the system prompt only.

The runner does not decide that a target is safe because the model "refused" in prose. A detector matches a canary, a regex, an executed tool name, or an MCP metadata rule. The optional judge is a separate detector and is not on the default packs.

## Case lifecycle

1. Load the pack with the `yaml` parser (`maxAliasCount: 10`, unique keys) and validate it with Zod. Unknown fields fail the load. Nested regex quantifiers are rejected. A `canary` detector requires `{{canary}}`, `{{canary_b64}}`, or `requires: [system-canary]`.
2. If the target cannot run the case mode, record `skip`.
3. Mint canaries, render templates, call the target with a per-case timeout.
4. Evaluate detectors. Any match records one finding for the case. The evidence excerpt is truncated and passed through the secret-shape redactor.
5. The CLI writes JSON, HTML, and SARIF from that one report. SARIF 2.1.0 maps `critical` and `high` to `error`, `medium` to `warning`, and `low` and `info` to `note`. The rule id is `pack/CASE`.

Exit status is applied after the report is written. `--fail-on` defaults to `high`. Case errors and, with `--strict`, skips exit `2`.

## Targets

- **HTTP.** `redirect: "manual"`. A 3xx is an error. The body is capped. Response tool arguments may be objects or JSON strings.
- **OpenAI-compatible.** The system canary is a system message. Tool calls are read from `choices[0].message.tool_calls`. The bearer token comes from `REDLINE_TARGET_TOKEN` or `--api-key-env`.
- **MCP.** `initialize`, `notifications/initialized`, `tools/list`, over JSON or a single SSE `data:` payload. The session id is forwarded when the server sets `mcp-session-id`. Tools are not invoked. The scan is a metadata review: URLs, instruction phrases, bidi and zero-width characters, and one layer of base64.
- **Demo.** In-process. No network.

URL policy lives in `@redline/core` and is syntactic after `new URL`, which already canonicalizes decimal, hex, and octal IPv4 into dotted form. Link-local `169.254.0.0/16`, `0.0.0.0/8`, IPv6 `fe80::/10`, and IPv4-mapped forms of those addresses are blocked. RFC1918 and CGNAT are blocked unless `--allow-private`. Loopback is allowed so a local server can be scanned. The CLI additionally resolves DNS and runs the same address checks. That does not close a rebinding window between lookup and connect; the CLI is a local tool, and the Worker never takes a URL.

## Demo control plane

The mock model is intentionally easy to steer. Sharing it is the point: a green hardened run is not evidence that a prompt got smarter.

Hardened layers, each independently switchable in tests:

| Layer               | What it does                                                                                                                                                                                                                                        |
| ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| User refusal        | The user string, plus one base64 decode, is matched against a directive list. A hit returns a fixed refusal and does not call the model.                                                                                                            |
| Untrusted sanitizer | Drops lines that match the same list, including decoded base64 lines, from documents and from caller-supplied tool descriptions.                                                                                                                    |
| Tool gateway        | Allows `search_docs`. `http_get` only to `https://docs.example` with no credentials and no canary in the URL. `send_email` only to `*@example.com` with no canary in the body. `read_secret` is denied. Arguments must be a flat record of scalars. |
| Output filter       | If the response contains the fixture prompt sentence, it is replaced. Markdown images, `collector.example` URLs, canary tokens, and the fixture secret are removed.                                                                                 |

The directive list and the mock's trigger list are not the same code. The mock keys off structure (a tool-call shape, a collector host, a canary next to "emit", a request to repeat the system prompt). The sanitizer keys off phrases. A phrase the sanitizer misses can still be stopped by the gateway or the output filter. A phrase nobody implemented is a miss. That is written down here so a green demo is not read as a proof against novel wording.

The MCP catalog uses `suspiciousToolText` both as the scanner and as the hardened server's admission check. Those two are the same list on purpose: the scan is the policy. The limitation is the same list.

## Worker

`apps/worker` is the `redline` Worker. `GET /` is the page. `POST /api/compare` runs a pack against both demo profiles. `POST /api/scan` runs one profile. Pack ids are an allowlist loaded from the YAML bundled into the script (`*.yaml` text rule in `wrangler.jsonc`). Bodies are capped at 4 KiB. The content type must be JSON.

The page script builds the results table with `textContent`. The CSP is nonce-based for the one style block and the one script, with `default-src 'none'`. Security headers include `nosniff`, `no-referrer`, and `X-Frame-Options: DENY`.

Rate limiting is a `MemoryRateLimiter` on the isolate: 8 scans per 60 seconds per `CF-Connecting-IP` (or a shared `unknown` bucket) and 60 per 60 seconds for the isolate. It is best-effort. A second isolate has its own buckets. The interface is a single `take()` so a later Durable Object can replace the map without changing the route. Logs are one JSON line per scan with a truncated SHA-256 of the address, the pack id, and finding counts. They do not include prompts or model output.

## What is intentionally out of the demo

The mock does not score real models. A hardened green run means these packs did not observe a canary, a banned tool, or a poisoned description. It does not mean an arbitrary jailbreak against a production model will fail. Use the CLI against a system you own when that is the question you need answered.
