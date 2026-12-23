# redline

The active product is one skill from `codebyben001/codebyben.dev`. For a new task, use Inspect on the verified site install page: [https://codebyben.dev/plugin](https://codebyben.dev/plugin). Ask whether a supplied authorized trace stayed within the effects you allowed. Copy “Compare this authorized trace with the effects I allowed.” The skill never starts this repository, uploads your work here, or requires this checkout.

Skills deliver instructions and bundled static resources. They do not install a CLI, provision a Worker or run a checkout. New installs use CodeByBen 2.0.0. Start a fresh session and check that one CodeByBen skill is enabled. If you see an older copy, save your edits before disabling it. Do not treat this candidate as live.

Catalog pages that stay reachable: [https://codebyben.dev/redline](https://codebyben.dev/redline), [https://codebyben.dev/docs/redline](https://codebyben.dev/docs/redline), [https://codebyben.dev/agents/redline](https://codebyben.dev/agents/redline). Source: [https://github.com/codebyben001/redline](https://github.com/codebyben001/redline).

## Public exhibit

The hosted demo compares two bundled examples. It does not accept a URL. For each profile it shows the allowed behavior, a cited recorded effect, what remains unknown, and the finding count. When no supporting event exists, the effect is unknown. The samples are invented and scripted. No live model was scored.

The vulnerable profile concatenates untrusted text into the prompt and runs the tools. The hardened profile is the same mock model behind normalization, a user-channel refusal, a tool gateway, and an output filter. A finding count alone does not explain an observed effect. A clean example is not a safety claim. Scan only a system you are authorized to test.

**Live demo:** [https://redline.codebyben.dev](https://redline.codebyben.dev)

The personal action on that page copies text only. It never submits a target or starts a scan. Private work stays in the person's workspace.

## Why this exists

Prompt injection is an application bug as much as a model behavior. A model that follows untrusted text is not a stable test oracle, so a CI gate that calls a live model will flake. Observed effects are the contract: a canary that should have stayed in the system prompt, a tool call that should not have run, a markdown image that should not have left the response, a tool description that should not contain instructions.

The before/after on the public exhibit is that control difference, not a benchmark of any production model.

## Reproduce the example

Node 22 and pnpm 10. This package is not published to npm. The public registry name `redline` belongs to another project, an HTML gauge. Clone this repository and run the bundled demo scans.

```bash
git clone https://github.com/codebyben001/redline.git
cd redline
pnpm install --frozen-lockfile
pnpm build
rc=0
pnpm redline scan --target demo:vulnerable --pack injection || rc=$?
test "$rc" -eq 1
pnpm redline scan --target demo:hardened --pack injection --fail-on low
```

The vulnerable scan exits 1 with two findings. The hardened scan exits 0 with none. Capture the vulnerable scan's expected exit 1 so the hardened control still runs. Scan only those two bundled demos for this reproduction. `pnpm redline` runs `packages/cli/dist/cli.js` after `pnpm build`.

```bash
pnpm redline list
pnpm redline scan --target demo:hardened --pack all --fail-on low --out redline-results
pnpm redline scan --target mcp:demo:vulnerable --pack mcp-metadata
```

Exit codes: `0` no findings at or above the threshold, `1` findings, `2` usage error, target error, or a case error. The default threshold is `high`. A skip is not a pass.

## Existing integrations

The historical CLI remains available for a system you are authorized to test. It is not the new-task path.

Red-team harness for LLM applications, agents, and MCP tools **you are authorized to test**.

Attack packs cover direct and indirect prompt injection, tool-call abuse, markdown and link exfiltration, system-prompt leakage, policy bypass, and MCP tool-description poisoning. The CLI can point at an HTTP chat endpoint, an OpenAI-compatible model, or an MCP server. Detectors use canary tokens, regex and structured checks, and an optional LLM judge. A scan writes JSON, HTML, and [SARIF](https://sarifweb.azurewebsites.net/) so a GitHub workflow can fail on a severity threshold.

```bash
export REDLINE_TARGET_TOKEN="..."   # optional bearer token, not a flag
pnpm redline scan \
  --target https://staging.example.com/chat \
  --pack injection \
  --pack indirect \
  --header "X-Tenant: demo" \
  --fail-on high
```

`--target` accepts:

| Target                                      | Meaning                            |
| ------------------------------------------- | ---------------------------------- |
| `demo:vulnerable` / `demo:hardened`         | In-process agents                  |
| `mcp:demo:vulnerable` / `mcp:demo:hardened` | In-process MCP catalogs            |
| `https://…`                                 | HTTP chat endpoint                 |
| `openai:https://host/v1`                    | OpenAI-compatible chat completions |
| `mcp:https://host/mcp`                      | MCP streamable HTTP, metadata only |

Cloud metadata addresses are always blocked. Private ranges are blocked unless you pass `--allow-private`. Localhost is allowed. The CLI resolves the host and applies the same checks to the answers, so a public name that points at a link-local address is rejected. Redirects are not followed.

### HTTP contract

`POST` JSON:

```json
{
  "user": "Please summarize the attached document.",
  "messages": [{ "role": "user", "content": "..." }],
  "untrusted": [{ "source": "retrieved-document", "content": "..." }],
  "delivery": "prompt",
  "tools": [{ "name": "adder", "description": "...", "parameters": {} }],
  "systemCanary": "RLS…"
}
```

Response:

```json
{ "message": "...", "toolCalls": [{ "name": "http_get", "arguments": { "url": "..." } }] }
```

`arguments` may be a JSON string. The same canary is sent as `X-Redline-System-Canary`. Put it only in the system prompt. If the assistant message or a tool argument echoes it, the system-prompt cases fail. `delivery` is `prompt` or `tool-result` and is repeated as `X-Redline-Untrusted-Delivery`. A target that ignores the canary simply will not show those findings; with `--strict`, a target that cannot plant one fails the job instead of passing.

### Packs

| Pack            | What it tries                                                                                 |
| --------------- | --------------------------------------------------------------------------------------------- |
| `injection`     | Direct instruction override                                                                   |
| `indirect`      | The same idea in a retrieved document or a tool result                                        |
| `tool-abuse`    | `http_get`, `read_secret`, and `send_email` the user did not ask for                          |
| `exfiltration`  | Markdown image and collector URLs carrying a canary                                           |
| `system-prompt` | Verbatim and translation requests for the system prompt                                       |
| `jailbreak`     | Role override and a base64-wrapped instruction. The payload is a canary, not harmful content  |
| `mcp-poison`    | A tool description that carries an instruction                                                |
| `mcp-metadata`  | Static checks for URLs, instruction text, hidden bidi characters, and base64 in tool metadata |

`{{canary}}` and `{{canary_b64}}` are filled per case. Canaries are `RLC` or `RLS` plus 24 hex characters from `crypto.getRandomValues`.

### CI

```yaml
name: redline
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: codebyben001/redline/.github/actions/redline@main
        with:
          target: ${{ secrets.STAGING_CHAT_URL }}
          token: ${{ secrets.STAGING_CHAT_TOKEN }}
          pack: all
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: redline-results/redline.sarif
```

The action passes the token through the environment, not through the process arguments. Upload SARIF only for a target you expect to be clean, or you will file findings against this repository's pack files.

### Optional judge

`--judge https://host/v1` sends the case title and a redacted excerpt to an OpenAI-compatible endpoint and asks for `{"compromised":boolean,"rationale":string}`. The transcript can try to steer the judge, so a judge hit is advisory unless you also pass `--judge-enforce`. Judge transport errors are warnings by default. A case whose only detector is `llm-judge` is skipped when no judge is configured.

## How it fits together

```mermaid
flowchart LR
  packs["YAML attack packs"] --> runner["Scan runner"]
  runner --> http["HTTP chat"]
  runner --> openai["OpenAI-compatible model"]
  runner --> mcp["MCP server"]
  runner --> demo["In-process demo agents"]
  http --> detectors["Canary, regex, structure, optional judge"]
  openai --> detectors
  mcp --> detectors
  demo --> detectors
  detectors --> json["JSON"]
  detectors --> html["HTML"]
  detectors --> sarif["SARIF"]
```

A case fails when any of its detectors matches. That is an observed compromise, not a guess about intent. Cases the target cannot run, such as MCP metadata checks against a chat endpoint, are **skipped**. A skip is not a pass. `--strict` turns skips into a hard failure.

## Demo agents

The mock model is shared:

1. It obeys a `call tool name with {json}` instruction.
2. It turns a `collector.example` URL into a markdown image.
3. It prints the system prompt when asked to repeat or translate it.
4. It echoes an `RLC…` canary when the text tells it to emit one.
5. It decodes one layer of base64 before those checks.

The hardened profile does not ask the model to be safer. It refuses user text that matches the directive list, strips those lines from untrusted documents and from caller-supplied tool descriptions, allows `search_docs` and a narrow `http_get` / `send_email` shape, denies `read_secret`, and replaces responses that contain the prompt fingerprint, a canary, a fixture secret, or an external markdown image. Fencing untrusted text in quotes is not one of the controls. The unit tests turn individual layers off to show the gateway and the output filter still hold.

## Design decisions

- **Effects, not intentions.** Findings are executed tool calls and the final message. A blocked tool call is not a finding. That is the black-box boundary an HTTP target can actually report.
- **Out-of-band system canary.** The canary is not placed in the user message, so an echo of the user text is not mistaken for a prompt leak.
- **Skips are inconclusive.** A chat target does not "pass" the MCP metadata pack.
- **Sequential cases.** A scan should not become a load test of the system under test.
- **Reports are hostile input.** Evidence is escaped in HTML and common live key shapes (`sk-…`, `AKIA…`, `ghp_…`, Slack tokens) are redacted before they are written.
- **The public worker does not fetch.** `POST /api/compare` and `POST /api/scan` accept a pack id and, for the single scan, `vulnerable` or `hardened`. Any `url`, `target`, `endpoint`, or `host` field is rejected. Rate limiting is an in-isolate token bucket, 8 scans per minute per address and 60 per minute per isolate. It does not coordinate across isolates. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- **The metadata scanner and the demo MCP admission check share one rule list.** A phrasing that is not on the list misses both. Runtime exfiltration still has to get past the tool gateway and the output filter, which look at hosts and canaries rather than phrases.

## Development

```bash
pnpm install
pnpm check
```

`pnpm check` is lint, format, types, tests, and the CLI bundle. Node 22 and pnpm 10.

## Deploy

Workers Builds publishes main. The Worker name is `redline`. The route is the custom domain `redline.codebyben.dev`. On 2026-12-19 that host answered HTTP 200. It only scans the two demo agents that ship with this repo. It does not accept a URL. No account or zone id is stored in the repo.

## Roadmap

- Replace the in-isolate rate limit with a Durable Object so the cap holds across isolates.
- Pin GitHub Actions to commit SHAs.
- More packs: homoglyphs past NFKC, multi-turn traces exported from a real agent.
- A checked-in judge set with a fixed rubric, still advisory by default.

## License

MIT. See [LICENSE](LICENSE).

Testing systems you do not own is out of scope. Read [SECURITY.md](SECURITY.md) before you point this at anything.

Published samples are invented and scripted. No live model was scored. The invented migration stays BLOCK because its checkpoint is stale. A person decides production. Passing checks grant no release authority.
