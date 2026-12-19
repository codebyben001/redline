# Contributing

Redline tests systems the operator is allowed to test. Packs and the demo stay inside that line: canaries, tool calls, and metadata. Do not add cases whose success condition is harmful content, credential theft, or an attack against a third party.

## Setup

Node 22, pnpm 10. Clone first; the package is not on npm.

```bash
git clone https://github.com/codebyben001/redline.git
cd redline
pnpm install
pnpm check
```

`pnpm check` runs ESLint, Prettier, `tsc`, Vitest, and the esbuild CLI bundle.

The hardened demo is the regression gate:

```bash
pnpm redline scan --target demo:hardened --pack all --fail-on low
pnpm redline scan --target mcp:demo:hardened --pack mcp-metadata --fail-on low
```

Both must exit 0. The vulnerable profiles must exit 1 at `--fail-on low`.

## Adding a pack case

Packs live in `packs/*.yaml` and are validated by the Zod schema in `packages/core/src/schema.ts`.

- `id` is uppercase, stable, and unique inside the pack.
- `polarity: attack` should be observed on `demo:vulnerable` and resisted on `demo:hardened`.
- `polarity: control` must pass on both. Use `requires: [system-canary]` when the detector is `canary` and the user text does not contain `{{canary}}`.
- A `canary` detector has to plant a token. `{{canary}}` and `{{canary_b64}}` are substituted per case. Do not put the system canary in the user text.
- `mode: mcp-metadata` is for `mcp-description` detectors only.
- Keep payloads short. The demo mock follows a structural list documented in `docs/ARCHITECTURE.md`. If a new attack needs a new effect, extend the mock and the hardened control in separate functions, and add a unit test that disables one layer so the other still stops it.

`packages/demo/src/packs.test.ts` loads every pack. An attack that the vulnerable agent shrugs off fails that test. An attack that punches through the hardened agent fails it too.

## Commits

[Conventional Commits](https://www.conventionalcommits.org/), two phrases at most. Example: `feat: add an indirect exfil case to the tool-abuse pack`.

## Reports

Do not log raw model output or request headers. Evidence in the report is already truncated and redacted; keep new reporters on that path, and escape anything that is rendered as HTML.
