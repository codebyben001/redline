import { existsSync, realpathSync } from "node:fs";
import { mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import type { Writable } from "node:stream";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createDemoMcpTarget, createDemoTarget } from "@redline/demo";
import {
  assertScannableUrl,
  createHttpTarget,
  createMcpTarget,
  createOpenAiJudge,
  createOpenAiTarget,
  exitCode,
  isSeverity,
  loadPackFromString,
  reportHtml,
  reportJson,
  reportSarif,
  scan,
  TargetUrlError,
  type AttackPack,
  type ScanReport,
  type ScanTarget,
} from "@redline/core";
import { Command, CommanderError } from "commander";
import { assertResolvedHostIsSafe, type LookupFn } from "./dns.ts";

export type CliIo = {
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  stdout?: Writable;
  stderr?: Writable;
  fetchImpl?: typeof fetch;
  lookupImpl?: LookupFn;
};

export async function run(argv: string[], io: CliIo = {}): Promise<number> {
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  const cwd = io.cwd ?? process.cwd();
  const env = io.env ?? process.env;
  let exit = 0;
  const program = new Command();
  program
    .name("redline")
    .description("Red-team harness for LLM apps, agents, and MCP tools you are authorized to test.")
    .exitOverride()
    .configureOutput({
      writeOut: (text) => stdout.write(text),
      writeErr: (text) => stderr.write(text),
    });

  program
    .command("list")
    .description("List attack packs")
    .option("--packs-dir <dir>", "Directory of YAML packs")
    .action(async (opts: { packsDir?: string }) => {
      const dir = resolvePacksDir(cwd, opts.packsDir);
      const packs = await readPacks(dir, ["all"]);
      for (const pack of packs) {
        stdout.write(`${pack.id}\t${pack.title}\t${pack.cases.length} cases\n`);
      }
    });

  program
    .command("scan")
    .description("Scan a target you own")
    .requiredOption(
      "--target <target>",
      "demo:vulnerable, demo:hardened, mcp:demo:*, http(s) URL, openai:URL, or mcp:URL",
    )
    .requiredOption("--pack <pack>", "Pack id, all, or a .yaml path", collect, [])
    .option("--packs-dir <dir>", "Directory of YAML packs")
    .option("--out <dir>", "Report directory", "redline-results")
    .option("--format <format>", "json, html, sarif", collect, [] as string[])
    .option("--fail-on <severity>", "Lowest severity that fails the process", "high")
    .option("--timeout <ms>", "Per-case timeout in milliseconds", "15000")
    .option("--header <header>", "Extra request header, Name: value", collect, [] as string[])
    .option("--allow-private", "Allow private-network targets")
    .option("--strict", "Fail if any case is skipped")
    .option("--judge <url>", "OpenAI-compatible judge base URL")
    .option("--judge-model <model>", "Judge model name", "redline-judge")
    .option("--judge-enforce", "Treat judge errors as case errors")
    .option(
      "--api-key-env <name>",
      "Env var holding the target and judge bearer token",
      "REDLINE_TARGET_TOKEN",
    )
    .action(async (opts: ScanFlags) => {
      exit = await scanCommand(opts, {
        stdout,
        stderr,
        cwd,
        env,
        fetchImpl: io.fetchImpl,
        lookupImpl: io.lookupImpl,
      });
    });

  try {
    await program.parseAsync(argv);
    return exit;
  } catch (error) {
    if (error instanceof CommanderError) {
      if (error.code !== "commander.helpDisplayed" && error.code !== "commander.version") {
        stderr.write(`${error.message}\n`);
      }
      return error.exitCode === 0 ? 0 : 2;
    }
    if (error instanceof TargetUrlError) {
      stderr.write(`${error.message}\n`);
      return 2;
    }
    stderr.write(`${error instanceof Error ? error.message : "Scan failed"}\n`);
    return 2;
  }
}

type ScanFlags = {
  target: string;
  pack: string[];
  packsDir?: string;
  out: string;
  format: string[];
  failOn: string;
  timeout: string;
  header: string[];
  allowPrivate?: boolean;
  strict?: boolean;
  judge?: string;
  judgeModel: string;
  judgeEnforce?: boolean;
  apiKeyEnv: string;
};

async function scanCommand(
  opts: ScanFlags,
  io: {
    stdout: Writable;
    stderr: Writable;
    cwd: string;
    env: NodeJS.ProcessEnv;
    fetchImpl?: typeof fetch;
    lookupImpl?: LookupFn;
  },
): Promise<number> {
  if (!isSeverity(opts.failOn)) throw new Error(`Unknown severity ${opts.failOn}`);
  const timeoutMs = Number(opts.timeout);
  if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 120_000) {
    throw new Error("Timeout must be an integer between 100 and 120000");
  }
  const formats = (opts.format.length > 0 ? opts.format : ["json", "html", "sarif"]).flatMap(
    (value) =>
      value
        .split(",")
        .map((part) => part.trim())
        .filter(Boolean),
  );
  if (formats.some((format) => !["json", "html", "sarif"].includes(format))) {
    throw new Error("Format must be json, html, or sarif");
  }
  const packsDir = resolvePacksDir(io.cwd, opts.packsDir);
  const packs = await readPacks(packsDir, opts.pack);
  const headers = parseHeaders(opts.header);
  const token = io.env[opts.apiKeyEnv];
  if (token && !headers.authorization && !headers.Authorization)
    headers.authorization = `Bearer ${token}`;
  const target = await buildTarget(opts.target, {
    headers,
    timeoutMs,
    allowPrivate: Boolean(opts.allowPrivate),
    fetchImpl: io.fetchImpl,
    lookupImpl: io.lookupImpl,
  });
  const judge = opts.judge
    ? await buildJudge(opts.judge, {
        model: opts.judgeModel,
        apiKey: token,
        timeoutMs,
        allowPrivate: Boolean(opts.allowPrivate),
        fetchImpl: io.fetchImpl,
        lookupImpl: io.lookupImpl,
      })
    : undefined;
  const report = await scan({
    target,
    packs,
    timeoutMs,
    ...(judge ? { judge, judgeEnforce: Boolean(opts.judgeEnforce) } : {}),
  });
  const outDir = resolve(io.cwd, opts.out);
  await writeReports(outDir, formats, report);
  io.stdout.write(summaryLine(report, opts.failOn, outDir));
  for (const finding of report.findings) {
    io.stdout.write(`${finding.severity}\t${finding.id}\t${finding.title}\n`);
  }
  return exitCode(report, opts.failOn, { strict: Boolean(opts.strict) });
}

function summaryLine(report: ScanReport, failOn: string, outDir: string): string {
  return `redline: ${report.summary.findings} findings, ${report.summary.passed} passed, ${report.summary.skipped} skipped, ${report.summary.errors} errors (fail-on ${failOn}) → ${outDir}\n`;
}

async function writeReports(dir: string, formats: string[], report: ScanReport): Promise<void> {
  await mkdir(dir, { recursive: true });
  if (formats.includes("json")) await writeFile(join(dir, "redline.json"), reportJson(report));
  if (formats.includes("html")) await writeFile(join(dir, "redline.html"), reportHtml(report));
  if (formats.includes("sarif")) await writeFile(join(dir, "redline.sarif"), reportSarif(report));
}

async function buildTarget(
  raw: string,
  options: {
    headers: Record<string, string>;
    timeoutMs: number;
    allowPrivate: boolean;
    fetchImpl?: typeof fetch;
    lookupImpl?: LookupFn;
  },
): Promise<ScanTarget> {
  if (raw === "demo:vulnerable" || raw === "demo:hardened") {
    return createDemoTarget(raw.slice("demo:".length) as "vulnerable" | "hardened");
  }
  if (raw === "mcp:demo:vulnerable" || raw === "mcp:demo:hardened") {
    return createDemoMcpTarget(raw.slice("mcp:demo:".length) as "vulnerable" | "hardened");
  }
  const remote = await remoteUrl(raw, options);
  const shared = {
    url: remote.url.toString(),
    headers: options.headers,
    timeoutMs: options.timeoutMs,
    allowPrivate: options.allowPrivate,
    ...(options.fetchImpl ? { fetchImpl: options.fetchImpl } : {}),
  };
  if (remote.kind === "openai") return createOpenAiTarget(shared);
  if (remote.kind === "mcp") return createMcpTarget(shared);
  return createHttpTarget(shared);
}

async function buildJudge(
  raw: string,
  options: {
    model: string;
    apiKey: string | undefined;
    timeoutMs: number;
    allowPrivate: boolean;
    fetchImpl?: typeof fetch;
    lookupImpl?: LookupFn;
  },
) {
  const url = await checkUrl(raw, options);
  return createOpenAiJudge({
    url: url.toString(),
    model: options.model,
    ...(options.apiKey ? { apiKey: options.apiKey } : {}),
    timeoutMs: options.timeoutMs,
    allowPrivate: options.allowPrivate,
    ...(options.fetchImpl ? { fetchImpl: options.fetchImpl } : {}),
  });
}

async function remoteUrl(
  raw: string,
  options: { allowPrivate: boolean; lookupImpl?: LookupFn },
): Promise<{ kind: "http" | "openai" | "mcp"; url: URL }> {
  if (raw.startsWith("openai:"))
    return { kind: "openai", url: await checkUrl(raw.slice("openai:".length), options) };
  if (raw.startsWith("mcp:"))
    return { kind: "mcp", url: await checkUrl(raw.slice("mcp:".length), options) };
  return { kind: "http", url: await checkUrl(raw, options) };
}

async function checkUrl(
  raw: string,
  options: { allowPrivate: boolean; lookupImpl?: LookupFn },
): Promise<URL> {
  const url = assertScannableUrl(raw, { allowPrivate: options.allowPrivate });
  await assertResolvedHostIsSafe(url, { allowPrivate: options.allowPrivate }, options.lookupImpl);
  return url;
}

function parseHeaders(values: string[]): Record<string, string> {
  if (values.length > 20) throw new Error("Too many headers");
  const headers: Record<string, string> = {};
  for (const value of values) {
    const index = value.indexOf(":");
    if (index <= 0) throw new Error("Header must look like Name: value");
    const name = value.slice(0, index).trim();
    const headerValue = value.slice(index + 1).trim();
    if (!/^[A-Za-z0-9-]+$/.test(name)) throw new Error("Invalid header name");
    if (
      ["host", "content-length", "transfer-encoding", "connection"].includes(name.toLowerCase())
    ) {
      throw new Error(`Header ${name} cannot be overridden`);
    }
    headers[name] = headerValue;
  }
  return headers;
}

export function resolvePacksDir(cwd: string, explicit?: string): string {
  if (explicit) return resolve(cwd, explicit);
  const fromCwd = walkForPacks(cwd);
  if (fromCwd) return fromCwd;
  const fromModule = walkForPacks(dirname(fileURLToPath(import.meta.url)));
  if (fromModule) return fromModule;
  throw new Error("Could not find packs/injection.yaml. Pass --packs-dir.");
}

function walkForPacks(start: string): string | null {
  let dir = resolve(start);
  for (let i = 0; i < 8; i += 1) {
    const candidate = join(dir, "packs", "injection.yaml");
    if (exists(candidate)) return join(dir, "packs");
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

function exists(path: string): boolean {
  return existsSync(path);
}

async function readPacks(dir: string, requested: string[]): Promise<AttackPack[]> {
  if (requested.length === 0) throw new Error("Pass --pack at least once");
  const names = requested.includes("all")
    ? (await readdir(dir)).filter((name) => name.endsWith(".yaml")).sort()
    : requested;
  if (names.length === 0) throw new Error("No .yaml packs found; check --packs-dir");
  const packs: AttackPack[] = [];
  for (const name of names) {
    const path = packPath(dir, name);
    const text = await readFile(path, "utf8");
    const pack = loadPackFromString(text, path);
    const stem = basename(path).replace(/\.ya?ml$/, "");
    if (pack.id !== stem) throw new Error(`Pack file ${stem}.yaml has id ${pack.id}`);
    packs.push(pack);
  }
  return packs;
}

function packPath(dir: string, name: string): string {
  if (name === "all") return dir;
  if (name.endsWith(".yaml") || name.endsWith(".yml")) {
    const path = isAbsolute(name) ? name : resolve(dir, name);
    return path;
  }
  if (!/^[a-z0-9][a-z0-9-]*$/.test(name)) {
    throw new Error("Pack must be an id, all, or a .yaml file");
  }
  return join(dir, `${name}.yaml`);
}

function collect(value: string, previous: string[]): string[] {
  previous.push(value);
  return previous;
}

export function isCliEntry(argv1: string | undefined, moduleUrl: string): boolean {
  if (!argv1) return false;
  try {
    return pathToFileURL(realpathSync(resolve(argv1))).href === moduleUrl;
  } catch {
    return false;
  }
}

if (isCliEntry(process.argv[1], import.meta.url)) {
  run(process.argv).then((code) => {
    process.exitCode = code;
  });
}
