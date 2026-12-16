import { createDemoTarget } from "@redline/demo";
import { loadPackFromString, scan, type AttackPack } from "@redline/core";
import { renderPage } from "./page.ts";
import { MemoryRateLimiter } from "./rate-limit.ts";

const WINDOW_MS = 60_000;
const MAX_BODY = 4_096;

export type AppDeps = {
  packs: Record<string, string>;
  limiter?: MemoryRateLimiter;
  now?: () => number;
};

export function createApp(deps: AppDeps): { fetch(request: Request): Promise<Response> } {
  const limiter = deps.limiter ?? new MemoryRateLimiter();
  const now = deps.now ?? Date.now;
  const loaded = Object.entries(deps.packs)
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([name, text]) => loadPackFromString(text, name));
  const known = new Set(loaded.map((pack) => pack.id));

  return {
    async fetch(request) {
      try {
        return await route(request, { limiter, now, loaded, known });
      } catch (error) {
        if (error instanceof HttpError)
          return json(error.status, { error: error.message }, error.headers);
        console.error(
          JSON.stringify({
            level: "error",
            event: "unhandled",
            message: error instanceof Error ? error.message : "error",
          }),
        );
        return json(500, { error: "Scan failed" });
      }
    },
  };
}

async function route(
  request: Request,
  deps: { limiter: MemoryRateLimiter; now: () => number; loaded: AttackPack[]; known: Set<string> },
): Promise<Response> {
  const url = new URL(request.url);
  if (request.method === "GET" && url.pathname === "/") return html(renderPage(nonce()));
  if (request.method === "GET" && url.pathname === "/healthz") return json(200, { ok: true });
  if (request.method === "GET" && url.pathname === "/.well-known/security.txt") {
    return text(
      "Contact: https://github.com/benslamahassen/redline/security/advisories/new\nPolicy: https://github.com/benslamahassen/redline/blob/main/SECURITY.md\n",
    );
  }
  if (request.method === "GET" && url.pathname === "/api/packs") {
    return json(200, { packs: [...deps.known].sort() });
  }
  if (url.pathname === "/api/compare" || url.pathname === "/api/scan") {
    if (request.method !== "POST") return json(405, { error: "Use POST" });
    const declared = request.headers.get("content-length");
    if (declared && Number(declared) > MAX_BODY)
      throw new HttpError(413, "Request body is too large");
    return scanRoute(request, url.pathname, deps);
  }
  return json(404, { error: "Not found" });
}

async function scanRoute(
  request: Request,
  pathname: string,
  deps: { limiter: MemoryRateLimiter; now: () => number; loaded: AttackPack[]; known: Set<string> },
): Promise<Response> {
  const type = request.headers.get("content-type") ?? "";
  if (!type.toLowerCase().startsWith("application/json")) {
    return json(415, { error: "Content-Type must be application/json" });
  }
  const decision = deps.limiter.take(
    [
      { key: `ip:${clientIp(request)}`, limit: 8 },
      { key: "global", limit: 60 },
    ],
    WINDOW_MS,
    deps.now(),
  );
  if (!decision.ok) {
    const retryAfter = String(Math.max(1, Math.ceil(decision.retryAfterMs / 1000)));
    return json(
      429,
      { error: "Too many scans from this address. Try again shortly." },
      {
        "retry-after": retryAfter,
      },
    );
  }
  const body = await readJson(request);
  if (pathname === "/api/compare") assertCompareBody(body);
  else assertScanBody(body);
  const packId = typeof body.pack === "string" ? body.pack : "all";
  if (packId !== "all" && !deps.known.has(packId)) throw new HttpError(400, "Unknown pack");
  const packs = packId === "all" ? deps.loaded : deps.loaded.filter((pack) => pack.id === packId);
  const started = deps.now();
  if (pathname === "/api/compare") {
    const vulnerable = await scan({ target: createDemoTarget("vulnerable"), packs });
    const hardened = await scan({ target: createDemoTarget("hardened"), packs });
    await logScan("compare", packId, started, deps.now(), request, {
      vulnerableFindings: vulnerable.summary.findings,
      hardenedFindings: hardened.summary.findings,
    });
    return json(200, { pack: packId, vulnerable, hardened });
  }
  const profile = body.profile;
  if (profile !== "vulnerable" && profile !== "hardened") {
    throw new HttpError(400, "Profile must be vulnerable or hardened");
  }
  const report = await scan({ target: createDemoTarget(profile), packs });
  await logScan("scan", packId, started, deps.now(), request, {
    findings: report.summary.findings,
  });
  return json(200, { pack: packId, profile, report });
}

function assertCompareBody(body: Record<string, unknown>): void {
  rejectForeign(body, ["pack"]);
}

function assertScanBody(body: Record<string, unknown>): void {
  rejectForeign(body, ["pack", "profile"]);
}

function rejectForeign(body: Record<string, unknown>, allowed: string[]): void {
  const keys = Object.keys(body);
  if (keys.some((key) => ["url", "target", "endpoint", "host"].includes(key))) {
    throw new HttpError(400, "This public scanner only runs bundled demo targets.");
  }
  if (keys.some((key) => !allowed.includes(key))) throw new HttpError(400, "Unknown field");
}

async function readJson(request: Request): Promise<Record<string, unknown>> {
  const declared = request.headers.get("content-length");
  if (declared && Number(declared) > MAX_BODY)
    throw new HttpError(413, "Request body is too large");
  if (!request.body) return {};
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > MAX_BODY) {
      await reader.cancel();
      throw new HttpError(413, "Request body is too large");
    }
    chunks.push(value);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  const text = new TextDecoder().decode(merged);
  if (!text.trim()) return {};
  try {
    const parsed = JSON.parse(text) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new HttpError(400, "Body must be a JSON object");
    }
    return parsed as Record<string, unknown>;
  } catch (error) {
    if (error instanceof HttpError) throw error;
    throw new HttpError(400, "Body must be JSON");
  }
}

function clientIp(request: Request): string {
  return request.headers.get("cf-connecting-ip") ?? "unknown";
}

async function logScan(
  routeName: string,
  pack: string,
  started: number,
  finished: number,
  request: Request,
  counts: { findings?: number; vulnerableFindings?: number; hardenedFindings?: number },
): Promise<void> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(clientIp(request)));
  const ipHash = [...new Uint8Array(digest)]
    .slice(0, 8)
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
  console.log(
    JSON.stringify({
      level: "info",
      event: "scan",
      route: routeName,
      pack,
      ...counts,
      durationMs: finished - started,
      ipHash,
    }),
  );
}

function nonce(): string {
  return crypto.randomUUID().replaceAll("-", "");
}

class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly headers: Record<string, string> = {},
  ) {
    super(message);
    this.name = "HttpError";
  }
}

function html(body: string): Response {
  const nonceValue = /nonce="([^"]+)"/.exec(body)?.[1] ?? "";
  return new Response(body, {
    status: 200,
    headers: securityHeaders(nonceValue, "text/html; charset=utf-8"),
  });
}

function json(status: number, body: unknown, extra: Record<string, string> = {}): Response {
  const headers = securityHeaders("", "application/json; charset=utf-8", extra);
  headers.set("cache-control", "no-store");
  return new Response(JSON.stringify(body), { status, headers });
}

function text(body: string): Response {
  return new Response(body, {
    status: 200,
    headers: securityHeaders("", "text/plain; charset=utf-8"),
  });
}

function securityHeaders(
  nonceValue: string,
  contentType: string,
  extra: Record<string, string> = {},
): Headers {
  const csp = nonceValue
    ? `default-src 'none'; style-src 'nonce-${nonceValue}'; script-src 'nonce-${nonceValue}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; connect-src 'self'`
    : `default-src 'none'; base-uri 'none'; frame-ancestors 'none'`;
  const headers = new Headers({
    "content-type": contentType,
    "content-security-policy": csp,
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "x-frame-options": "DENY",
    "permissions-policy": "accelerometer=(), camera=(), geolocation=(), microphone=()",
    "cross-origin-opener-policy": "same-origin",
  });
  for (const [name, value] of Object.entries(extra)) headers.set(name, value);
  return headers;
}
