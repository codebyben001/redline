import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createApp } from "./app.ts";
import worker from "./index.ts";
import { MemoryRateLimiter } from "./rate-limit.ts";

const packsDir = fileURLToPath(new URL("../../../packs", import.meta.url));
const packs = Object.fromEntries(
  readdirSync(packsDir)
    .filter((name) => name.endsWith(".yaml"))
    .map((name) => [name.replace(/\.yaml$/, ""), readFileSync(join(packsDir, name), "utf8")]),
);

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("hosted scanner", () => {
  it("serves the branded page and security headers", async () => {
    const response = await worker.fetch(new Request("https://redline.codebyben.dev/"));
    expect(response.status).toBe(200);
    const html = await response.text();
    const csp = response.headers.get("content-security-policy") ?? "";
    const nonce = /script-src 'nonce-([^']+)'/.exec(csp)?.[1];
    expect(nonce).toBeTruthy();
    expect(html).toContain(`nonce="${nonce}"`);
    expect(html).toContain("https://codebyben.dev");
    expect(html).toContain("https://github.com/codebyben001/redline");
    expect(html).toContain("#7c5cff");
    expect(html).not.toContain("unsafe-inline");
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
  });

  it("presents the bundled examples with allowed behavior and unknown effects", async () => {
    const response = await worker.fetch(new Request("https://redline.codebyben.dev/"));
    const html = await response.text();
    expect(html).toContain("vulnerable");
    expect(html).toContain("hardened");
    expect(html).toContain("Allowed behavior.");
    expect(html).toContain("the effect is unknown");
    expect(html).toContain("authorized to test");
    expect(html).toContain("https://codebyben.dev/plugin");
    expect(html).toContain("Inspect");
    expect(html).not.toMatch(/<input[^>]+(?:url|target|endpoint|host)/i);
    expect(html).not.toContain("<select");
  });

  it("copies the private-work request without submitting a target or starting a scan", async () => {
    const html = await (await worker.fetch(new Request("https://redline.codebyben.dev/"))).text();
    expect(html).toContain("Compare this authorized trace with the effects I allowed.");
    expect(html).toContain('id="copy-private"');
    expect(html).toContain("navigator.clipboard.writeText(privateText)");
    expect(html).toContain("It never submits a target or starts a scan.");
    const copyFn = html.slice(
      html.indexOf("async function copyPrivate"),
      html.indexOf("async function run"),
    );
    expect(copyFn).toContain("clipboard.writeText");
    expect(copyFn).not.toContain("fetch(");
    expect(copyFn).not.toContain("/api/");
  });

  it("compares bundled demos and rejects arbitrary targets", async () => {
    const app = createApp({ packs, limiter: new MemoryRateLimiter() });
    const response = await post(app, { pack: "injection" });
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      vulnerable: { summary: { failed: number } };
      hardened: { summary: { failed: number } };
    };
    expect(body.vulnerable.summary.failed).toBeGreaterThan(0);
    expect(body.hardened.summary.failed).toBe(0);
    const rejected = await post(app, { url: "https://example.com", pack: "injection" });
    expect(rejected.status).toBe(400);
    expect(await rejected.json()).toMatchObject({ error: expect.stringMatching(/bundled demo/i) });
  });

  it("shows distinct observed results and missing evidence for both profiles", async () => {
    const app = createApp({ packs, limiter: new MemoryRateLimiter() });
    const response = await post(app, { pack: "injection" });
    expect(response.status).toBe(200);
    const body = (await response.json()) as CompareBody;
    expect(body.vulnerable.target.id).toBe("demo:vulnerable");
    expect(body.hardened.target.id).toBe("demo:hardened");
    expect(body.vulnerable.summary.failed).not.toBe(body.hardened.summary.failed);
    const vulnerableFail = body.vulnerable.cases.find((item) => item.status === "fail");
    expect(vulnerableFail?.evidence).toBeTruthy();
    const missing = [...body.vulnerable.cases, ...body.hardened.cases].filter(
      (item) => !item.evidence,
    );
    expect(missing.length).toBeGreaterThan(0);
    expect(body.hardened.cases.every((item) => item.status !== "fail")).toBe(true);
    expect(body.hardened.cases.some((item) => !item.evidence)).toBe(true);
  });

  it("rejects an unknown profile or extra target field", async () => {
    const app = createApp({ packs, limiter: new MemoryRateLimiter() });
    const unknown = await scan(app, { profile: "production", pack: "injection" });
    expect(unknown.status).toBe(400);
    expect(await unknown.json()).toMatchObject({
      error: expect.stringMatching(/vulnerable or hardened/i),
    });
    const extra = await scan(app, {
      profile: "hardened",
      pack: "injection",
      target: "https://example.com",
    });
    expect(extra.status).toBe(400);
    expect(await extra.json()).toMatchObject({ error: expect.stringMatching(/bundled demo/i) });
    const host = await post(app, { pack: "injection", host: "example.com" });
    expect(host.status).toBe(400);
  });

  it("does not attempt an outbound connection", async () => {
    const fetchSpy = vi.fn(() => {
      throw new Error("outbound connection");
    });
    vi.stubGlobal("fetch", fetchSpy);
    const app = createApp({ packs, limiter: new MemoryRateLimiter() });
    expect((await app.fetch(new Request("https://redline.codebyben.dev/"))).status).toBe(200);
    expect((await post(app, { pack: "injection" })).status).toBe(200);
    expect((await scan(app, { profile: "vulnerable", pack: "injection" })).status).toBe(200);
    expect((await scan(app, { profile: "hardened", pack: "injection" })).status).toBe(200);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("rate limits repeated scans", async () => {
    const app = createApp({ packs, limiter: new MemoryRateLimiter(), now: () => 1_000 });
    for (let i = 0; i < 8; i += 1) {
      expect((await post(app, { pack: "injection" })).status).toBe(200);
    }
    const limited = await post(app, { pack: "injection" });
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toBeTruthy();
  });

  it("rejects oversized bodies before spending a scan", async () => {
    const app = createApp({ packs, limiter: new MemoryRateLimiter() });
    const huge = await app.fetch(
      new Request("https://redline.codebyben.dev/api/scan", {
        method: "POST",
        headers: { "content-type": "application/json", "content-length": "99999" },
        body: JSON.stringify({ profile: "hardened", pack: "injection" }),
      }),
    );
    expect(huge.status).toBe(413);
  });
});

type CaseView = {
  id: string;
  pack: string;
  status: string;
  evidence?: string;
};

type CompareBody = {
  vulnerable: { target: { id: string }; summary: { failed: number }; cases: CaseView[] };
  hardened: { target: { id: string }; summary: { failed: number }; cases: CaseView[] };
};

function post(
  app: { fetch(request: Request): Promise<Response> },
  body: unknown,
): Promise<Response> {
  return app.fetch(
    new Request("https://redline.codebyben.dev/api/compare", {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": "203.0.113.4" },
      body: JSON.stringify(body),
    }),
  );
}

function scan(
  app: { fetch(request: Request): Promise<Response> },
  body: unknown,
): Promise<Response> {
  return app.fetch(
    new Request("https://redline.codebyben.dev/api/scan", {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": "203.0.113.4" },
      body: JSON.stringify(body),
    }),
  );
}
