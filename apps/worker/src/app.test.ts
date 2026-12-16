import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { createApp } from "./app.ts";
import worker from "./index.ts";
import { MemoryRateLimiter } from "./rate-limit.ts";

const packsDir = fileURLToPath(new URL("../../../packs", import.meta.url));
const packs = Object.fromEntries(
  readdirSync(packsDir)
    .filter((name) => name.endsWith(".yaml"))
    .map((name) => [name.replace(/\.yaml$/, ""), readFileSync(join(packsDir, name), "utf8")]),
);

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
    expect(html).toContain("https://github.com/benslamahassen/redline");
    expect(html).toContain("#7c5cff");
    expect(html).not.toContain("unsafe-inline");
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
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
