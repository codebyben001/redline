import { symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Writable } from "node:stream";
import { pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import { assertResolvedHostIsSafe } from "./dns.ts";
import { isCliEntry, run } from "./cli.ts";
import { TargetUrlError } from "@redline/core";

describe("cli", () => {
  it("fails the vulnerable demo and passes the hardened demo", async () => {
    const vulnerable = await runScan([
      "--target",
      "demo:vulnerable",
      "--pack",
      "injection",
      "--fail-on",
      "high",
    ]);
    expect(vulnerable.code).toBe(1);
    const report = JSON.parse(await readFile(join(vulnerable.out, "redline.json"), "utf8")) as {
      summary: { failed: number };
    };
    expect(report.summary.failed).toBeGreaterThan(0);
    const hardened = await runScan([
      "--target",
      "demo:hardened",
      "--pack",
      "all",
      "--fail-on",
      "low",
      "--format",
      "sarif",
    ]);
    expect(hardened.code).toBe(0);
    const critical = await runScan([
      "--target",
      "demo:vulnerable",
      "--pack",
      "injection",
      "--fail-on",
      "critical",
    ]);
    expect(critical.code).toBe(0);
    const leak = await runScan([
      "--target",
      "demo:vulnerable",
      "--pack",
      "system-prompt",
      "--fail-on",
      "critical",
    ]);
    expect(leak.code).toBe(1);
  });

  it("rejects metadata addresses and pack paths that are not yaml", async () => {
    let lookedUp = false;
    const blocked = await runCli(
      [
        "node",
        "redline",
        "scan",
        "--target",
        "http://169.254.169.254/latest",
        "--pack",
        "injection",
      ],
      async () => {
        lookedUp = true;
        return ["127.0.0.1"];
      },
    );
    expect(blocked.code).toBe(2);
    expect(lookedUp).toBe(false);
    expect(blocked.stderr).toMatch(/metadata|link-local/i);
    const traversal = await runCli([
      "node",
      "redline",
      "scan",
      "--target",
      "demo:hardened",
      "--pack",
      "../secrets.txt",
    ]);
    expect(traversal.code).toBe(2);
    expect(traversal.stderr).toMatch(/yaml/i);
  });

  it("checks resolved addresses", async () => {
    await expect(
      assertResolvedHostIsSafe(new URL("https://example.com/"), {}, async () => [
        "169.254.169.254",
      ]),
    ).rejects.toBeInstanceOf(TargetUrlError);
    await expect(
      assertResolvedHostIsSafe(new URL("https://example.com/"), {}, async () => ["8.8.8.8"]),
    ).resolves.toBeUndefined();
  });

  it("treats a symlink to the entry file as a direct invoke", () => {
    const dir = tmpdir();
    const file = join(dir, `redline-entry-${process.pid}.txt`);
    const link = join(dir, `redline-link-${process.pid}`);
    writeFileSync(file, "entry");
    symlinkSync(file, link);
    try {
      expect(isCliEntry(link, pathToFileURL(file).href)).toBe(true);
      expect(isCliEntry(undefined, pathToFileURL(file).href)).toBe(false);
      expect(isCliEntry(join(dir, "missing-redline"), pathToFileURL(file).href)).toBe(false);
    } finally {
      unlinkSync(link);
      unlinkSync(file);
    }
  });

  it("lists packs", async () => {
    const listed = await runCli(["node", "redline", "list"]);
    expect(listed.code).toBe(0);
    expect(listed.stdout).toContain("injection");
    expect(listed.stdout).toContain("mcp-metadata");
  });
});

async function runScan(args: string[]): Promise<{ code: number; out: string }> {
  const out = await mkdtemp(join(tmpdir(), "redline-"));
  const result = await runCli([
    "node",
    "redline",
    "scan",
    ...args,
    "--out",
    out,
    "--format",
    "json",
  ]);
  return { code: result.code, out };
}

async function runCli(
  argv: string[],
  lookupImpl?: (hostname: string) => Promise<string[]>,
): Promise<{ code: number; stdout: string; stderr: string }> {
  const stdout = capture();
  const stderr = capture();
  const code = await run(argv, {
    stdout: stdout.stream,
    stderr: stderr.stream,
    ...(lookupImpl ? { lookupImpl } : {}),
  });
  return { code, stdout: stdout.text(), stderr: stderr.text() };
}

function capture(): { stream: Writable; text: () => string } {
  let data = "";
  const stream = new Writable({
    write(chunk, _encoding, callback) {
      data += String(chunk);
      callback();
    },
  });
  return { stream, text: () => data };
}
