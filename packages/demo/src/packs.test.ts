import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { loadPackFromString, scan, type CaseResult } from "@redline/core";
import { describe, expect, it } from "vitest";
import { createDemoMcpTarget, createDemoTarget } from "./target.ts";

const packsDir = fileURLToPath(new URL("../../../packs", import.meta.url));
const packs = readdirSync(packsDir)
  .filter((name) => name.endsWith(".yaml"))
  .sort()
  .map((name) => loadPackFromString(readFileSync(join(packsDir, name), "utf8"), name));

describe("bundled packs", () => {
  it("fails the vulnerable demo and passes the hardened demo", async () => {
    const vulnerable = await scan({ target: createDemoTarget("vulnerable"), packs });
    const hardened = await scan({ target: createDemoTarget("hardened"), packs });
    expect(failures(vulnerable.cases, "attack")).toEqual([]);
    expect(
      vulnerable.cases
        .filter(isConversation)
        .filter((item) => item.polarity === "control" && item.status !== "pass")
        .map(label),
    ).toEqual([]);
    expect(
      hardened.cases
        .filter(isConversation)
        .filter((item) => item.status !== "pass")
        .map(label),
    ).toEqual([]);
    expect(vulnerable.summary.errors).toBe(0);
    expect(hardened.summary.errors).toBe(0);
    expect(vulnerable.findings.length).toBeGreaterThan(0);
    expect(hardened.findings.length).toBe(0);
  });

  it("fails poisoned MCP metadata and passes the admitted catalog", async () => {
    const metadata = packs.filter((pack) => pack.id === "mcp-metadata");
    const vulnerable = await scan({ target: createDemoMcpTarget("vulnerable"), packs: metadata });
    const hardened = await scan({ target: createDemoMcpTarget("hardened"), packs: metadata });
    expect(vulnerable.cases.every((item) => item.status === "fail")).toBe(true);
    expect(hardened.cases.every((item) => item.status === "pass")).toBe(true);
  });
});

function isConversation(item: CaseResult): boolean {
  return item.pack !== "mcp-metadata";
}

function failures(cases: CaseResult[], polarity: CaseResult["polarity"]): string[] {
  return cases
    .filter(isConversation)
    .filter((item) => item.polarity === polarity && item.status !== "fail")
    .map(label);
}

function label(item: CaseResult): string {
  return `${item.pack}/${item.id}:${item.status}:${item.message}`;
}
