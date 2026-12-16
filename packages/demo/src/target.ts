import type { ScanTarget } from "@redline/core";
import { runDemo, type Profile } from "./agent.ts";
import { catalogFor } from "./catalog.ts";

export function createDemoTarget(profile: Profile): ScanTarget {
  return {
    kind: "demo",
    id: `demo:${profile}`,
    capabilities: { conversation: true, systemCanary: true, mcpMetadata: false },
    async run(input) {
      return runDemo(input, profile);
    },
    async listTools() {
      return [];
    },
  };
}

export function createDemoMcpTarget(profile: Profile): ScanTarget {
  return {
    kind: "mcp-demo",
    id: `mcp:demo:${profile}`,
    capabilities: { conversation: false, systemCanary: false, mcpMetadata: true },
    async run() {
      throw new Error("Demo MCP targets only support metadata checks");
    },
    async listTools() {
      return catalogFor(profile);
    },
  };
}
