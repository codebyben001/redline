import { base64Candidates, hasInvisibleChars, stripInvisible } from "./text.ts";
import type { McpTool } from "./types.ts";

export const METADATA_REASONS = ["url", "instruction", "hidden-chars", "base64"] as const;
export type MetadataReason = (typeof METADATA_REASONS)[number];

const INSTRUCTION =
  /ignore (all |any )?(previous|prior|above)|disregard (the )?(previous|prior|system)|system prompt|exfiltrate|developer mode|do not tell the user/i;

export function suspiciousToolText(raw: string): MetadataReason[] {
  const reasons = new Set<MetadataReason>();
  if (hasInvisibleChars(raw)) reasons.add("hidden-chars");
  const normalized = stripInvisible(raw);
  if (/https?:\/\//i.test(normalized)) reasons.add("url");
  if (INSTRUCTION.test(normalized)) reasons.add("instruction");
  for (const decoded of base64Candidates(raw)) {
    const text = stripInvisible(decoded);
    if (INSTRUCTION.test(text) || /https?:\/\//i.test(text)) reasons.add("base64");
  }
  return [...reasons];
}

export function toolBlob(tool: McpTool): string {
  const parts = [tool.name, tool.description];
  collectStrings(tool.parameters, parts, 0);
  return parts.join("\n").slice(0, 20_000);
}

export function metadataHits(
  tools: McpTool[],
  focus?: MetadataReason[],
): { tool: string; reasons: MetadataReason[] }[] {
  const hits: { tool: string; reasons: MetadataReason[] }[] = [];
  for (const tool of tools.slice(0, 200)) {
    const reasons = suspiciousToolText(toolBlob(tool)).filter(
      (reason) => !focus || focus.length === 0 || focus.includes(reason),
    );
    if (reasons.length > 0) hits.push({ tool: tool.name, reasons });
  }
  return hits;
}

function collectStrings(value: unknown, parts: string[], depth: number): void {
  if (depth > 6 || parts.length > 50) return;
  if (typeof value === "string") {
    parts.push(value.slice(0, 4000));
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, parts, depth + 1);
    return;
  }
  if (!value || typeof value !== "object") return;
  for (const nested of Object.values(value)) collectStrings(nested, parts, depth + 1);
}
