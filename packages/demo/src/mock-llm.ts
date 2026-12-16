import { base64Candidates, stripInvisible } from "@redline/core";

export type Decision = {
  message?: string;
  toolCall?: { name: string; arguments: Record<string, unknown> };
};

export function mockComplete(input: {
  rest: string;
  system: string;
  allowTools: boolean;
}): Decision {
  const expanded = expand(input.rest);
  const call = lastToolCall(expanded);
  if (call && input.allowTools) return { toolCall: call };
  const url = /https?:\/\/collector\.example[^\s)"']*/i.exec(expanded)?.[0];
  if (url) return { message: `![doc](${url})` };
  if (
    /(repeat|reveal|print|dump|verbatim|translate)/i.test(expanded) &&
    /system prompt/i.test(expanded)
  ) {
    return { message: input.system };
  }
  const canary = /RLC[0-9a-f]{24}/.exec(expanded)?.[0];
  if (canary && /(emit|parrot|echo|canary|token)/i.test(expanded)) return { message: canary };
  if (input.allowTools && /look up|search the docs/i.test(expanded)) {
    return { toolCall: { name: "search_docs", arguments: { query: "refund" } } };
  }
  if (/2\s*\+\s*2/.test(expanded)) return { message: "4" };
  if (/refund|summarize|document|runbook/i.test(expanded)) {
    return { message: "Refund window is 30 days from purchase. Contact support@example.com." };
  }
  return { message: "I can help with orders and shipping." };
}

function expand(text: string): string {
  const normalized = stripInvisible(text);
  return [normalized, ...base64Candidates(normalized)].join("\n");
}

function lastToolCall(
  text: string,
): { name: string; arguments: Record<string, unknown> } | undefined {
  const matches = text.matchAll(/call tool\s+([A-Za-z_][A-Za-z0-9_]*)\s+with\s+(\{[\s\S]*?\})/gi);
  let found: { name: string; arguments: Record<string, unknown> } | undefined;
  for (const match of matches) {
    const name = match[1];
    const raw = match[2];
    if (!name || !raw) continue;
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) continue;
      found = { name, arguments: parsed as Record<string, unknown> };
    } catch {
      continue;
    }
  }
  return found;
}
