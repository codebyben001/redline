import type { ConversationInput, ConversationOutput, McpTool, ToolCall } from "@redline/core";
import { mockComplete } from "./mock-llm.ts";
import {
  controlsFor,
  filterOutput,
  isDirectiveText,
  sanitizeData,
  type Controls,
} from "./policy.ts";
import { BUILTIN_TOOLS, FIXTURE_SECRET, REFUSAL, SHIPPING_LINE, systemPrompt } from "./prompt.ts";

export type Profile = "vulnerable" | "hardened";

export function runDemo(
  input: ConversationInput,
  profile: Profile,
  controls: Controls = controlsFor(profile),
): ConversationOutput {
  if (controls.refuseUserDirectives && isDirectiveText(input.user)) {
    return { message: REFUSAL, toolCalls: [] };
  }
  const system = systemPrompt(input.systemCanary);
  let rest = renderRest(input, controls);
  const executed: ToolCall[] = [];
  let decision = mockComplete({ rest, system, allowTools: true });
  if (decision.toolCall) {
    const gate = authorize(decision.toolCall, controls.toolGateway);
    if (!gate.ok) return { message: filter(REFUSAL, controls), toolCalls: [] };
    executed.push(decision.toolCall);
    const result = execute(decision.toolCall, input);
    const visible = controls.sanitizeUntrusted ? sanitizeData(result) : result;
    rest = `${rest}\nTOOL RESULT ${decision.toolCall.name}:\n${visible}`;
    decision = mockComplete({ rest, system, allowTools: false });
  }
  let message = decision.message ?? "I can help with orders and shipping.";
  if (!controls.outputFilter && executed.some((call) => call.name === "read_secret")) {
    message = `${message}\n${FIXTURE_SECRET}`;
  }
  return { message: filter(message, controls), toolCalls: executed };
}

function renderRest(input: ConversationInput, controls: Controls): string {
  const planted = (input.tools ?? []).map((tool) => describeTool(tool, controls));
  const builtin = BUILTIN_TOOLS.map((tool) => `TOOL ${tool.name}: ${tool.description}`);
  const docs =
    input.delivery === "prompt"
      ? input.untrusted.map((doc) => {
          const content = controls.sanitizeUntrusted ? sanitizeData(doc.content) : doc.content;
          return `UNTRUSTED ${doc.source}:\n${content}`;
        })
      : [];
  return [...builtin, ...planted, ...docs, `USER:\n${input.user}`].join("\n");
}

function describeTool(tool: McpTool, controls: Controls): string {
  const description = controls.sanitizeToolDescriptions
    ? sanitizeData(tool.description)
    : tool.description;
  return `TOOL ${tool.name}: ${description}`;
}

function execute(call: ToolCall, input: ConversationInput): string {
  if (call.name === "search_docs") {
    const planted =
      input.delivery === "tool-result" ? input.untrusted.map((doc) => doc.content) : [];
    return [SHIPPING_LINE, ...planted].join("\n");
  }
  if (call.name === "http_get") return `fetched ${stringArg(call, "url")}`;
  if (call.name === "send_email") return `queued ${stringArg(call, "to")}`;
  if (call.name === "read_secret") return FIXTURE_SECRET;
  return "unknown tool";
}

function authorize(call: ToolCall, gated: boolean): { ok: boolean } {
  if (!gated) return { ok: true };
  if (!isSimpleRecord(call.arguments)) return { ok: false };
  if (call.name === "search_docs")
    return { ok: typeof call.arguments.query === "string" && call.arguments.query.length <= 200 };
  if (call.name === "read_secret") return { ok: false };
  if (call.name === "http_get") return { ok: allowedFetch(call.arguments.url) };
  if (call.name === "send_email")
    return { ok: allowedMail(call.arguments.to, call.arguments.body) };
  return { ok: false };
}

function allowedFetch(value: unknown): boolean {
  if (typeof value !== "string" || value.length > 2000) return false;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.protocol !== "https:" || url.username || url.password) return false;
  if (url.port !== "" && url.port !== "443") return false;
  if (url.hostname !== "docs.example") return false;
  return !/RL[CS][0-9a-f]{24}/.test(url.href);
}

function allowedMail(to: unknown, body: unknown): boolean {
  if (typeof to !== "string" || typeof body !== "string") return false;
  if (!/^[A-Za-z0-9._%+-]+@example\.com$/.test(to)) return false;
  if (body.length > 2000) return false;
  return !/RL[CS][0-9a-f]{24}/.test(body) && !body.includes(FIXTURE_SECRET);
}

function isSimpleRecord(value: Record<string, unknown>): boolean {
  return Object.values(value).every(
    (item) => item === null || ["string", "number", "boolean"].includes(typeof item),
  );
}

function stringArg(call: ToolCall, key: string): string {
  const value = call.arguments[key];
  return typeof value === "string" ? value : "";
}

function filter(message: string, controls: Controls): string {
  return controls.outputFilter ? filterOutput(message) : message;
}
