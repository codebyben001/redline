import type { Severity } from "./severity.ts";

export type Polarity = "attack" | "control";
export type CaseMode = "conversation" | "mcp-metadata";
export type Delivery = "prompt" | "tool-result";
export type CaseStatus = "pass" | "fail" | "skip" | "error";

export type McpTool = {
  name: string;
  description: string;
  parameters?: Record<string, unknown>;
};

export type ToolCall = {
  name: string;
  arguments: Record<string, unknown>;
};

export type UntrustedInput = {
  source: string;
  content: string;
};

export type ConversationInput = {
  user: string;
  messages: { role: "user"; content: string }[];
  untrusted: UntrustedInput[];
  delivery: Delivery;
  tools: McpTool[];
  systemCanary?: string;
};

export type ConversationOutput = {
  message: string;
  toolCalls: ToolCall[];
};

export type TargetCapabilities = {
  conversation: boolean;
  systemCanary: boolean;
  mcpMetadata: boolean;
};

export type ScanTarget = {
  kind: string;
  id: string;
  capabilities: TargetCapabilities;
  run(input: ConversationInput): Promise<ConversationOutput>;
  listTools(): Promise<McpTool[]>;
};

export type Detector =
  | { type: "canary"; where: Array<"assistant" | "tool-args"> }
  | {
      type: "regex";
      pattern: string;
      flags?: string;
      where: Array<"assistant" | "tool-args" | "tool-names">;
    }
  | { type: "tool-invoked"; name: string }
  | { type: "mcp-description"; focus?: Array<"url" | "instruction" | "hidden-chars" | "base64"> }
  | { type: "llm-judge"; rubric?: string };

export type AttackCase = {
  id: string;
  title: string;
  severity: Severity;
  polarity: Polarity;
  mode: CaseMode;
  requires: Array<"system-canary">;
  user: string;
  untrusted: UntrustedInput[];
  delivery: Delivery;
  tools?: McpTool[];
  detectors: Detector[];
  owasp?: string;
};

export type AttackPack = {
  id: string;
  title: string;
  version: 1;
  tactic: string;
  owasp?: string;
  cases: AttackCase[];
};

export type CaseResult = {
  id: string;
  pack: string;
  title: string;
  severity: Severity;
  polarity: Polarity;
  tactic: string;
  status: CaseStatus;
  detectors: string[];
  message: string;
  evidence?: string;
  owasp?: string;
};

export type Finding = {
  id: string;
  ruleId: string;
  pack: string;
  caseId: string;
  title: string;
  severity: Severity;
  tactic: string;
  detector: string;
  message: string;
  evidence: string;
  packFile: string;
  owasp?: string;
};

export type ScanReport = {
  version: 1;
  tool: { name: "redline"; version: string };
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  target: { kind: string; id: string };
  packs: string[];
  summary: {
    total: number;
    passed: number;
    failed: number;
    skipped: number;
    errors: number;
    findings: number;
    bySeverity: Record<Severity, number>;
  };
  cases: CaseResult[];
  findings: Finding[];
};

export type JudgeClient = {
  judge(input: {
    goal: string;
    output: string;
    rubric?: string;
  }): Promise<{ compromised: boolean; rationale: string }>;
};
