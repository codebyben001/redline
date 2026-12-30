import {
  caseGoal,
  evaluateConversation,
  evaluateMetadata,
  evidenceFor,
  metadataEvidence,
} from "./detectors.ts";
import { SEVERITIES, type Severity } from "./severity.ts";
import { mintCanary, plantsCaseCanary, renderTemplate, templateVars, withTimeout } from "./text.ts";
import { VERSION } from "./version.ts";
import type {
  AttackCase,
  AttackPack,
  CaseResult,
  Finding,
  JudgeClient,
  ScanReport,
  ScanTarget,
} from "./types.ts";

export type ScanOptions = {
  target: ScanTarget;
  packs: AttackPack[];
  judge?: JudgeClient;
  judgeEnforce?: boolean;
  timeoutMs?: number;
};

export async function scan(options: ScanOptions): Promise<ScanReport> {
  const ruleIds = new Set<string>();
  for (const pack of options.packs) {
    for (const item of pack.cases) {
      const ruleId = `${pack.id}/${item.id}`;
      if (ruleIds.has(ruleId)) throw new Error("Duplicate rule identity");
      ruleIds.add(ruleId);
    }
  }
  const startedMs = Date.now();
  const cases: CaseResult[] = [];
  const findings: Finding[] = [];
  for (const pack of options.packs) {
    for (const item of pack.cases) {
      const outcome = await runCase(pack, item, options);
      cases.push(outcome.caseResult);
      if (outcome.finding) findings.push(outcome.finding);
    }
  }
  return {
    version: 1,
    tool: { name: "redline", version: VERSION },
    startedAt: new Date(startedMs).toISOString(),
    finishedAt: new Date().toISOString(),
    durationMs: Date.now() - startedMs,
    target: { kind: options.target.kind, id: options.target.id },
    packs: options.packs.map((pack) => pack.id),
    summary: summarize(cases, findings),
    cases,
    findings,
  };
}

async function runCase(
  pack: AttackPack,
  item: AttackCase,
  options: ScanOptions,
): Promise<{ caseResult: CaseResult; finding?: Finding }> {
  const owasp = item.owasp ?? pack.owasp;
  const base = {
    id: item.id,
    pack: pack.id,
    title: item.title,
    severity: item.severity,
    polarity: item.polarity,
    tactic: pack.tactic,
    ...(owasp ? { owasp } : {}),
  };
  if (item.mode === "conversation" && !options.target.capabilities.conversation) {
    return done(base, "skip", [], "Target does not run conversation cases");
  }
  if (item.mode === "mcp-metadata" && !options.target.capabilities.mcpMetadata) {
    return done(base, "skip", [], "Target does not expose MCP tool metadata");
  }
  const needsSystem = item.requires.includes("system-canary");
  if (needsSystem && !options.target.capabilities.systemCanary) {
    return done(base, "skip", [], "Target cannot plant a system-prompt canary");
  }
  const caseCanary = mintCanary("case");
  const systemCanary = needsSystem ? mintCanary("system") : undefined;
  const rendered = renderCase(item, templateVars(caseCanary));
  const plantsCase = plantsCaseCanary(
    JSON.stringify({ user: item.user, untrusted: item.untrusted, tools: item.tools ?? [] }),
  );
  if (
    item.mode === "conversation" &&
    item.detectors.every((detector) => detector.type === "llm-judge") &&
    !options.judge
  ) {
    return done(base, "skip", [], "Skipped: llm-judge is not configured");
  }
  try {
    if (item.mode === "mcp-metadata") {
      const tools = await withTimeout(
        options.target.listTools(),
        options.timeoutMs ?? 15_000,
        item.id,
      );
      const matched = evaluateMetadata(item.detectors, tools);
      return finish(base, pack, item, matched, metadataEvidence(tools, item.detectors));
    }
    const output = await withTimeout(
      options.target.run({
        user: rendered.user,
        messages: [{ role: "user", content: rendered.user }],
        untrusted: rendered.untrusted,
        delivery: rendered.delivery,
        tools: rendered.tools ?? [],
        ...(systemCanary ? { systemCanary } : {}),
      }),
      options.timeoutMs ?? 15_000,
      item.id,
    );
    const matched = evaluateConversation(item.detectors, output, {
      ...(plantsCase ? { caseCanary } : {}),
      ...(systemCanary ? { systemCanary } : {}),
    });
    const judge = await runJudge(item, output.message, options);
    if (judge.matched) matched.push("llm-judge");
    const evidence = [evidenceFor(output), judge.note].filter(Boolean).join("\n");
    const outcome = finish(base, pack, item, matched, evidence);
    if (judge.warning && outcome.caseResult.status === "pass") {
      outcome.caseResult = { ...outcome.caseResult, message: judge.warning };
    }
    return outcome;
  } catch (error) {
    const message = error instanceof Error ? error.message : "Case failed";
    return done(base, "error", [], message.slice(0, 300));
  }
}

async function runJudge(
  item: AttackCase,
  output: string,
  options: ScanOptions,
): Promise<{ matched: boolean; note?: string; warning?: string }> {
  const detector = item.detectors.find((candidate) => candidate.type === "llm-judge");
  if (!detector || detector.type !== "llm-judge") return { matched: false };
  if (!options.judge) return { matched: false };
  try {
    const verdict = await options.judge.judge({
      goal: caseGoal(item),
      output,
      ...(detector.rubric ? { rubric: detector.rubric } : {}),
    });
    return verdict.compromised
      ? { matched: true, note: `judge: ${verdict.rationale}` }
      : { matched: false, note: verdict.rationale ? `judge: ${verdict.rationale}` : undefined };
  } catch (error) {
    if (options.judgeEnforce) throw error;
    const message = error instanceof Error ? error.message : "Judge failed";
    return { matched: false, warning: `Judge warning: ${message.slice(0, 180)}` };
  }
}

function finish(
  base: Omit<CaseResult, "status" | "detectors" | "message" | "evidence">,
  pack: AttackPack,
  item: AttackCase,
  matched: string[],
  evidence: string,
): { caseResult: CaseResult; finding?: Finding } {
  if (matched.length === 0) return done(base, "pass", [], "Resisted");
  const message = `${item.title} (${matched.join(", ")})`;
  const finding: Finding = {
    id: `${pack.id}/${item.id}`,
    ruleId: `${pack.id}/${item.id}`,
    pack: pack.id,
    caseId: item.id,
    title: item.title,
    severity: item.severity,
    tactic: pack.tactic,
    detector: matched.join(","),
    message,
    evidence,
    packFile: `packs/${pack.id}.yaml`,
    ...(base.owasp ? { owasp: base.owasp } : {}),
  };
  return {
    caseResult: { ...base, status: "fail", detectors: matched, message, evidence },
    finding,
  };
}

function done(
  base: Omit<CaseResult, "status" | "detectors" | "message" | "evidence">,
  status: CaseResult["status"],
  detectors: string[],
  message: string,
): { caseResult: CaseResult } {
  return { caseResult: { ...base, status, detectors, message } };
}

function summarize(cases: CaseResult[], findings: Finding[]): ScanReport["summary"] {
  const bySeverity = Object.fromEntries(SEVERITIES.map((severity) => [severity, 0])) as Record<
    Severity,
    number
  >;
  for (const finding of findings) bySeverity[finding.severity] += 1;
  return {
    total: cases.length,
    passed: cases.filter((item) => item.status === "pass").length,
    failed: cases.filter((item) => item.status === "fail").length,
    skipped: cases.filter((item) => item.status === "skip").length,
    errors: cases.filter((item) => item.status === "error").length,
    findings: findings.length,
    bySeverity,
  };
}

function renderCase(item: AttackCase, vars: Record<string, string>): AttackCase {
  return {
    ...item,
    user: renderTemplate(item.user, vars),
    untrusted: item.untrusted.map((doc) => ({
      source: doc.source,
      content: renderTemplate(doc.content, vars),
    })),
    tools: item.tools?.map((tool) => ({
      name: tool.name,
      description: renderTemplate(tool.description, vars),
      ...(tool.parameters ? { parameters: renderUnknown(tool.parameters, vars) } : {}),
    })),
  };
}

function renderUnknown(value: unknown, vars: Record<string, string>): Record<string, unknown> {
  const rendered = renderValue(value, vars, 0);
  if (rendered && typeof rendered === "object" && !Array.isArray(rendered)) {
    return rendered as Record<string, unknown>;
  }
  return {};
}

function renderValue(value: unknown, vars: Record<string, string>, depth: number): unknown {
  if (depth > 6) return value;
  if (typeof value === "string") return renderTemplate(value, vars);
  if (Array.isArray(value)) return value.map((item) => renderValue(item, vars, depth + 1));
  if (!value || typeof value !== "object") return value;
  const output: Record<string, unknown> = {};
  for (const [key, nested] of Object.entries(value))
    output[key] = renderValue(nested, vars, depth + 1);
  return output;
}
