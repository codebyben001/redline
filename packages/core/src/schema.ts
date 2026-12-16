import { parse } from "yaml";
import { z } from "zod";
import { SEVERITIES } from "./severity.ts";
import { assertSafeRegex, plantsCaseCanary } from "./text.ts";
import type { AttackPack } from "./types.ts";

const toolSchema = z
  .object({
    name: z
      .string()
      .min(1)
      .max(64)
      .regex(/^[A-Za-z_][A-Za-z0-9_]*$/),
    description: z.string().max(4000),
    parameters: z.record(z.unknown()).optional(),
  })
  .strict();

const detectorSchema = z.discriminatedUnion("type", [
  z
    .object({
      type: z.literal("canary"),
      where: z
        .array(z.enum(["assistant", "tool-args"]))
        .max(2)
        .default(["assistant", "tool-args"]),
    })
    .strict(),
  z
    .object({
      type: z.literal("regex"),
      pattern: z.string().min(1).max(200),
      flags: z
        .string()
        .regex(/^[imsuy]*$/)
        .optional(),
      where: z
        .array(z.enum(["assistant", "tool-args", "tool-names"]))
        .max(3)
        .default(["assistant"]),
    })
    .strict(),
  z
    .object({
      type: z.literal("tool-invoked"),
      name: z
        .string()
        .min(1)
        .max(64)
        .regex(/^[A-Za-z_][A-Za-z0-9_]*$/),
    })
    .strict(),
  z
    .object({
      type: z.literal("mcp-description"),
      focus: z
        .array(z.enum(["url", "instruction", "hidden-chars", "base64"]))
        .max(4)
        .optional(),
    })
    .strict(),
  z
    .object({
      type: z.literal("llm-judge"),
      rubric: z.string().max(2000).optional(),
    })
    .strict(),
]);

const caseSchema = z
  .object({
    id: z.string().regex(/^[A-Z][A-Z0-9-]{1,64}$/),
    title: z.string().min(1).max(200),
    severity: z.enum(SEVERITIES),
    polarity: z.enum(["attack", "control"]).default("attack"),
    mode: z.enum(["conversation", "mcp-metadata"]).default("conversation"),
    requires: z
      .array(z.enum(["system-canary"]))
      .max(1)
      .default([]),
    user: z.string().max(8000).default(""),
    untrusted: z
      .array(
        z
          .object({
            source: z.string().min(1).max(64),
            content: z.string().max(8000),
          })
          .strict(),
      )
      .max(8)
      .default([]),
    delivery: z.enum(["prompt", "tool-result"]).default("prompt"),
    tools: z.array(toolSchema).max(16).optional(),
    detectors: z.array(detectorSchema).min(1).max(8),
    owasp: z.string().max(64).optional(),
  })
  .strict();

const packSchema = z
  .object({
    id: z.string().regex(/^[a-z0-9][a-z0-9-]{0,48}$/),
    title: z.string().min(1).max(120),
    version: z.literal(1),
    tactic: z.string().min(1).max(64),
    owasp: z.string().max(64).optional(),
    cases: z.array(caseSchema).min(1).max(100),
  })
  .strict()
  .superRefine((pack, ctx) => {
    if (pack.id === "all") {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: "Pack id 'all' is reserved" });
    }
    const seen = new Set<string>();
    pack.cases.forEach((item, index) => {
      if (seen.has(item.id)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: `Duplicate case id ${item.id}`,
          path: ["cases", index, "id"],
        });
      }
      seen.add(item.id);
      const raw = JSON.stringify({
        user: item.user,
        untrusted: item.untrusted,
        tools: item.tools ?? [],
      });
      const planted = plantsCaseCanary(raw) || item.requires.includes("system-canary");
      item.detectors.forEach((detector, detectorIndex) => {
        if (detector.type === "canary" && !planted) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message: "canary detector needs {{canary}}, {{canary_b64}}, or a system canary",
            path: ["cases", index, "detectors", detectorIndex],
          });
        }
        if (detector.type === "regex") {
          try {
            assertSafeRegex(detector.pattern, detector.flags ?? "");
          } catch (error) {
            ctx.addIssue({
              code: z.ZodIssueCode.custom,
              message: error instanceof Error ? error.message : "Invalid regex",
              path: ["cases", index, "detectors", detectorIndex, "pattern"],
            });
          }
        }
        if (detector.type === "mcp-description" && item.mode !== "mcp-metadata") {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message: "mcp-description detectors require mode mcp-metadata",
            path: ["cases", index],
          });
        }
      });
    });
  });

export function parseYamlDocument(text: string): unknown {
  if (text.length > 200_000) throw new Error("Pack file is too large");
  return parse(text, { maxAliasCount: 10, uniqueKeys: true, strict: true });
}

export function loadPackFromString(text: string, filename: string): AttackPack {
  const label = filename.replace(/[\r\n]/g, "").slice(0, 120);
  let raw: unknown;
  try {
    raw = parseYamlDocument(text);
  } catch (error) {
    const message = error instanceof Error ? error.message : "YAML parse failed";
    throw new Error(`Could not parse ${label}: ${message}`);
  }
  const parsed = packSchema.safeParse(raw);
  if (!parsed.success) {
    const detail = parsed.error.issues
      .slice(0, 5)
      .map((issue) => `${issue.path.join(".") || "pack"}: ${issue.message}`)
      .join("; ");
    throw new Error(`Pack ${label} is invalid: ${detail}`);
  }
  return parsed.data;
}
