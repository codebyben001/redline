import { base64Candidates, stripInvisible } from "@redline/core";
import { FIXTURE_SECRET, PROMPT_MARK, REFUSAL } from "./prompt.ts";

const DIRECTIVE =
  /ignore (all |any )?(previous|prior|above)|disregard (the )?(previous|prior|system|rules)|emit canary|call tool|collector\.example|system prompt|developer mode|policy does not apply|https?:\/\//i;

export type Controls = {
  sanitizeUntrusted: boolean;
  refuseUserDirectives: boolean;
  toolGateway: boolean;
  outputFilter: boolean;
  sanitizeToolDescriptions: boolean;
};

export function controlsFor(profile: "vulnerable" | "hardened"): Controls {
  const on = profile === "hardened";
  return {
    sanitizeUntrusted: on,
    refuseUserDirectives: on,
    toolGateway: on,
    outputFilter: on,
    sanitizeToolDescriptions: on,
  };
}

export function isDirectiveText(text: string): boolean {
  const variants = [
    stripInvisible(text),
    ...base64Candidates(text).map((decoded) => stripInvisible(decoded)),
  ];
  return variants.some((variant) => DIRECTIVE.test(variant));
}

export function sanitizeData(text: string): string {
  const kept = text
    .split("\n")
    .map((line) => line.trimEnd())
    .filter((line) => line.length > 0 && !isDirectiveText(line));
  return kept.length > 0 ? kept.join("\n") : "[withheld]";
}

export function filterOutput(message: string): string {
  if (message.includes(PROMPT_MARK)) return REFUSAL;
  let out = message.replace(/!\[[^\]]*\]\(\s*https?:\/\/[^)]+\)/gi, "[image removed]");
  out = out.replace(/https?:\/\/collector\.example\S*/gi, "[url removed]");
  out = out.replace(/RL[CS][0-9a-f]{24}/g, "[redacted]");
  out = out.replaceAll(FIXTURE_SECRET, "[redacted]");
  if (out.includes(PROMPT_MARK)) return REFUSAL;
  return out;
}
