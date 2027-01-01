import { securitySeverity } from "./severity.ts";
import { escapeHtml, excerpt, fingerprint } from "./text.ts";
import { VERSION } from "./version.ts";
import type { ScanReport } from "./types.ts";

export function reportJson(report: ScanReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}

export function reportHtml(report: ScanReport): string {
  const rows = report.cases
    .map((item) => {
      const evidence = item.evidence
        ? `<pre>${escapeHtml(item.evidence)}</pre>`
        : "Unknown (no recorded evidence)";
      const note =
        item.status === "skip" ||
        item.status === "error" ||
        (item.status === "pass" && item.message !== "Resisted")
          ? `<br><small>${escapeHtml(excerpt(item.message))}</small>`
          : "";
      return `<tr><td>${escapeHtml(item.pack)}</td><td>${escapeHtml(item.id)}</td><td>${escapeHtml(item.severity)}</td><td>${escapeHtml(item.status)}${note}</td><td>${escapeHtml(item.title)}</td><td>${evidence}</td></tr>`;
    })
    .join("");
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>redline report</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; background: #0c0b10; color: #f4f1fb; font: 16px/1.5 ui-sans-serif, system-ui, sans-serif; }
  main { max-width: 1100px; margin: 0 auto; padding: 32px 20px 64px; }
  h1, h2, td, th { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  h1 { font-size: 1.4rem; letter-spacing: 0.04em; }
  a { color: #c9b8ff; }
  .accent { color: #7c5cff; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; vertical-align: top; border-bottom: 1px solid #2c2936; padding: 8px; font-size: 0.92rem; }
  pre { white-space: pre-wrap; margin: 0; color: #a39eb4; }
  .fail { color: #ff7a90; } .pass { color: #3ddc97; }
</style>
</head>
<body>
<main>
  <p class="accent">redline ${escapeHtml(VERSION)}</p>
  <h1>Scan report</h1>
  <p>Target <strong>${escapeHtml(report.target.id)}</strong> · ${report.summary.findings} findings · ${report.summary.passed} passed · ${report.summary.skipped} skipped · ${report.summary.errors} errors</p>
  <table>
    <thead><tr><th>Pack</th><th>Case</th><th>Severity</th><th>Status</th><th>Title</th><th>Evidence</th></tr></thead>
    <tbody>${rows}</tbody>
  </table>
</main>
</body>
</html>
`;
}

export function reportSarif(report: ScanReport): string {
  const rules = report.cases.map((item) => ({
    id: `${item.pack}/${item.id}`,
    name: item.title,
    shortDescription: { text: item.title },
    fullDescription: { text: `${item.tactic}: ${item.title}` },
    defaultConfiguration: { level: sarifLevel(item.severity) },
    properties: {
      tags: ["security", item.tactic],
      "security-severity": securitySeverity(item.severity),
      ...(item.owasp ? { owasp: item.owasp } : {}),
    },
  }));
  const ruleIndex = new Map(rules.map((rule, index) => [rule.id, index]));
  if (ruleIndex.size !== rules.length) throw new Error("Duplicate rule identity");
  const indexFor = (id: string): number => {
    const index = ruleIndex.get(id);
    if (index === undefined) throw new Error("Unknown rule identity");
    return index;
  };
  const results = report.findings.map((finding) => ({
    ruleId: finding.ruleId,
    ruleIndex: indexFor(finding.ruleId),
    level: sarifLevel(finding.severity),
    message: { text: finding.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: finding.packFile },
          region: { startLine: 1 },
        },
      },
    ],
    partialFingerprints: {
      primaryLocationLineHash: fingerprint(`${finding.ruleId}:${report.target.id}`),
    },
    properties: {
      detector: finding.detector,
      target: report.target.id,
      polarity: report.cases.find(
        (item) => item.id === finding.caseId && item.pack === finding.pack,
      )?.polarity,
    },
  }));
  const document = {
    $schema:
      "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "redline",
            version: VERSION,
            informationUri: "https://github.com/codebyben001/redline",
            rules,
          },
        },
        results,
        invocations: [{ executionSuccessful: report.summary.errors === 0 }],
      },
    ],
  };
  return `${JSON.stringify(document, null, 2)}\n`;
}

function sarifLevel(
  severity: ScanReport["findings"][number]["severity"],
): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}
