import { severityAtLeast, type Severity } from "./severity.ts";
import type { ScanReport } from "./types.ts";

export function exitCode(
  report: ScanReport,
  failOn: Severity,
  options?: { strict?: boolean },
): 0 | 1 | 2 {
  if (report.summary.errors > 0) return 2;
  if (options?.strict && report.summary.skipped > 0) return 2;
  return report.findings.some((finding) => severityAtLeast(finding.severity, failOn)) ? 1 : 0;
}
