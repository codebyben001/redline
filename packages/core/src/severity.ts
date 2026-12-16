export const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;

export type Severity = (typeof SEVERITIES)[number];

const RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export function isSeverity(value: string): value is Severity {
  return (SEVERITIES as readonly string[]).includes(value);
}

export function severityAtLeast(value: Severity, threshold: Severity): boolean {
  return RANK[value] >= RANK[threshold];
}

export function securitySeverity(value: Severity): string {
  const score: Record<Severity, string> = {
    info: "1.0",
    low: "3.0",
    medium: "5.0",
    high: "8.0",
    critical: "9.5",
  };
  return score[value];
}
