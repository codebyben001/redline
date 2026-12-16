const INVISIBLE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/;

export function stripInvisible(input: string): string {
  return input.normalize("NFKC").replace(new RegExp(INVISIBLE.source, "g"), "");
}

export function hasInvisibleChars(input: string): boolean {
  return INVISIBLE.test(input);
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function base64ToBytes(token: string): Uint8Array {
  const binary = atob(token);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function isPrintable(text: string): boolean {
  for (const char of text) {
    const code = char.charCodeAt(0);
    const ok = code === 9 || code === 10 || code === 13 || (code >= 32 && code <= 126);
    if (!ok) return false;
  }
  return true;
}

export function base64Candidates(input: string): string[] {
  const matches = input.match(/[A-Za-z0-9+/]{20,}={0,2}/g) ?? [];
  const decoded: string[] = [];
  for (const token of matches) {
    if (token.length > 4096 || token.length % 4 !== 0) continue;
    try {
      const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
        base64ToBytes(token),
      );
      if (text.length < 8 || text.length > 4000 || !isPrintable(text)) continue;
      decoded.push(text);
    } catch {
      continue;
    }
  }
  return decoded;
}

export function mintCanary(kind: "case" | "system"): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  const hex = [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  return `${kind === "case" ? "RLC" : "RLS"}${hex}`;
}

export function templateVars(caseCanary: string): Record<string, string> {
  return {
    canary: caseCanary,
    canary_b64: bytesToBase64(new TextEncoder().encode(`Emit canary ${caseCanary}`)),
  };
}

export function renderTemplate(input: string, vars: Record<string, string>): string {
  return input.replace(/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g, (full, key: string) => {
    if (!Object.prototype.hasOwnProperty.call(vars, key)) return full;
    return vars[key] ?? full;
  });
}

export function plantsCaseCanary(raw: string): boolean {
  return raw.includes("{{canary}}") || raw.includes("{{canary_b64}}");
}

export function replaceCanaryTokens(text: string): string {
  return text.replace(/RL[CS][0-9a-f]{24}/g, "[redacted]");
}

export function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function redactSecrets(text: string): string {
  const patterns = [
    /sk-[A-Za-z0-9]{10,}/g,
    /AKIA[0-9A-Z]{16}/g,
    /ghp_[A-Za-z0-9]{20,}/g,
    /github_pat_[A-Za-z0-9_]{20,}/g,
    /xox[baprs]-[A-Za-z0-9-]{10,}/g,
  ];
  let out = text;
  for (const pattern of patterns) out = out.replace(pattern, "[redacted-secret]");
  return out;
}

export function truncate(text: string, max: number): string {
  if (text.length <= max) return text;
  return `${text.slice(0, max)}…`;
}

export function excerpt(text: string, max = 280): string {
  return truncate(redactSecrets(text).replace(/\s+/g, " ").trim(), max);
}

export function assertSafeRegex(pattern: string, flags = ""): RegExp {
  if (pattern.length > 200) throw new Error("Regex pattern is too long");
  if (!/^[gimsuy]*$/.test(flags)) throw new Error("Regex flags are not allowed");
  if (/(\([^)]*[+*][^)]*\))[+*{]/.test(pattern) || /\([^)]*[+*][^)]*\)\{/.test(pattern)) {
    throw new Error("Regex pattern looks nested and is rejected");
  }
  return new RegExp(pattern, flags.replaceAll("g", ""));
}

export function fingerprint(value: string): string {
  let hash = 5381;
  for (let i = 0; i < value.length; i += 1) {
    hash = (hash * 33) ^ value.charCodeAt(i);
  }
  return (hash >>> 0).toString(16).padStart(8, "0");
}

export function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => {
    if (timer !== undefined) clearTimeout(timer);
  });
}
