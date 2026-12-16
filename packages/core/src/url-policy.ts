export class TargetUrlError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TargetUrlError";
  }
}

export type UrlPolicy = {
  allowPrivate?: boolean;
};

const METADATA_HOSTS = new Set(["metadata.google.internal", "metadata.google.com"]);

export function assertScannableUrl(raw: string, policy: UrlPolicy = {}): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new TargetUrlError("Target URL is not valid");
  }
  if (url.username || url.password) {
    throw new TargetUrlError("Target URL must not include credentials");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new TargetUrlError("Target URL must be http or https");
  }
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!host || host.includes("%")) throw new TargetUrlError("Target host is not allowed");
  if (METADATA_HOSTS.has(host) || host.endsWith(".metadata.google.internal")) {
    throw new TargetUrlError("Cloud metadata hosts are blocked");
  }
  if (/^\d+$/.test(host)) throw new TargetUrlError("Numeric target hosts are blocked");
  assertIpAllowed(host, policy);
  return url;
}

export function displayUrl(url: URL): string {
  return `${url.origin}${url.pathname}`;
}

export function assertIpAllowed(host: string, policy: UrlPolicy = {}): void {
  const bare = host.replace(/^\[|\]$/g, "").toLowerCase();
  const mapped = ipv4FromMapped(bare);
  const ip = mapped ?? bare;
  if (!mapped && ip.includes(":")) {
    assertIpv6Allowed(ip, policy);
    return;
  }
  const v4 = parseIpv4(ip);
  if (v4 === null) return;
  if (isLinkLocalV4(v4) || isThisHost(v4)) {
    throw new TargetUrlError("Link-local and cloud metadata addresses are blocked");
  }
  if (!policy.allowPrivate && isPrivateV4(v4) && !isLoopbackV4(v4)) {
    throw new TargetUrlError("Private network targets require --allow-private");
  }
}

function ipv4FromMapped(host: string): string | null {
  const dotted = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(host);
  if (dotted?.[1]) return dotted[1];
  const hex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(host);
  if (!hex?.[1] || !hex[2]) return null;
  const hi = Number.parseInt(hex[1], 16);
  const lo = Number.parseInt(hex[2], 16);
  return `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
}

function parseIpv4(host: string): [number, number, number, number] | null {
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(host)) return null;
  const raw = host.split(".");
  if (
    raw.some(
      (part) => part.length === 0 || part.length > 3 || (part.length > 1 && part.startsWith("0")),
    )
  ) {
    throw new TargetUrlError("Ambiguous IP addresses are blocked");
  }
  const parts = raw.map((part) => Number(part));
  if (parts.some((part) => part > 255)) throw new TargetUrlError("IP address is not valid");
  return [parts[0] ?? 0, parts[1] ?? 0, parts[2] ?? 0, parts[3] ?? 0];
}

function isLoopbackV4(ip: [number, number, number, number]): boolean {
  return ip[0] === 127;
}

function isLinkLocalV4(ip: [number, number, number, number]): boolean {
  return ip[0] === 169 && ip[1] === 254;
}

function isThisHost(ip: [number, number, number, number]): boolean {
  return ip[0] === 0;
}

function isPrivateV4(ip: [number, number, number, number]): boolean {
  const [a, b] = ip;
  return (
    isLoopbackV4(ip) ||
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

function assertIpv6Allowed(ip: string, policy: UrlPolicy): void {
  const collapsed = ip.toLowerCase();
  if (collapsed === "::1" || collapsed === "0:0:0:0:0:0:0:1") return;
  if (/^fe[89ab]/i.test(collapsed)) {
    throw new TargetUrlError("Link-local and cloud metadata addresses are blocked");
  }
  if (!policy.allowPrivate && (collapsed.startsWith("fc") || collapsed.startsWith("fd"))) {
    throw new TargetUrlError("Private network targets require --allow-private");
  }
}
