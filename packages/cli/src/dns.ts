import { lookup } from "node:dns/promises";
import { assertIpAllowed, TargetUrlError, type UrlPolicy } from "@redline/core";

export type LookupFn = (hostname: string) => Promise<string[]>;

export async function assertResolvedHostIsSafe(
  url: URL,
  policy: UrlPolicy = {},
  lookupImpl: LookupFn = defaultLookup,
): Promise<void> {
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (isIpLiteral(host)) return;
  let addresses: string[];
  try {
    addresses = await lookupImpl(host);
  } catch {
    throw new TargetUrlError("Target host did not resolve");
  }
  if (addresses.length === 0) throw new TargetUrlError("Target host did not resolve");
  for (const address of addresses) assertIpAllowed(address, policy);
}

async function defaultLookup(hostname: string): Promise<string[]> {
  const records = await lookup(hostname, { all: true, verbatim: true });
  return records.map((record) => record.address);
}

function isIpLiteral(host: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":");
}
