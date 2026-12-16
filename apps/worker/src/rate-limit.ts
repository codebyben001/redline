export class MemoryRateLimiter {
  private readonly buckets = new Map<string, number[]>();

  take(
    keys: { key: string; limit: number }[],
    windowMs: number,
    now: number,
  ): { ok: true } | { ok: false; retryAfterMs: number } {
    const fresh = keys.map(({ key, limit }) => ({
      key,
      limit,
      stamps: (this.buckets.get(key) ?? []).filter((stamp) => now - stamp < windowMs),
    }));
    for (const bucket of fresh) this.buckets.set(bucket.key, bucket.stamps);
    const blocked = fresh.find((bucket) => bucket.stamps.length >= bucket.limit);
    if (blocked) {
      const oldest = blocked.stamps[0] ?? now;
      return { ok: false, retryAfterMs: Math.max(0, windowMs - (now - oldest)) };
    }
    for (const bucket of fresh) {
      bucket.stamps.push(now);
      this.buckets.set(bucket.key, bucket.stamps);
    }
    if (this.buckets.size > 2000) {
      for (const [key, stamps] of this.buckets) {
        if (stamps.every((stamp) => now - stamp >= windowMs)) this.buckets.delete(key);
      }
    }
    return { ok: true };
  }
}
