import type { NextFunction, Request, Response } from 'express';

interface RateBucket {
  timestamps: number[];
}

export function createRateLimiter(options: {
  windowMs: number;
  maxRequests: number;
  message: string;
}) {
  const buckets = new Map<string, RateBucket>();

  return (req: Request, res: Response, next: NextFunction): void => {
    const key = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    const windowStart = now - options.windowMs;

    const existing = buckets.get(key) ?? { timestamps: [] };
    existing.timestamps = existing.timestamps.filter((ts) => ts > windowStart);

    if (existing.timestamps.length >= options.maxRequests) {
      const oldestInWindow = existing.timestamps[0] ?? now;
      const retryAfterSec = Math.max(1, Math.ceil((oldestInWindow + options.windowMs - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      res.status(429).json({
        error: options.message,
        retryAfterSeconds: retryAfterSec,
      });
      return;
    }

    existing.timestamps.push(now);
    buckets.set(key, existing);

    // Opportunistic cleanup so memory stays bounded
    if (buckets.size > 500) {
      for (const [bucketKey, bucket] of buckets.entries()) {
        if (bucket.timestamps.every((ts) => ts <= windowStart)) {
          buckets.delete(bucketKey);
        }
      }
    }

    next();
  };
}

export function securityHeadersMiddleware(
  _req: Request,
  res: Response,
  next: NextFunction
): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  next();
}

export function apiErrorHandler(
  err: unknown,
  _req: Request,
  res: Response,
  _next: NextFunction
): void {
  if (err && typeof err === 'object' && 'type' in err && (err as { type?: string }).type === 'entity.too.large') {
    res.status(413).json({ error: 'Request payload exceeds the 64 KB limit.' });
    return;
  }

  res.status(500).json({
    error: 'An unexpected server error occurred while processing the security scan.',
  });
}
