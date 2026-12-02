import { Logger } from '@nestjs/common';

/**
 * Number of reverse-proxy hops in front of the API (Render's edge = 1), read from
 * TRUST_PROXY_HOPS and applied as Express `trust proxy` in main.ts. Express then
 * derives `req.ip` from the right-hand end of X-Forwarded-For (the entry appended by
 * the trusted proxy), so a client cannot choose its own address by sending a forged
 * leftmost entry. H-M2 (Kraken CYCLE-01-RULING-CV-HM2-XFF): measured live behind
 * Render's Cloudflare edge, `req.ip` under this setting followed the caller's leftmost
 * XFF entry, so per-IP limits no longer use `req.ip`; they use the edge's
 * True-Client-IP, else the socket peer (common/client-ip.ts directClientIp). The
 * in-host broker keys on the same directClientIp, never `req.ip`.
 *
 * Parsing is strict: only a plain base-10 non-negative integer (surrounding
 * whitespace allowed) up to MAX_TRUST_PROXY_HOPS is accepted. `trust proxy = true`
 * (trust every hop) is never used.
 *
 * - unset / empty  -> DEFAULT_TRUST_PROXY_HOPS (1, Render's single edge hop; this is
 *                     what production already runs with, since the var is not set).
 * - invalid        -> DEFAULT_TRUST_PROXY_HOPS, with a warning (not silent). Boot is
 *                     never aborted over this value (Kraken A-H4: an env-change restart
 *                     has no previous build to fall back to).
 * - 0              -> accepted (no proxy trusted; X-Forwarded-For ignored). Correct
 *                     only when clients connect directly; behind Render it would put
 *                     every client in one bucket (Kraken A-L1), so do not set 0 there.
 */
export const DEFAULT_TRUST_PROXY_HOPS = 1;
export const MAX_TRUST_PROXY_HOPS = 10;

export type TrustProxyHops = { hops: number; source: 'env' | 'default' | 'invalid' };

export function parseTrustProxyHops(raw: string | undefined): TrustProxyHops {
  if (raw === undefined || raw.trim() === '') {
    return { hops: DEFAULT_TRUST_PROXY_HOPS, source: 'default' };
  }
  const trimmed = raw.trim();
  if (!/^[0-9]+$/.test(trimmed)) {
    return { hops: DEFAULT_TRUST_PROXY_HOPS, source: 'invalid' };
  }
  const hops = Number(trimmed);
  if (!Number.isSafeInteger(hops) || hops > MAX_TRUST_PROXY_HOPS) {
    return { hops: DEFAULT_TRUST_PROXY_HOPS, source: 'invalid' };
  }
  return { hops, source: 'env' };
}

export function trustProxyHops(
  env: NodeJS.ProcessEnv = process.env,
  warn: (message: string) => void = (m) => console.warn(m),
): number {
  const parsed = parseTrustProxyHops(env.TRUST_PROXY_HOPS);
  if (parsed.source === 'invalid') {
    warn(
      `TRUST_PROXY_HOPS is not a non-negative integer <= ${MAX_TRUST_PROXY_HOPS}; using ${DEFAULT_TRUST_PROXY_HOPS}`,
    );
  }
  return parsed.hops;
}

type TrustProxyTarget = { set(setting: string, value: unknown): unknown };

/**
 * The single place `trust proxy` is set (Kraken AM2-L3). Applies the parsed hop
 * count and logs one line stating the effective value and its source, so Render
 * logs always show it (AM2-L4). Never logs the raw env value. Returns the parse
 * result; the P05f broker should call parseTrustProxyHops() itself and refuse to
 * mount unless source === 'default' or (source === 'env' && hops >= 1).
 */
export function configureTrustProxy(
  app: TrustProxyTarget,
  env: NodeJS.ProcessEnv = process.env,
  log: (message: string) => void = (m) => new Logger('TrustProxy').log(m),
): TrustProxyHops {
  const parsed = parseTrustProxyHops(env.TRUST_PROXY_HOPS);
  app.set('trust proxy', parsed.hops);
  log(`trust proxy hops=${parsed.hops} (source=${parsed.source})`);
  if (parsed.source === 'invalid') {
    log(`TRUST_PROXY_HOPS is not a non-negative integer <= ${MAX_TRUST_PROXY_HOPS}; using ${DEFAULT_TRUST_PROXY_HOPS}`);
  }
  return parsed;
}
