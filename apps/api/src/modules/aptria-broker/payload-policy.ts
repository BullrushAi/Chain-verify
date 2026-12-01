import { isPlainObject } from './core/canonical.js';
import { HostBrokerError } from './broker-errors.js';

/**
 * C8 (A-M5): Aptria payload allow-list. The vendored products.ts already builds the minimized body
 * (fixed source_type/task per product, invoices reduced to six fields, no `evidence`/`rules`). This
 * check additionally REFUSES (400 PAYLOAD_NOT_ALLOWED), instead of silently dropping, any member
 * anywhere in the request that could select another source type or task, or drive host URL intake
 * or a git fetch: software_delivery, repo/branch/sha fields, deploy fields, URL/URI/link fields, and
 * the InvoiceProof session-history switch.
 */
const FORBIDDEN_EXACT: ReadonlySet<string> = new Set([
  'sourcetype',
  'task',
  'evidence',
  'rules',
  'softwaredelivery',
  'repo',
  'repoowner',
  'reponame',
  'repository',
  'branch',
  'beforesha',
  'aftersha',
  'basesha',
  'headsha',
  'commitsha',
  'sha',
  'deployplatform',
  'href',
  'link',
  'links',
  'website',
  'usesessionhistory',
]);

function normalizeName(key: string): string {
  return key.toLowerCase().replace(/[\s_.-]+/g, '');
}

export function forbiddenMemberName(key: string): boolean {
  const n = normalizeName(key);
  if (FORBIDDEN_EXACT.has(n)) return true;
  if (n.endsWith('url') || n.endsWith('urls') || n.endsWith('uri') || n.endsWith('uris')) return true;
  if (n.startsWith('repo') || n.startsWith('git') || n.startsWith('deploy') || n.startsWith('webhook')) return true;
  return n.includes('softwaredelivery');
}

/** Walks the parsed request; throws on the first forbidden member name. Values are never echoed. */
export function assertPayloadAllowed(parsed: unknown): void {
  let nodes = 0;
  const visit = (node: unknown, depth: number): void => {
    nodes += 1;
    if (nodes > 5000 || depth > 16) throw new HostBrokerError('PAYLOAD_NOT_ALLOWED', 'request is too large or deep');
    if (Array.isArray(node)) {
      for (const item of node) visit(item, depth + 1);
      return;
    }
    if (!isPlainObject(node)) return;
    for (const [key, child] of Object.entries(node)) {
      if (forbiddenMemberName(key)) throw new HostBrokerError('PAYLOAD_NOT_ALLOWED', 'a request member is outside the Aptria allow-list');
      visit(child, depth + 1);
    }
    for (const value of Object.values(node)) if (value === 'software_delivery') throw new HostBrokerError('PAYLOAD_NOT_ALLOWED', 'software_delivery is refused');
  };
  visit(parsed, 0);
}
