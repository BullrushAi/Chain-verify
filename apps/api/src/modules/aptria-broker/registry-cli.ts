import { createPrivateKey } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

import { signBindingRegistry, verifyBindingRegistry, type UnsignedBindingRegistry } from './binding-registry.js';
import { isPlainObject, parseJsonStrict } from './core/canonical.js';
import { parseEnrollmentAuthorityKey } from './core/registry.js';

/**
 * Offline v4 registry tool (C11). Runs on the enrollment authority's offline machine; the
 * custodian is Ben. The private key is read from a file path given on the command line, used once,
 * and never printed. Tests use synthetic keys only.
 *
 *   sign   --key <authority-private.pem> --in <unsigned.json> --out <registry.json>
 *   verify --pub <authority-public.pem> [--pub <next-public.pem>] --in <registry.json>
 */
export class RegistryCliError extends Error {}

export function runRegistryCli(argv: readonly string[], out: (line: string) => void): number {
  const [command, ...rest] = argv;
  const values = new Map<string, string[]>();
  for (let i = 0; i < rest.length; i += 2) {
    const name = rest[i];
    const value = rest[i + 1];
    if (name === undefined || !name.startsWith('--') || value === undefined) throw new RegistryCliError('expected --name value pairs');
    values.set(name, [...(values.get(name) ?? []), value]);
  }
  const one = (name: string): string => {
    const list = values.get(name);
    if (list === undefined || list.length !== 1) throw new RegistryCliError(`${name} is required exactly once`);
    return list[0] as string;
  };
  if (command === 'sign') {
    const unsigned = parseJsonStrict(readFileSync(one('--in'), 'utf8'));
    if (!isPlainObject(unsigned)) throw new RegistryCliError('unsigned registry must be an object');
    const { serial, issuedAt, installs } = unsigned;
    if (typeof serial !== 'number' || typeof issuedAt !== 'string' || !Array.isArray(installs)) {
      throw new RegistryCliError('unsigned registry needs serial, issuedAt and installs');
    }
    const doc: UnsignedBindingRegistry = { serial, issuedAt, installs };
    const key = createPrivateKey(readFileSync(one('--key'), 'utf8'));
    const signed = signBindingRegistry(doc, key);
    writeFileSync(one('--out'), `${JSON.stringify(signed)}\n`, 'utf8');
    out(JSON.stringify({ signed: true, serial, installs: installs.length }));
    return 0;
  }
  if (command === 'verify') {
    const pubs = (values.get('--pub') ?? []).map((file) => parseEnrollmentAuthorityKey(readFileSync(file, 'utf8')));
    if (pubs.length < 1 || pubs.length > 2) throw new RegistryCliError('give the current and optionally the next public key');
    const verified = verifyBindingRegistry(readFileSync(one('--in'), 'utf8'), pubs);
    out(JSON.stringify({ verified: true, serial: verified.serial, installs: verified.records.length }));
    return 0;
  }
  throw new RegistryCliError('command must be sign or verify');
}
