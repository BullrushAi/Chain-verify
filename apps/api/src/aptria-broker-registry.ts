/** Offline v4 registry signer/verifier entry: node dist/aptria-broker-registry.js sign|verify ... */
import { runRegistryCli } from './modules/aptria-broker/registry-cli.js';

try {
  process.exitCode = runRegistryCli(process.argv.slice(2), (line) => process.stdout.write(`${line}\n`));
} catch (error) {
  process.stderr.write(`aptria-broker-registry: ${error instanceof Error ? error.message : 'failed'}\n`);
  process.exitCode = 2;
}
