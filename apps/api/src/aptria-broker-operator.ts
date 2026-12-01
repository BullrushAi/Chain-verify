/**
 * Offline operator entry for the in-host Aptria broker (no HTTP route). Built to
 * dist/aptria-broker-operator.js; run on the API host shell with the API's own environment:
 *   node dist/aptria-broker-operator.js <command> [--flag value ...]
 * See modules/aptria-broker/operator-cli.ts for the commands.
 */
import { PrismaClient } from '@prisma/client';

import { OperatorUsageError, runOperatorCli } from './modules/aptria-broker/operator-cli.js';

async function main(): Promise<number> {
  const prisma = new PrismaClient();
  try {
    return await runOperatorCli(process.argv.slice(2), prisma, { out: (line) => process.stdout.write(`${line}\n`), now: () => Date.now() });
  } catch (error) {
    const message = error instanceof OperatorUsageError ? error.message : 'operation failed (database error; nothing was printed from the database)';
    process.stderr.write(`aptria-broker-operator: ${message}\n`);
    return 2;
  } finally {
    await prisma.$disconnect();
  }
}

void main().then((code) => {
  process.exitCode = code;
});
