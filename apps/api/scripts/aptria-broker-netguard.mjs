// Smoke-only preload (C19): refuses every outbound TCP connection that is not loopback, so the
// smoke run cannot reach Render, a real database, an LLM provider or any other network host.
import net from 'node:net';

const LOOPBACK = new Set(['127.0.0.1', '::1', 'localhost']);
const original = net.Socket.prototype.connect;

function targetHost(args) {
  const first = args[0];
  if (first !== null && typeof first === 'object' && !Array.isArray(first)) return first.path !== undefined ? 'pipe' : (first.host ?? 'localhost');
  if (typeof first === 'string' && !/^\d+$/.test(first)) return 'pipe';
  return typeof args[1] === 'string' ? args[1] : 'localhost';
}

net.Socket.prototype.connect = function guardedConnect(...args) {
  const host = targetHost(args);
  if (host !== 'pipe' && !LOOPBACK.has(String(host).replace(/^\[|\]$/g, ''))) {
    process.stderr.write(`netguard: refused outbound connection to a non-loopback host\n`);
    const error = Object.assign(new Error('netguard: non-loopback connection refused'), { code: 'ENETGUARD' });
    process.nextTick(() => this.destroy(error));
    return this;
  }
  return original.apply(this, args);
};
process.stderr.write('netguard: loopback-only outbound network\n');
