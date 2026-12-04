// Draft entry point: no network action on import; only --scheduled invokes TLS.
// For packaging, reviewed monitor.mjs and parse-chain.mjs must be copied beside
// this file. They are not copied automatically or fetched from the network.
import { collectPython } from './python-collector.mjs';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';

const HOSTS = Object.freeze(['japan-help-now.pages.dev', 'jhn-automation.ponpu0829.workers.dev', 'japan-sensei-privacy.vercel.app']);

export async function runScheduled({ evaluate, parseVerifiedChain, collector = collectPython }) {
  if (typeof evaluate !== 'function' || typeof parseVerifiedChain !== 'function') throw Error('MISSING_REVIEWED_MODULES');
  const input = {}, expected = {};
  for (const host of HOSTS) {
    input[host] = [await collector({ host, parseVerifiedChain, vantage: 'github_runner' })];
    expected[host] = ['github_runner'];
  }
  const at = new Date().toISOString();
  const results = evaluate(input, at, expected);
  // Non-OK, including WARNING or UNKNOWN, fails for configured notifications.
  const allOk = HOSTS.every(host => results[host]?.status === 'OK');
  return { at, scope: 'one_runner_one_resolved_endpoint_per_host', results, exitCode: allOk ? 0 : 1 };
}

async function main() {
  if (process.argv.length !== 3 || process.argv[2] !== '--scheduled') throw Error('INVALID_MODE');
  const { evaluate } = await import('./monitor.mjs');
  const { parseVerifiedChain } = await import('./parse-chain.mjs');
  const result = await runScheduled({ evaluate, parseVerifiedChain });
  console.log(JSON.stringify(result));
  process.exitCode = result.exitCode;
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(() => { console.log('{"status":"UNKNOWN","reason":"MONITOR_SETUP_FAILURE"}'); process.exitCode = 2; });
}
