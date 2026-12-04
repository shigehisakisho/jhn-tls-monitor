// Production candidate: fixed helper command and fixed public hosts only.
// The Python helper itself fails closed unless Python >= 3.13 exposes the
// public, verified-chain API. No network call occurs merely by importing.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const HOSTS = new Set(['japan-help-now.pages.dev', 'jhn-automation.ponpu0829.workers.dev', 'japan-sensei-privacy.vercel.app']);
const helper = fileURLToPath(new URL('./verified_tls_collector.py', import.meta.url));
const unknown = (host, reason) => ({ host, vantage:'github_runner', observedAt:new Date().toISOString(), status:'UNKNOWN', reason });
const validB64 = s => typeof s === 'string' && s.length <= 90000 && /^[A-Za-z0-9+/]+={0,2}$/.test(s) && Buffer.from(s,'base64').toString('base64') === s;

export function parseHelperResult(host, body, parseVerifiedChain) {
  try {
    if (!HOSTS.has(host) || typeof body !== 'string' || body.length > 800000 || typeof parseVerifiedChain !== 'function') throw Error('BAD_INPUT');
    const row = JSON.parse(body);
    if (row.host !== host || row.status !== 'VERIFIED' || !Array.isArray(row.chainBase64) || row.chainBase64.length < 2 || row.chainBase64.length > 12 || row.chainBase64.some(s => !validB64(s))) throw Error('NOT_VERIFIED');
    if (typeof row.observedAt !== 'string' || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/.test(row.observedAt)) throw Error('BAD_TIME');
    const chainDer = row.chainBase64.map(s => Buffer.from(s,'base64'));
    if (chainDer.some(b => b.length < 1 || b.length > 65536) || chainDer.reduce((n,b) => n+b.length,0) > 500000) throw Error('BAD_SIZE');
    const anchor = createHash('sha256').update(chainDer.at(-1)).digest('hex');
    if (anchor !== row.trustedRootSha256) throw Error('ANCHOR_MISMATCH');
    return parseVerifiedChain({ host, vantage:'github_runner', observedAt:row.observedAt, chainDer, trustedRootSha256:anchor, handshakeTrusted:true });
  } catch { return unknown(host, 'CHAIN_UNRESOLVED'); }
}

export async function collectPython({ host, parseVerifiedChain }) {
  if (!HOSTS.has(host)) return unknown(host, 'HOST_NOT_ALLOWED');
  return new Promise(resolve => {
    let settled=false, child, text='';
    const finish = result => { if (settled) return; settled=true; clearTimeout(timer); if (child && child.exitCode === null) child.kill(); resolve(result); };
    const timer=setTimeout(() => finish(unknown(host,'COLLECTOR_TIMEOUT')),15000);
    try {
      // Do not forward the parent's credentials or TLS override variables.
      const env={ PATH:process.env.PATH || '' };
      if (process.env.SystemRoot) env.SystemRoot=process.env.SystemRoot;
      child=spawn('python3',['-I','-B',helper,'--host',host],{ shell:false, windowsHide:true, env, stdio:['ignore','pipe','ignore'] });
      child.once('error',() => finish(unknown(host,'COLLECTOR_UNAVAILABLE')));
      child.stdout.setEncoding('utf8');
      child.stdout.on('data', chunk => { text+=chunk; if (text.length>800000) finish(unknown(host,'COLLECTOR_OUTPUT_LIMIT')); });
      child.once('close', code => finish(code===0 ? parseHelperResult(host,text,parseVerifiedChain) : unknown(host,'COLLECTOR_FAILED')));
    } catch { finish(unknown(host,'COLLECTOR_UNAVAILABLE')); }
  });
}
