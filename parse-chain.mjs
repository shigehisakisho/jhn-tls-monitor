// Pure X.509 parser; no sockets, transport, network, or persistence.
import { X509Certificate, createHash } from 'node:crypto';

function fail() { throw new TypeError('CHAIN_NOT_VERIFIED'); }

/** Convert a supplied leaf-first chain to the evaluator's normalized shape.
 * The caller must independently perform a verified TLS handshake and select
 * the correct platform trust anchor; a hash in input is NOT its own proof.
 * A local test supplies a synthetic trust anchor, never a production one. */
export function parseVerifiedChain({ host, vantage, observedAt, chainDer, trustedRootSha256, handshakeTrusted }) {
  if (typeof host !== 'string' || host.length > 253 || !/^[a-z0-9.-]+$/.test(host) || typeof vantage !== 'string' || !/^[A-Za-z0-9_-]{1,40}$/.test(vantage)) fail();
  if (!Array.isArray(chainDer) || chainDer.length < 2 || chainDer.length > 12 || handshakeTrusted !== true || !/^[a-f0-9]{64}$/.test(trustedRootSha256 ?? '')) fail();
  let chain;
  try { chain = chainDer.map(der => { if (!(der instanceof Uint8Array) || der.length < 1 || der.length > 65536) fail(); return new X509Certificate(der); }); }
  catch { fail(); }
  if (chain[0].ca || chain.slice(1).some(c => !c.ca) || !chain[0].checkHost(host, { subject: 'never' })) fail();
  for (let i = 0; i < chain.length - 1; i++) {
    if (!chain[i].checkIssued(chain[i + 1]) || !chain[i].verify(chain[i + 1].publicKey)) fail();
  }
  const root = chain.at(-1);
  if (!root.checkIssued(root) || !root.verify(root.publicKey) || createHash('sha256').update(root.raw).digest('hex') !== trustedRootSha256) fail();
  const normalized = chain.map(cert => {
    const key = cert.publicKey, details = key.asymmetricKeyDetails ?? {};
    const result = { isCA: cert.ca, notBefore: cert.validFromDate.toISOString(), notAfter: cert.validToDate.toISOString() };
    if (key.asymmetricKeyType === 'ec') Object.assign(result, { keyType: 'EC', curve: details.namedCurve ?? '' });
    else if (key.asymmetricKeyType === 'rsa') Object.assign(result, { keyType: 'RSA', keyBits: details.modulusLength ?? 0 });
    else result.keyType = 'UNKNOWN';
    return result;
  });
  return { host, vantage, observedAt, status: 'OK', hostnameVerified: true, trustVerified: true, chainComplete: true, chain: normalized };
}
