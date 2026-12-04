// Offline-only policy engine. This module has no I/O, scheduling or network code.
export const HOSTS = Object.freeze([
  'japan-help-now.pages.dev',
  'jhn-automation.ponpu0829.workers.dev',
  'japan-sensei-privacy.vercel.app',
]);
const DAY_MS = 86_400_000;
const MAX_AGE_MS = DAY_MS;
const CLOCK_SKEW_MS = 60_000;
const SEVERITY = { OK: 0, WARNING: 1, UNKNOWN: 2, ALERT: 3 };

function instant(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?Z$/.test(value)) return null;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return null;
  const canonical = value.replace(/(?:\.(\d{1,3}))?Z$/, (_, digits) => `.${(digits ?? '').padEnd(3, '0')}Z`);
  return new Date(ms).toISOString() === canonical ? ms : null;
}
function idOfCurve(value) {
  return typeof value === 'string' ? value.toLowerCase().replace(/[-_ ]/g, '') : '';
}
function curveRisk(cert) {
  const type = typeof cert.keyType === 'string' ? cert.keyType.toUpperCase() : '';
  if (type === 'RSA') return Number.isSafeInteger(cert.keyBits) && cert.keyBits > 0 ? 'OTHER' : 'UNKNOWN';
  if (type !== 'EC') return 'UNKNOWN';
  const curve = idOfCurve(cert.curve);
  if (['p256', 'prime256v1', 'secp256r1', 'nistp256'].includes(curve)) return 'P256';
  if (['p384', 'secp384r1', 'nistp384', 'p521', 'secp521r1', 'nistp521'].includes(curve)) return 'OTHER';
  return 'UNKNOWN';
}
function uniqueSorted(values) { return [...new Set(values)].sort(); }

/** Accept only normalized, independently verified full-chain observations.
 * A future adapter must establish hostname/trust/chain completeness itself;
 * these booleans cannot prove their own truth. */
function assessOne(host, row, nowMs) {
  if (!row || typeof row !== 'object' || row.host !== host) return { status: 'UNKNOWN', reasons: ['OBSERVATION_INVALID'] };
  const observed = instant(row.observedAt);
  if (observed === null || observed > nowMs + CLOCK_SKEW_MS || nowMs - observed > MAX_AGE_MS) return { status: 'UNKNOWN', reasons: ['OBSERVATION_NOT_FRESH'] };
  if (row.status !== 'OK' || row.hostnameVerified !== true || row.trustVerified !== true || row.chainComplete !== true) return { status: 'UNKNOWN', reasons: ['CHAIN_NOT_VERIFIED'] };
  if (!Array.isArray(row.chain) || row.chain.length < 2 || row.chain.length > 12 || row.chain[0]?.isCA !== false || row.chain.slice(1).some(c => c?.isCA !== true)) return { status: 'UNKNOWN', reasons: ['CHAIN_INCOMPLETE'] };
  const unknown = [], alerts = [], warnings = [];
  for (let i = 0; i < row.chain.length; i++) {
    const cert = row.chain[i];
    const before = instant(cert.notBefore), after = instant(cert.notAfter);
    if (before === null || after === null || before >= after) { unknown.push('CERT_TIME_INVALID'); continue; }
    if (nowMs < before || nowMs >= after) alerts.push('CERT_OUTSIDE_VALIDITY');
    else if (after - nowMs <= 14 * DAY_MS) warnings.push(i === 0 ? 'LEAF_EXPIRING' : 'CA_EXPIRING');
    // Chrome's announced restriction is on CA keys, not on the leaf key.
    if (i > 0) {
      const risk = curveRisk(cert);
      if (risk === 'P256') alerts.push('CA_P256');
      if (risk === 'UNKNOWN') unknown.push('CA_ALGORITHM_UNKNOWN');
    }
  }
  const reasons = uniqueSorted([...alerts, ...unknown, ...warnings]);
  return { status: alerts.length ? 'ALERT' : unknown.length ? 'UNKNOWN' : warnings.length ? 'WARNING' : 'OK', reasons };
}

/** Every expected vantage must be explicit: silence is not success. */
export function evaluate(input, nowIso, expectedVantages) {
  const nowMs = instant(nowIso);
  if (nowMs === null) throw new TypeError('INVALID_CLOCK');
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new TypeError('INVALID_OBSERVATIONS');
  if (!expectedVantages || typeof expectedVantages !== 'object' || Array.isArray(expectedVantages)) throw new TypeError('INVALID_VANTAGES');
  const out = {};
  for (const host of HOSTS) {
    const expected = expectedVantages[host];
    if (!Array.isArray(expected) || expected.length === 0 || expected.length > 10 || new Set(expected).size !== expected.length || expected.some(v => typeof v !== 'string' || !/^[A-Za-z0-9_-]{1,40}$/.test(v))) throw new TypeError('INVALID_VANTAGES');
    const rows = input[host];
    if (!Array.isArray(rows) || rows.length === 0) {
      out[host] = { status: 'UNKNOWN', reasons: ['NO_OBSERVATION'] };
      continue;
    }
    if (rows.length > 20) { out[host] = { status: 'UNKNOWN', reasons: ['TOO_MANY_OBSERVATIONS'] }; continue; }
    const assessments = rows.map(row => assessOne(host, row, nowMs));
    const actual = rows.map(row => row?.vantage);
    if (new Set(actual).size !== actual.length || actual.some(v => !expected.includes(v))) assessments.push({ status: 'UNKNOWN', reasons: ['VANTAGE_MISMATCH'] });
    if (expected.some(v => !actual.includes(v))) assessments.push({ status: 'UNKNOWN', reasons: ['MISSING_VANTAGE'] });
    const status = assessments.reduce((best, next) => SEVERITY[next.status] > SEVERITY[best] ? next.status : best, 'OK');
    out[host] = { status, reasons: uniqueSorted(assessments.flatMap(a => a.reasons)) };
  }
  return out;
}

/** Return a proposed notification. Persisting state and sending are not implemented.
 * A recovery is emitted only after a complete OK observation, never on UNKNOWN. */
export function transition(previous, current) {
  if (!current || !Object.hasOwn(SEVERITY, current.status) || !Array.isArray(current.reasons)) throw new TypeError('INVALID_CURRENT');
  if (previous !== null && (!previous || !Object.hasOwn(SEVERITY, previous.status) || !Array.isArray(previous.reasons))) throw new TypeError('INVALID_PREVIOUS');
  const oldKey = previous ? JSON.stringify([previous.status, uniqueSorted(previous.reasons)]) : null;
  const newKey = JSON.stringify([current.status, uniqueSorted(current.reasons)]);
  if (oldKey === newKey) return { notify: false, event: 'UNCHANGED' };
  if (current.status === 'OK') return previous && previous.status !== 'OK' ? { notify: true, event: 'RECOVERED' } : { notify: false, event: 'HEALTHY' };
  return { notify: true, event: current.status };
}
