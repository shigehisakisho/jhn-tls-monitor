"""Candidate verified-chain collector; no network on import.

Production CLI requires Python 3.13's *public* SSLSocket.get_verified_chain.
Only fixed host arguments are accepted. Test-only dependency injection exists
on the function below; the command-line path never supplies injected hooks.
"""
import argparse
import base64
import hashlib
import json
import socket
import ssl
from datetime import datetime, timezone

HOSTS = frozenset({'japan-help-now.pages.dev', 'jhn-automation.ponpu0829.workers.dev', 'japan-sensei-privacy.vercel.app'})

def unknown(host, reason):
    return {'host': host, 'status': 'UNKNOWN', 'reason': reason}

def collect_verified(host, *, dial_host=None, port=443, context_factory=ssl.create_default_context, chain_reader=None):
    # Fail before DNS or socket creation if the official API is unavailable.
    if chain_reader is None and not hasattr(ssl.SSLSocket, 'get_verified_chain'):
        return unknown(host, 'VERIFIED_CHAIN_API_UNAVAILABLE')
    try:
        ctx = context_factory()
        if ctx.verify_mode != ssl.CERT_REQUIRED or not ctx.check_hostname:
            return unknown(host, 'TLS_VERIFICATION_DISABLED')
        with socket.create_connection((dial_host or host, port), timeout=8) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as conn:
                if conn.session_reused:
                    return unknown(host, 'RESUMED_SESSION')
                # In normal execution this is Python >= 3.13's public API.
                chain = conn.get_verified_chain() if chain_reader is None else chain_reader(conn)
                if not isinstance(chain, list) or not (2 <= len(chain) <= 12):
                    return unknown(host, 'VERIFIED_CHAIN_UNAVAILABLE')
                if any(not isinstance(item, bytes) or not (1 <= len(item) <= 65536) for item in chain):
                    return unknown(host, 'VERIFIED_CHAIN_INVALID')
                if sum(map(len, chain)) > 500000 or chain[0] != conn.getpeercert(binary_form=True):
                    return unknown(host, 'VERIFIED_LEAF_MISMATCH')
                anchor = hashlib.sha256(chain[-1]).hexdigest()
                # Verify exact anchor identity against this context's loaded CA
                # set, rather than trusting a fingerprint asserted by the peer.
                roots = ctx.get_ca_certs(binary_form=True)
                if not roots or anchor not in {hashlib.sha256(item).hexdigest() for item in roots}:
                    return unknown(host, 'VERIFIED_ANCHOR_UNAVAILABLE')
                return {'host': host, 'status': 'VERIFIED', 'observedAt': datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z'),
                        'trustedRootSha256': anchor, 'chainBase64': [base64.b64encode(item).decode('ascii') for item in chain]}
    except Exception:
        # Never expose raw socket errors or certificate material in the log.
        return unknown(host, 'TLS_OR_CHAIN_FAILURE')

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--host', choices=sorted(HOSTS), required=True)
    args = parser.parse_args()
    print(json.dumps(collect_verified(args.host), separators=(',', ':')))

if __name__ == '__main__':
    main()
