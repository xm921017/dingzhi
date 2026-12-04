# -*- coding: utf-8 -*-
"""Fetch the encrypted task payload from the worker and unpack it into the
workspace. Runs on GitHub Actions runners (ubuntu) before the task steps.

Env:
  WORKER_URL   worker base url
  ASSIGN_PASS  machine-channel pass (same secret as dispatch)
  PAYLOAD_KEY  payload decryption key

Flow: GET /api/payload -> base64 -> openssl AES-256-CBC/PBKDF2 decrypt ->
unzip into cwd (overwrites existing files). Exits non-zero on any failure.
"""
import base64
import io
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile

def main():
    worker = os.environ.get('WORKER_URL', '').rstrip('/')
    passwd = os.environ.get('ASSIGN_PASS', '')
    key = os.environ.get('PAYLOAD_KEY', '')
    if not (worker and passwd and key):
        print('bootstrap: missing WORKER_URL / ASSIGN_PASS / PAYLOAD_KEY', file=sys.stderr)
        sys.exit(2)

    url = worker + '/api/payload?pass=' + urllib.parse.quote(passwd)
    ns = os.environ.get('PAYLOAD_NS', '').strip()
    if ns:
        url += '&ns=' + urllib.parse.quote(ns)
    req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 bootstrap/1'})
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            body = resp.read()
    except urllib.error.HTTPError as e:
        detail = ''
        try:
            detail = e.read().decode('utf-8', 'replace').strip()[:200]
        except Exception:
            pass
        print('bootstrap: payload fetch failed, http %s %s' % (e.code, detail), file=sys.stderr)
        sys.exit(3)
    except Exception as e:
        print('bootstrap: payload fetch failed: %r' % e, file=sys.stderr)
        sys.exit(3)
    if not body:
        print('bootstrap: payload fetch failed, empty body', file=sys.stderr)
        sys.exit(3)

    env = dict(os.environ, PAYLOAD_KEY=key)
    dec = subprocess.run(
        ['openssl', 'enc', '-d', '-aes-256-cbc', '-pbkdf2', '-iter', '200000',
         '-salt', '-pass', 'env:PAYLOAD_KEY'],
        input=base64.b64decode(body), capture_output=True, env=env)
    if dec.returncode != 0:
        print('bootstrap: decrypt failed: ' + dec.stderr.decode('utf-8', 'replace')[:300], file=sys.stderr)
        sys.exit(4)

    zf = zipfile.ZipFile(io.BytesIO(dec.stdout))
    bad = zf.testzip()
    if bad is not None:
        print('bootstrap: corrupt entry ' + bad, file=sys.stderr)
        sys.exit(5)
    names = zf.namelist()
    zf.extractall('.')
    print('bootstrap: unpacked %d files' % len(names))


if __name__ == '__main__':
    main()
