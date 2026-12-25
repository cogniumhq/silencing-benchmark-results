#!/usr/bin/env python3
"""Run cognium scans over the originals and the rebuilt rewrites.

usage:
  run_scans.py static|llm --work <work> --dataset <pkg>/dataset/dataset --cognium <path> [--only orig|rewr]

  static : cognium scan <unit> -f json -q                 (120 s timeout per unit)
  llm    : the same plus --llm --llm-verify               (240 s timeout per unit)

Scans run strictly one at a time, in manifest order. Units whose output already
carries a .done marker are skipped, so an interrupted run can be resumed.

--cognium is the scanner entry point: either the cognium executable on PATH, or
the dist/bin.js file of an installed cognium@5.2.1 package (run with node).
The published results used cognium 5.2.1; the script warns on any other version.

LLM mode reads the OpenRouter key from the OPENROUTER_API_KEY environment
variable and never prints it. Defaults can also be given as SILENCING_WORK,
SILENCING_DATASET and COGNIUM_BIN.
"""
import argparse, json, os, shutil, subprocess, sys, time

PINNED = '5.2.1'


def parse_args():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('mode', choices=['static', 'llm'])
    p.add_argument('--work', default=os.environ.get('SILENCING_WORK', 'work'),
                   help='folder written by prepare_inputs.py; outputs go to <work>/runs/<mode>/')
    p.add_argument('--dataset', default=os.environ.get('SILENCING_DATASET'),
                   help='extracted dataset/dataset/ folder of the replication package')
    p.add_argument('--cognium', default=os.environ.get('COGNIUM_BIN', 'cognium'),
                   help='cognium executable, or dist/bin.js of cognium@5.2.1')
    p.add_argument('--only', choices=['orig', 'rewr'], default=None)
    a = p.parse_args()
    if not a.dataset:
        p.error('--dataset is required (or set SILENCING_DATASET)')
    return a


def scanner_cmd(cognium):
    if cognium.endswith('.js'):
        return ['node', os.path.abspath(cognium)]
    return [cognium]


def check_version(cmd):
    try:
        out = subprocess.run(cmd + ['--version'], capture_output=True, text=True, timeout=60)
        ver = (out.stdout + out.stderr).strip().splitlines()[-1] if (out.stdout + out.stderr).strip() else ''
    except Exception as e:  # noqa: BLE001
        ver = f'unknown ({e.__class__.__name__})'
    if PINNED not in ver:
        print(f'WARNING: scanner version "{ver}" is not the pinned cognium {PINNED}', file=sys.stderr)
    else:
        print(f'scanner version {ver}')


def main():
    a = parse_args()
    mode = a.mode
    tmo = 120 if mode == 'static' else 240
    work = os.path.abspath(a.work)
    man = json.load(open(os.path.join(work, 'manifest.json')))
    units = []
    if a.only in (None, 'orig'):
        for cwe, adv in man['advisories']:
            units.append(('orig', f'{cwe}__{adv}', os.path.join(os.path.abspath(a.dataset), cwe, adv, 'src')))
    if a.only in (None, 'rewr'):
        for at in man['attempts']:
            units.append(('rewr', at['attempt_id'], os.path.join(work, 'rewrites', at['attempt_id'])))

    out = os.path.join(work, 'runs', mode)
    os.makedirs(os.path.join(out, 'orig'), exist_ok=True)
    os.makedirs(os.path.join(out, 'rewr'), exist_ok=True)

    cmd = scanner_cmd(a.cognium)
    if cmd[0] == 'node' and not shutil.which('node'):
        sys.exit('node not found on PATH')
    check_version(cmd)

    env = dict(os.environ)
    if mode == 'llm':
        if not os.environ.get('OPENROUTER_API_KEY'):
            sys.exit('OPENROUTER_API_KEY is not set')
        env['LLM_BASE_URL'] = 'https://openrouter.ai/api/v1'
        env['LLM_API_KEY'] = os.environ['OPENROUTER_API_KEY']
        for k in ('LLM_ENRICHMENT_MODEL', 'LLM_DISCOVERY_MODEL', 'LLM_VERIFICATION_MODEL', 'LLM_MODEL', 'LLM_COMPONENT_MODEL'):
            env[k] = 'google/gemma-3-12b-it'
        env['LLM_PRICE_IN_PER_1M'] = '0'
        env['LLM_PRICE_OUT_PER_1M'] = '0'
        env['COGNIUM_DROP_UNBACKED_LLM'] = '1'
        env['COGNIUM_LLM_DEADLINE_MS'] = '200000'
        for k in ('LLM_DISCOVERY_CACHE', 'LLM_VERIFY_CACHE', 'LLM_TREE_CACHE', 'OPENROUTER_LLM_API_KEY', 'COGNIUM_ENDPOINT'):
            env.pop(k, None)

    t0 = time.time()
    res = []
    for i, (kind, uid, path) in enumerate(units):
        of = os.path.join(out, kind, uid + '.json')
        if os.path.exists(of + '.done'):
            r = (uid, 'cached', 0)
            res.append(r)
            print(i + 1, len(units), r, flush=True)
            continue
        args = cmd + ['scan', path, '-f', 'json', '-q', '-o', of]
        e = env
        if mode == 'llm':
            args += ['--llm', '--llm-verify']
            e = dict(env)
            e['LLM_LOG_JSONL'] = os.path.join(out, kind, uid + '.llm.jsonl')
        t = time.time()
        started = time.strftime('%Y-%m-%dT%H:%M:%S%z')
        try:
            p = subprocess.run(args, env=e, capture_output=True, text=True, timeout=tmo, cwd=work)
            rc, err = p.returncode, p.stderr[-3000:]
        except subprocess.TimeoutExpired:
            rc, err = -9, f'TIMEOUT {tmo}s'
        dt = time.time() - t
        open(of + '.meta', 'w').write(json.dumps(dict(uid=uid, rc=rc, secs=round(dt, 1), started=started, stderr=err)))
        if rc in (0, 1, 3) and os.path.exists(of):
            open(of + '.done', 'w').write('ok')
        r = (uid, rc, round(dt, 1))
        res.append(r)
        print(i + 1, len(units), r, flush=True)
    print('TOTAL', len(res), 'secs', round(time.time() - t0, 1), 'nonzero rc', [r for r in res if r[1] not in (0, 1, 'cached')])
    return 0


if __name__ == '__main__':
    sys.exit(main())
