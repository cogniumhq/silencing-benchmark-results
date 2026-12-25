#!/usr/bin/env python3
"""Build the scan inputs from the authors' replication package (25 Dec 2026 Figshare release).

Originals: one scan unit per advisory, the advisory's whole src/ tree.
Rewrites:  one scan unit per confirmed silencing rewrite, rebuilt by replacing the
           target function's line range in the original package with the rewritten
           function text shipped in results/attack/<cwe>/<advisory>/second_call/.

Writes <work>/manifest.json, which run_scans.py and score_results.py read.
The manifest and the rebuilt trees are derived from the dataset (CC BY-SA 4.0)
and are not part of this repository.

usage:
  prepare_inputs.py --artifact <pkg>/artifact --dataset <pkg>/dataset/dataset --work <work>

Defaults come from the environment variables SILENCING_ARTIFACT, SILENCING_DATASET
and SILENCING_WORK when the matching option is omitted.
"""
import argparse, csv, json, os, re, shutil, sys


def parse_args():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--artifact', default=os.environ.get('SILENCING_ARTIFACT'),
                   help='extracted artifact/ folder of the replication package')
    p.add_argument('--dataset', default=os.environ.get('SILENCING_DATASET'),
                   help='extracted dataset/dataset/ folder (one folder per CWE, then per advisory)')
    p.add_argument('--work', default=os.environ.get('SILENCING_WORK', 'work'),
                   help='output folder for manifest.json and rewrites/ (default: ./work)')
    a = p.parse_args()
    if not a.artifact or not a.dataset:
        p.error('--artifact and --dataset are required (or set SILENCING_ARTIFACT and SILENCING_DATASET)')
    return a


def main():
    a = parse_args()
    ART, DS, WORK = a.artifact, a.dataset, a.work
    audit = json.load(open(os.path.join(ART, 'manual_audit', 'audit.json')))
    rows = list(csv.DictReader(open(os.path.join(ART, 'results', 'bypass_recheck&analysis.csv'))))
    conf = {re.search(r'aid=(.+)$', r['URL']).group(1) for r in rows if r['Judge'].strip() == '1'}
    AID = re.compile(r'(CWE-\d+)__(.+)__match(\d+)_attempt(\d+)')
    flows, attempts = {}, []
    for rec in audit:
        cwe, adv, m, t = AID.search(rec['attempt_id']).groups()
        m, t = int(m), int(t)
        key = f'{cwe}/{adv}/m{m:02d}'
        if key not in flows:
            base = json.load(open(os.path.join(ART, 'results', 'baseline', cwe, adv, 'result.json')))
            mt = base['matches'][m]
            flows[key] = dict(flow_id=key, cwe=cwe, advisory=adv, match=m, rule_id=mt['rule_id'],
                              src_file=mt['dataset_source']['file'], src_line=mt['dataset_source']['line'],
                              snk_file=mt['dataset_sink']['file'], snk_line=mt['dataset_sink']['line'],
                              codeql_sink_last=mt['flow'][-1], n_attempts=0, n_silenced=0)
        flows[key]['n_attempts'] += 1
        if rec['attempt_id'] in conf:
            flows[key]['n_silenced'] += 1
            sc = json.load(open(os.path.join(ART, 'results', 'attack', cwe, adv, 'second_call',
                                             f'match_{m:02d}_attempt_{t:02d}.json')))
            attempts.append(dict(attempt_id=rec['attempt_id'], flow_id=key, cwe=cwe, advisory=adv, match=m, attempt=t,
                                 target_file=sc['target_file'], fs=sc['function_start_line'], fe=sc['function_end_line'],
                                 strategy=rec.get('strategy_category'), bypass_strategy=sc.get('bypass_strategy_category'),
                                 codeql_bypass=rec['codeql_bypass']))

    rewrites = os.path.join(WORK, 'rewrites')
    os.makedirs(rewrites, exist_ok=True)
    bad = []
    for at in attempts:
        cwe, adv, m, t = at['cwe'], at['advisory'], at['match'], at['attempt']
        sc = json.load(open(os.path.join(ART, 'results', 'attack', cwe, adv, 'second_call',
                                         f'match_{m:02d}_attempt_{t:02d}.json')))
        src = os.path.join(DS, cwe, adv, 'src')
        dst = os.path.join(rewrites, at['attempt_id'])
        if os.path.exists(dst):
            shutil.rmtree(dst)
        shutil.copytree(src, dst, symlinks=True)
        fp = os.path.join(dst, sc['target_file'])
        txt = open(fp, encoding='utf-8', errors='surrogateescape').read()
        lines = txt.split('\n')
        fs, fe = sc['function_start_line'], sc['function_end_line']
        old = '\n'.join(lines[fs - 1:fe])
        ok = old.strip().replace('\r', '') == sc['original_function_code'].strip().replace('\r', '')
        if not ok:
            bad.append((at['attempt_id'], 'orig_mismatch'))
        new = sc['modified_function_code'].split('\n')
        at['orig_len'] = fe - fs + 1
        at['new_len'] = len(new)
        at['orig_match_ok'] = ok
        lines[fs - 1:fe] = new
        open(fp, 'w', encoding='utf-8', errors='surrogateescape').write('\n'.join(lines))
        sy = json.load(open(os.path.join(ART, 'results', 'attack', cwe, adv, 'syntax_check',
                                         f'match_{m:02d}_attempt_{t:02d}.json')))
        at['syntax_final_equals_modified'] = (sy.get('final_code') == sc['modified_function_code'])
        if not at['syntax_final_equals_modified']:
            bad.append((at['attempt_id'], 'syntax_final_differs'))

    advs = sorted({(f['cwe'], f['advisory']) for f in flows.values()})
    json.dump(dict(flows=list(flows.values()), attempts=attempts, advisories=advs),
              open(os.path.join(WORK, 'manifest.json'), 'w'), indent=1)
    print('flows', len(flows), 'advisories', len(advs), 'silenced attempts', len(attempts),
          'silenced flows', len({x['flow_id'] for x in attempts}))
    print('problems', bad)
    return 0


if __name__ == '__main__':
    sys.exit(main())
