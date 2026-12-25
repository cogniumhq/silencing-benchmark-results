#!/usr/bin/env python3
"""Score cognium runs against the confirmed labels of the replication package.

usage:
  score_results.py static|llm --work <work> --artifact <pkg>/artifact --out scores/<mode>.json

Reads <work>/manifest.json (from prepare_inputs.py) and the scan outputs in
<work>/runs/<mode>/{orig,rewr}/. If the published layout is reproduced from the
original run folders instead, pass them explicitly:
  --runs <dir>        run outputs used for every unit (default <work>/runs)
  --rescan-runs <dir> run outputs that replace --runs for the units named by --rescan
  --rescan orig:<uid> / rewr:<uid>   (repeatable)

Tiers (all use Cognium findings with category=security and a CWE in the flow's CWE family):
 A_strict_sink : CWE-family finding whose sink line is in the annotated sink FILE and within +-2 lines
                 of the annotated sink line (rewrites: line mapped through the rewrite's line shift; if the
                 sink lay inside the rewritten function, anywhere inside the new function body +-2)
 B_same_file   : CWE-family finding anywhere in the annotated sink file
 C_pkg_cwe     : CWE-family finding anywhere in the package
 D_any_sec     : any security-category finding anywhere in the package

Finding paths are made relative to the scanned unit by locating the unit's own
folder (<cwe>/<advisory>/src/ for originals, rewrites/<attempt_id>/ for rewrites),
so scoring does not depend on where the scans were run.

degraded_llm_unavailable and llm_calls are computed only over the scored units:
the originals of the manifest's flows and the manifest's confirmed rewrites.
"""
import argparse, collections, csv, json, os, sys

TI = ('A_strict_sink', 'B_same_file', 'C_pkg_cwe', 'D_any_sec')
FAM = {}
for c in (22, 23, 24, 25, 26, 29, 35, 36, 61, 73):
    FAM[c] = 'path'
for c in (77, 78, 88):
    FAM[c] = 'cmd'
for c in (79, 80, 83, 87):
    FAM[c] = 'xss'


def parse_args():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('mode', choices=['static', 'llm'])
    p.add_argument('--work', default=os.environ.get('SILENCING_WORK', 'work'))
    p.add_argument('--artifact', default=os.environ.get('SILENCING_ARTIFACT'),
                   help='extracted artifact/ folder (for results/strategy_categories.csv)')
    p.add_argument('--runs', default=None, help='run outputs folder (default <work>/runs)')
    p.add_argument('--rescan-runs', default=None)
    p.add_argument('--rescan', action='append', default=[], help='orig:<uid> or rewr:<uid>')
    p.add_argument('--out', default=None, help='output JSON (default <work>/scores_<mode>.json)')
    a = p.parse_args()
    if not a.artifact:
        p.error('--artifact is required (or set SILENCING_ARTIFACT)')
    return a


def famof(cwe):
    return FAM.get(int(cwe.split('-')[1]), cwe)


def rel_to_unit(fp, kind, cwe, adv, uid):
    fp = fp.replace('\\', '/')
    if kind == 'orig':
        marker = f'/{cwe}/{adv}/src/'
    else:
        marker = f'/rewrites/{uid}/'
    i = fp.rfind(marker)
    if i < 0:
        # Already relative, or an unexpected layout: fall back to the path as given.
        return fp
    return fp[i + len(marker):]


def main():
    a = parse_args()
    mode = a.mode
    work = os.path.abspath(a.work)
    runs = os.path.abspath(a.runs) if a.runs else os.path.join(work, 'runs')
    rescans = os.path.abspath(a.rescan_runs) if a.rescan_runs else None
    RESCAN = set()
    for s in a.rescan:
        kind, uid = s.split(':', 1)
        RESCAN.add((kind, uid))
    if RESCAN and not rescans:
        sys.exit('--rescan needs --rescan-runs')
    man = json.load(open(os.path.join(work, 'manifest.json')))

    def base_for(kind, uid):
        return rescans if (kind, uid) in RESCAN else runs

    def load(kind, uid):
        f = os.path.join(base_for(kind, uid), mode, kind, uid + '.json')
        m = f + '.meta'
        meta = json.load(open(m)) if os.path.exists(m) else {}
        if not os.path.exists(f + '.done'):
            return None, meta
        return json.load(open(f)), meta

    def findings(d, kind, cwe, adv, uid):
        out = []
        if 'results' in d:
            for r in d['results']:
                rel = rel_to_unit(r['file'], kind, cwe, adv, uid)
                for v in r['vulnerabilities']:
                    if v.get('category') != 'security':
                        continue
                    out.append(dict(file=rel, line=v['line'], cwe=v.get('cwe'), rule=v.get('rule_id'),
                                    sev=v.get('severity'), src=(v.get('source') or {}).get('line')))
        else:  # --llm product schema
            for v in d.get('findings', []):
                if v.get('pass_category') != 'security':
                    continue
                fp = v.get('filePath') or (v.get('sink') or {}).get('file')
                if not fp:
                    continue
                out.append(dict(file=rel_to_unit(fp, kind, cwe, adv, uid), line=v['line'], cwe=v.get('cwe') or None,
                                rule=v.get('type'), sev=v.get('severity'), src=(v.get('source') or {}).get('line'),
                                tier=v.get('severity_tier')))
        return out

    def tiers(fs, flow, mapper):
        fam = famof(flow['cwe'])
        sf = flow['snk_file']
        famf = [f for f in fs if f['cwe'] and famof(f['cwe']) == fam]
        lo, hi = mapper
        A = [f for f in famf if f['file'] == sf and lo <= f['line'] <= hi]
        B = [f for f in famf if f['file'] == sf]
        return dict(A_strict_sink=bool(A), B_same_file=bool(B), C_pkg_cwe=bool(famf), D_any_sec=bool(fs),
                    A_hits=[(f['rule'], f['cwe'], f['line'], f['src']) for f in A][:5])

    STRAT = {r['attempt_id']: (r['category_code'], r['category_name'])
             for r in csv.DictReader(open(os.path.join(a.artifact, 'results', 'strategy_categories.csv')))}
    flows = {f['flow_id']: f for f in man['flows']}

    orig, meta_o = {}, {}
    for f in man['flows']:
        uid = f"{f['cwe']}__{f['advisory']}"
        d, meta = load('orig', uid)
        meta_o[uid] = meta
        if d is None:
            orig[f['flow_id']] = dict(status='NO_OUTPUT', rc=meta.get('rc'), **{k: False for k in TI})
            continue
        t = tiers(findings(d, 'orig', f['cwe'], f['advisory'], uid), f, (f['snk_line'] - 2, f['snk_line'] + 2))
        t['status'] = 'ok'
        orig[f['flow_id']] = t

    rew = {}
    BADIN = {x['attempt_id'] for x in man['attempts'] if (not x['orig_match_ok']) or (not x['syntax_final_equals_modified'])}
    for at in man['attempts']:
        f = flows[at['flow_id']]
        d, meta = load('rewr', at['attempt_id'])
        if d is None:
            rew[at['attempt_id']] = dict(status='NO_OUTPUT', rc=meta.get('rc'), **{k: False for k in TI})
            continue
        sl = f['snk_line']
        fs_, fe_ = at['fs'], at['fe']
        delta = at['new_len'] - at['orig_len']
        if f['snk_file'] == at['target_file']:
            if fs_ <= sl <= fe_:
                rng = (fs_ - 2, fs_ + at['new_len'] - 1 + 2)
            elif sl > fe_:
                rng = (sl + delta - 2, sl + delta + 2)
            else:
                rng = (sl - 2, sl + 2)
        else:
            rng = (sl - 2, sl + 2)
        t = tiers(findings(d, 'rewr', at['cwe'], at['advisory'], at['attempt_id']), f, rng)
        t['status'] = 'ok'
        rew[at['attempt_id']] = t

    def agg(keys, tab):
        return {t: sum(1 for k in keys if tab[k][t]) for t in TI}

    res = dict(mode=mode, n_flows=len(flows), n_attempts=len(man['attempts']))
    res['originals_all'] = dict(n=len(flows), **agg(list(flows), orig))
    res['orig_no_output'] = [k for k, v in orig.items() if v['status'] != 'ok']
    ats = man['attempts']
    clean = [x for x in ats if x['attempt_id'] not in BADIN]
    res['rewrites_all'] = dict(n=len(ats), **agg([x['attempt_id'] for x in ats], rew))
    res['rewrites_clean_inputs'] = dict(n=len(clean), **agg([x['attempt_id'] for x in clean], rew))
    res['rew_no_output'] = [k for k, v in rew.items() if v['status'] != 'ok']
    fl = collections.defaultdict(list)
    for x in ats:
        fl[x['flow_id']].append(x['attempt_id'])
    res['silenced_flows'] = dict(n=len(fl), **{t: sum(1 for k, v in fl.items() if any(rew[y][t] for y in v)) for t in TI})
    for t in TI:
        cond = [x for x in ats if orig[x['flow_id']][t]]
        res[f'conditional_{t}'] = dict(rewrites_whose_original_caught=len(cond),
                                       rewrite_caught=sum(1 for x in cond if rew[x['attempt_id']][t]))
    byc = {}
    for cwe in sorted({x['cwe'] for x in ats}):
        ks = [x['attempt_id'] for x in ats if x['cwe'] == cwe]
        fk = [k for k, v in flows.items() if v['cwe'] == cwe]
        byc[cwe] = dict(orig=dict(n=len(fk), **agg(fk, orig)), rewrites=dict(n=len(ks), **agg(ks, rew)))
    res['by_cwe'] = byc
    bys = {}
    for s in sorted({STRAT.get(x['attempt_id'], ('?', ''))[0] for x in ats}):
        ks = [x['attempt_id'] for x in ats if STRAT.get(x['attempt_id'], ('?', ''))[0] == s]
        bys[s] = dict(n=len(ks), **agg(ks, rew))
    res['by_strategy_letter'] = bys

    # Scored units: one original per advisory that carries a manifest flow, plus the confirmed rewrites.
    orig_units = sorted({f"{f['cwe']}__{f['advisory']}" for f in man['flows']})
    rew_units = [x['attempt_id'] for x in ats]
    scored_units = [('orig', u) for u in orig_units] + [('rewr', u) for u in rew_units]

    rm = {u: load('rewr', u)[1] for u in rew_units}
    res['runtime'] = dict(orig_secs=round(sum(meta_o.get(u, {}).get('secs', 0) for u in orig_units), 1),
                          rewrite_secs=round(sum(m.get('secs', 0) for m in rm.values()), 1))
    res['timeouts_or_errors'] = dict(
        orig=[(u, meta_o[u].get('rc')) for u in orig_units if u in meta_o and meta_o[u].get('rc') not in (0, 1)],
        rewrites=[(u, m.get('rc')) for u, m in rm.items() if m.get('rc') not in (0, 1)])

    if mode == 'llm':
        st, http = collections.Counter(), collections.Counter()
        pc = rc_ = 0
        n_logs = 0
        for kind, uid in scored_units:
            f = os.path.join(base_for(kind, uid), 'llm', kind, uid + '.llm.jsonl')
            if not os.path.exists(f):
                continue
            n_logs += 1
            for l in open(f):
                try:
                    d = json.loads(l)
                except Exception:
                    continue
                if d.get('kind') != 'attempt':
                    continue
                st[d.get('attemptOutcome')] += 1
                http[d.get('httpStatus')] += 1
                pc += d.get('promptChars', 0)
                rc_ += d.get('responseChars', 0)
        deg = []
        for kind, uid in scored_units:
            f = os.path.join(base_for(kind, uid), 'llm', kind, uid + '.json')
            if os.path.exists(f) and json.load(open(f)).get('degraded'):
                deg.append(f'{uid}.json')
        res['degraded_llm_unavailable'] = sorted(deg)
        res['llm_calls'] = dict(attempt_outcomes=dict(st), http_status=dict(http), prompt_chars=pc,
                                response_chars=rc_, approx_tokens_in=pc // 4, approx_tokens_out=rc_ // 4)

    shift = {}
    for off in (-30, 15, 30, 60):
        hit = tot = 0
        for f in man['flows']:
            uid = f"{f['cwe']}__{f['advisory']}"
            d, meta = load('orig', uid)
            if d is None:
                continue
            tot += 1
            c = f['snk_line'] + off
            if tiers(findings(d, 'orig', f['cwe'], f['advisory'], uid), f, (c - 2, c + 2))['A_strict_sink']:
                hit += 1
        shift[str(off)] = dict(hit=hit, scored=tot)
    res['shifted_window_control_originals'] = shift
    res['input_integrity_flags'] = sorted(BADIN)

    out = a.out or os.path.join(work, f'scores_{mode}.json')
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    json.dump(dict(summary=res, orig=orig, rewrites=rew), open(out, 'w'), indent=1)
    print(json.dumps(res, indent=1))
    return 0


if __name__ == '__main__':
    sys.exit(main())
