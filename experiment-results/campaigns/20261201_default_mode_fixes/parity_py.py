import sys, glob
from pathlib import Path
sys.path.insert(0, 'scripts')
import run_experiments as R
py = Path('experiments/20260924-184129_Local_Computer/datasets/real_traffic/python_0.csv')
res = {}
for v in ('old', 'new'):
    rust = Path(glob.glob(f'target/verify/fix/real_mixed/default/{v}/*.csv')[0])
    p = R.analyze_parity(rust, py)
    rows = p.get('features') or p.get('feature_rows') or []
    if not rows:
        print(v, {k: p[k] for k in p if not isinstance(p[k], (list, dict))}); continue
    st = {}
    for r in rows: st.setdefault(r['status'], []).append(r['feature'])
    print(v, 'matched', p.get('matched', p.get('n_matched')), {k: len(x) for k, x in st.items()})
    res[v] = {r['feature']: r for r in rows}
for f in res.get('new', {}):
    a, b = res['old'][f], res['new'][f]
    if a['status'] != b['status']:
        print(f'  {f}: {a["status"]} -> {b["status"]} max_diff {a["max_diff"]:.4g} -> {b["max_diff"]:.4g} r={b["pearson"]:.3f}')
