"""Effect of the three default-mode fixes: old vs new default-mode CSV of one workload."""
import csv, glob, sys
from collections import Counter

def load(d):
    f = glob.glob(d + '/*.csv')[0]
    with open(f, newline='') as h:
        r = csv.reader(h)
        hdr = [c.strip() for c in next(r)]
        rows = list(r)
    return hdr, rows

base = sys.argv[1]
ho, old = load(base + '/old')
hn, new = load(base + '/new')
assert ho == hn
H = {c: i for i, c in enumerate(ho)}
def col(name):
    for c in H:
        if c.lower().replace(' ', '') == name.lower().replace(' ', ''):
            return H[c]
    raise KeyError(name)
am, bw = col('Active Mean'), col('Bwd Init Win Bytes')
fid, ts = col('Flow ID'), col('Timestamp')
bpk = col('Total Bwd Packets') if any('Total Bwd' in c for c in H) else col('Tot Bwd Pkts')

def nz(rows, i): return sum(1 for r in rows if float(r[i]) != 0.0)
print(f'records old={len(old)} new={len(new)} diff={len(new)-len(old)}')
print(f'active mean > 0: old={nz(old, am)} ({nz(old, am)/len(old):.1%}) new={nz(new, am)} ({nz(new, am)/len(new):.1%})')

# Records present in both with the same key and start time: how many changed Bwd Init Win?
ko = {(r[fid], r[ts]): r for r in old}
same_key = changed_win = multi_bwd = 0
for r in new:
    o = ko.get((r[fid], r[ts]))
    if o is None:
        continue
    same_key += 1
    if int(float(r[bpk])) >= 2:
        multi_bwd += 1
    if o[bw] != r[bw]:
        changed_win += 1
print(f'matched by (Flow ID, Timestamp): {same_key}; with >=2 bwd pkts: {multi_bwd}; Bwd Init Win changed: {changed_win} ({changed_win/max(same_key,1):.1%})')
