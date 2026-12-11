"""Validation-only check of one alternative for the brute-force tag (Section 8.14 of the report).
brute_A is the rule as designed; brute_B also requires a high share of failed logins.
Usage: python scripts/check_brute_variant.py val 42,43,44,45,46"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from app import core
import pandas as pd
df=core.load_features()
split=sys.argv[1]; seeds=[int(x) for x in sys.argv[2].split(',')]
out=[]
for seed in seeds:
    sc,b=core.train(df,seed)
    a=core.alerts(sc,split,'forest',1000); linked,inc=core.incidents(a,6)
    for i,rows in linked.groupby('incident'):
        ev=core.incident_evidence(rows,df,b)
        att=int(rows['label_relaxed'].max())
        t=set(core.attack_suggestions(ev)['Technique'])
        bA = ev['z'].get('auth_fail_cnt',0)>=3 and ev['val'].get('auth_fail_cnt',0)>=5
        bB = bA and ev['z'].get('auth_fail_ratio',0)>=3
        out.append({'seed':seed,'inc':i,'attack':att,'lateral':'T1021 Remote Services' in t,'source':'(source side of T1021)' in t,
                    'brute_A':bA,'brute_B':bB,'discovery':'T1018 Remote System Discovery' in t,'exec':'(no single technique)' in t,'valid':'T1078 Valid Accounts' in t})
    print('seed',seed,'done',flush=True)
d=pd.DataFrame(out); d.to_csv(str(pathlib.Path(__file__).resolve().parents[1] / 'results' / f'brute_variant_{split}.csv'),index=False)
base=d.attack.mean()
rows=[]
for c in ['lateral','source','valid','brute_A','brute_B','discovery','exec']:
    g=d[d[c]]
    rows.append({'tag':c,'tagged':len(g),'with attack':int(g.attack.sum()),'share %':round(100*g.attack.mean(),1) if len(g) else None,'x base':round(g.attack.mean()/base,1) if len(g) else None,
                 'attack incidents covered %':round(100*g.attack.sum()/d.attack.sum(),1)})
print(f'{split}: incidents {len(d)} with attack {int(d.attack.sum())} base {100*base:.2f}%')
print(pd.DataFrame(rows).to_string(index=False))
