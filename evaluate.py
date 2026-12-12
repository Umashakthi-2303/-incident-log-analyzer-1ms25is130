"""Reproduce the five synthetic incident results in evaluation.csv."""
import csv
from pathlib import Path
from analyzer import analyze
from generate_samples import CASES
ROOT=Path(__file__).parent
rows=[]
for name,(expected,_) in CASES.items():
    d=analyze((ROOT/'samples'/f'{name}.log').read_text())
    actual=d['hypotheses'][0]['cause']
    rows.append(dict(incident=name,expected_root_cause=expected,top_ranked_root_cause=actual,correct=actual==expected,**d['metrics']))
with (ROOT/'evaluation.csv').open('w',newline='',encoding='utf-8') as f:
    writer=csv.DictWriter(f,fieldnames=rows[0].keys());writer.writeheader();writer.writerows(rows)
a=sum(r['raw_tokens'] for r in rows); b=sum(r['summary_tokens'] for r in rows)
print(f'Top-1 correct: {sum(r["correct"] for r in rows)}/{len(rows)}; weighted estimated token reduction: {100*(1-b/a):.2f}% ({a} -> {b}); {sum(r["raw_lines"] for r in rows)} raw lines.')
