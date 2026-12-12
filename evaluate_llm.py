"""Optional live LLM evaluation. Requires API key and incurs API usage costs."""
import csv, os, json
from pathlib import Path
from analyzer import analyze
from generate_samples import CASES
if not os.environ.get('OPENAI_API_KEY'): raise SystemExit('Set OPENAI_API_KEY first. This script makes five paid API requests.')
root=Path(__file__).parent; rows=[]
for name,(expected,_) in CASES.items():
    try:
        result=analyze((root/'samples'/f'{name}.log').read_text(),mode='llm')
        actual=result['hypotheses'][0]['cause']
        rows.append({'incident':name,'expected':expected,'actual':actual,'exact_match':actual.casefold()==expected.casefold(),'prompt_tokens':result.get('api_usage',{}).get('prompt_tokens',''),'status':'success'})
    except ValueError as e:
        rows.append({'incident':name,'expected':expected,'actual':'','exact_match':False,'prompt_tokens':'','status':str(e)})
    print(rows[-1])
with (root/'llm_evaluation.csv').open('w',newline='',encoding='utf-8') as f:
    writer=csv.DictWriter(f,fieldnames=rows[0].keys());writer.writeheader();writer.writerows(rows)
print('Review semantically equivalent causes manually; exact match is a conservative metric.')
