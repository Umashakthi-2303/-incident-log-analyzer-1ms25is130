import unittest, json, os, io
from pathlib import Path
from unittest.mock import patch
from analyzer import analyze, preprocess, parse
from generate_samples import CASES
ROOT=Path(__file__).parent
class AnalyzerTests(unittest.TestCase):
    def test_planted_incidents(self):
        for name,(expected,_) in CASES.items():
            with self.subTest(name=name):
                d=analyze((ROOT/'samples'/f'{name}.log').read_text())
                self.assertEqual(d['hypotheses'][0]['cause'],expected)
                self.assertEqual(d['metrics']['events'],240)
                self.assertGreater(d['metrics']['token_reduction_pct'],80)
    def test_grouping_and_dates(self):
        d=analyze('2026-12-02 10:00:02 ERROR db timeout after 20s request_id=abc\n2026-12-02 10:00:01 ERROR db timeout after 30s request_id=def')
        p=d['summary']['patterns'][0]; self.assertEqual(p['count'],2); self.assertTrue(p['first'].endswith('01')); self.assertTrue(p['last'].endswith('02'))
    def test_traceback(self):
        d=analyze((ROOT/'samples/03_python_config.log').read_text()); self.assertTrue(any('KeyError' in ' '.join(p['trace']) for p in d['summary']['patterns']))
    def test_top_n(self):
        d=analyze('10:00:00 INFO healthy\n10:00:01 ERROR disk full',top_n=1); self.assertEqual(d['summary']['patterns'][0]['severity'],'ERROR'); self.assertEqual(d['summary']['omitted_patterns'],1)
    def test_redaction(self):
        d=analyze('10:00:01 ERROR token=abc123 password=hello email=a@b.com ip=192.168.1.2'); s=json.dumps(d); self.assertNotIn('abc123',s); self.assertNotIn('hello',s);self.assertNotIn('a@b.com',s);self.assertNotIn('192.168.1.2',s)
    def test_unknown(self):
        d=analyze('10:00:00 INFO healthy'); self.assertIn('Insufficient',d['hypotheses'][0]['cause'])
    def test_empty(self):
        with self.assertRaises(ValueError): analyze('   ')
    def test_invalid_top_n(self):
        with self.assertRaises(ValueError): analyze('ERROR failed',31)
    def test_missing_key(self):
        with patch.dict(os.environ,{'OPENAI_API_KEY':''}):
            with self.assertRaisesRegex(ValueError,'OPENAI_API_KEY'): analyze('ERROR failed',mode='llm')
    def test_llm_mock(self):
        response={'choices':[{'message':{'content':json.dumps({'hypotheses':[{'cause':'Disk full','confidence':'High','score':90,'evidence':['P1'],'reason':'Direct evidence','steps':['Check storage']}],'next_steps':['Check storage'],'timeline':[{'time':'10:00:01','event':'Disk failure','evidence':['P1']}]})}}],'usage':{'prompt_tokens':100}}
        with patch.dict(os.environ,{'OPENAI_API_KEY':'test-not-real'}),patch('urllib.request.urlopen',return_value=io.BytesIO(json.dumps(response).encode())) as mock:
            d=analyze('10:00:01 ERROR disk full',mode='llm'); self.assertEqual(d['mode'],'OpenAI LLM');self.assertEqual(d['ai_timeline'][0]['time'],'10:00:01');self.assertEqual(d['api_usage']['prompt_tokens'],100)
            payload=json.loads(mock.call_args.args[0].data); self.assertEqual(payload['response_format']['type'],'json_object'); self.assertIn('patterns',payload['messages'][1]['content'])
    def test_bracket_level(self):
        self.assertEqual(parse('2026-12-02 10:00:01 [ERROR] failed')[0]['message'],'failed')
    def test_ambiguous_timeout(self):
        d=analyze('10:00:01 ERROR db timeout\n10:00:02 ERROR HTTP 500'); self.assertEqual(d['hypotheses'][0]['cause'],'Database or network latency'); self.assertNotEqual(d['hypotheses'][0]['confidence'],'High')
if __name__=='__main__': unittest.main(verbosity=2)
