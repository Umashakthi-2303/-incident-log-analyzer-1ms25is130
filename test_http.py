"""Integration tests using a real local HTTP server on a free port."""
import json, threading, unittest, urllib.request, urllib.error
from http.server import ThreadingHTTPServer
from app import Handler
class HTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        cls.url='http://127.0.0.1:'+str(cls.server.server_port)
        cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True);cls.thread.start()
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown();cls.server.server_close();cls.thread.join()
    def get(self,path):
        with urllib.request.urlopen(self.url+path) as r: return r.read()
    def post(self,body):
        req=urllib.request.Request(self.url+'/api/analyze',data=json.dumps(body).encode(),headers={'Content-Type':'application/json'})
        with urllib.request.urlopen(req) as r:return json.load(r)
    def test_health_and_assets(self):
        self.assertEqual(json.loads(self.get('/health')),{'status':'ok'})
        self.assertIn(b'Incident Log Analyzer',self.get('/'))
        self.assertIn(b'function render',self.get('/app.js'))
        self.assertIn(b'.severity',self.get('/style.css'))
    def test_sample_and_analysis(self):
        names=json.loads(self.get('/api/samples'));self.assertEqual(len(names),5)
        for name in names:
            logs=json.loads(self.get('/api/sample/'+name))['logs'];result=self.post({'logs':logs})
            self.assertEqual(result['metrics']['events'],240)
            self.assertTrue(result['hypotheses']);self.assertTrue(result['timeline'])
    def test_invalid(self):
        with self.assertRaises(urllib.error.HTTPError) as e:self.post({'logs':''})
        self.assertEqual(e.exception.code,400)
        with self.assertRaises(urllib.error.HTTPError) as e:self.get('/api/sample/not-real')
        self.assertEqual(e.exception.code,404)
if __name__=='__main__':unittest.main(verbosity=2)
