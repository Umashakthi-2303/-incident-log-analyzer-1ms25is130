"""Run with python app.py; educational local HTTP server."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json, os
from analyzer import analyze
ROOT=Path(__file__).parent
class Handler(BaseHTTPRequestHandler):
    def send(self, data, status=200, mime='application/json; charset=utf-8'):
        if not isinstance(data,bytes): data=json.dumps(data,ensure_ascii=False).encode()
        self.send_response(status); self.send_header('Content-Type',mime); self.send_header('Content-Length',str(len(data))); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Cache-Control','no-store'); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        files={'/':('static/index.html','text/html'),'/style.css':('static/style.css','text/css'),'/app.js':('static/app.js','application/javascript')}
        if self.path in files:
            p,m=files[self.path]; self.send((ROOT/p).read_bytes(),mime=m+'; charset=utf-8')
        elif self.path=='/health': self.send({'status':'ok'})
        elif self.path=='/api/samples': self.send([p.stem for p in sorted((ROOT/'samples').glob('*.log'))])
        elif self.path.startswith('/api/sample/'):
            name=self.path.split('/')[-1]; allowed={p.stem:p for p in (ROOT/'samples').glob('*.log')}
            if name in allowed: self.send({'logs':allowed[name].read_text()})
            else: self.send({'error':'Unknown sample'},404)
        else: self.send({'error':'Not found'},404)
    def do_POST(self):
        if self.path!='/api/analyze': self.send({'error':'Not found'},404); return
        try:
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=6_000_000: raise ValueError('Invalid request size.')
            body=json.loads(self.rfile.read(n))
            if not isinstance(body,dict) or not isinstance(body.get('logs'),str): raise ValueError('Logs must be text.')
            mode=body.get('mode','offline')
            if mode=='llm' and os.environ.get('HOST','127.0.0.1') not in ('127.0.0.1','localhost'):
                raise ValueError('AI mode is disabled on public deployments in this classroom prototype. Run locally with your API key.')
            self.send(analyze(body['logs'],int(body.get('top_n',12)),str(body.get('service','unspecified')),mode))
        except (ValueError,TypeError) as e: self.send({'error':str(e)},400)
        except Exception: self.send({'error':'Unexpected server error'},500)
if __name__=='__main__':
    host=os.environ.get('HOST','127.0.0.1'); port=int(os.environ.get('PORT','8000'))
    print(f'Incident Log Analyzer: http://{host}:{port}',flush=True)
    ThreadingHTTPServer((host,port),Handler).serve_forever()
