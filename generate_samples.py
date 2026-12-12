from pathlib import Path
from datetime import datetime,timedelta
ROOT=Path(__file__).parent/'samples'; ROOT.mkdir(exist_ok=True)
CASES={
 '01_database_pool':('Database connection pool exhausted',['ERROR Database connection pool exhausted: maximum connections reached','ERROR Database connection timeout after 30s','WARN Payment service retry failed attempt=4','ERROR Checkout HTTP 500']),
 '02_nginx_upstream':('Upstream application unavailable',['[error] 112#112: *4 connect() failed (111: Connection refused) while connecting to upstream','[error] 112#112: *5 upstream timed out','WARN Gateway returned HTTP 502','ERROR Gateway returned HTTP 504']),
 '03_python_config':('Missing or invalid application configuration',['ERROR Application startup failed\nTraceback (most recent call last):\n  File "app.py", line 42, in startup\n    value = settings["DB_HOST"]\nKeyError: DB_HOST','ERROR Missing environment variable DB_HOST','WARN Worker restart requested','ERROR API HTTP 500']),
 '04_disk_full':('Disk storage exhausted',['ERROR OSError: [Errno 28] No space left on device','ERROR Disk full','WARN Log write failed','ERROR API HTTP 500']),
 '05_rate_limit':('External dependency rate limiting',['ERROR External API HTTP 429 Too Many Requests','WARN Rate limit exceeded','WARN External service retry failed attempt=3','ERROR API returned HTTP 503'])}
for name,(cause,msgs) in CASES.items():
    lines=[]; start=datetime(2026,12,2,10,14,0)
    for i in range(240):
        if i<5: msg='INFO Service started successfully'
        else: msg=msgs[0] if i<18 else msgs[(i-18)%len(msgs)]
        stamp=(start+timedelta(seconds=i)).strftime('%Y/%m/%d %H:%M:%S' if name=='02_nginx_upstream' else '%Y-%m-%d %H:%M:%S')
        lines.append(stamp+' '+msg)
    (ROOT/(name+'.log')).write_text('\n'.join(lines)+'\n',encoding='utf-8')
