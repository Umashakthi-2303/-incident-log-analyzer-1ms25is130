# Incident Log Analyzer for On-Call Engineers

A Python + HTML/CSS/JavaScript classroom prototype. It groups repetitive application/server logs into compact evidence, then generates a timeline, ranked hypotheses and diagnostic steps. No third-party dependencies are needed for offline mode. The actual LLM integration is optional to run, but is required to demonstrate the full assignment's AI deliverable.

## 1. Run on Windows (VS Code)
1. Install Python 3.10 or newer from https://www.python.org/downloads/ (select Add Python to PATH), and VS Code from https://code.visualstudio.com/.
2. Extract the ZIP. In VS Code use File > Open Folder and select `incident-log-analyzer` (the folder containing `app.py`).
3. Open Terminal > New Terminal and execute `python --version` (or `py --version` if needed).
4. Run `python app.py` (or `py app.py`). Keep the terminal running.
5. Open Chrome/Edge and visit http://127.0.0.1:8000. Do not open index.html directly; the browser needs the Python API.
6. Select database pool from the sample list, choose Offline rules and click Analyze incident. Expand a timeline item. Export JSON if needed. Repeat for other samples or upload a .log/.txt file.
7. Stop the server with Ctrl+C. If port 8000 is busy, run `$env:PORT="8001"` in PowerShell, start again and open http://127.0.0.1:8001.

## 2. Files and responsibilities
- `app.py` — local HTTP server, static frontend and JSON API, 1 MB log cap.
- `analyzer.py` — redact common secrets; parse timestamps/severity/tracebacks; normalize changing identifiers and durations; aggregate unique patterns; retain top N by severity then count; offline rules and OpenAI request/response validation.
- `static/index.html`, `style.css`, `app.js` — user interface, upload, paste, dropdown, collapsible severity-coded timeline, ranking, evidence and JSON export.
- `generate_samples.py`, `samples/` — five reproducible planted synthetic incidents.
- `evaluate.py`, `evaluation.csv` — offline quantitative evaluation.
- `test_analyzer.py`, `test_http.py`, `test_results.txt` — unit and HTTP tests and actual results.
- `evaluate_llm.py` — optional live AI evaluation using five billable calls.
- `render.yaml`, `Dockerfile`, `requirements.txt` — deployment config.

## 3. Preprocessing algorithm
For each non-empty line, redact common credential patterns, IP addresses and emails. Extract timestamp and severity. Attach traceback continuation lines to their preceding event. Normalize request IDs, durations, UUIDs, nginx worker IDs and line numbers. Group by severity, normalized message and final exception signature. Count events and capture the first/last timestamp of each pattern. Rank by severity (critical > error > warning > info) then frequency. Keep top N, retain representative traceback lines and include omitted-pattern count. Serialize compact JSON. This is deterministic pattern clustering, not ML clustering. Complexity is roughly O(L + U log U), where L is input size and U is number of distinct patterns. Limits: timestamp sorting assumes comparable timestamp formats/timezones; normalization can merge meaningful differences; unsupported formats can be UNKNOWN; top N can omit a useful low-severity signal; redaction is best-effort only. Never paste confidential logs.

## 4. Enable actual AI (local only)
Create a project API key at https://platform.openai.com/api-keys and enable API billing if needed (ChatGPT subscription does not include API credits). Do not paste the key into source code or share it. In the same PowerShell terminal where you start the server:

```powershell
$env:OPENAI_API_KEY="YOUR_ACTUAL_API_KEY"
$env:OPENAI_MODEL="gpt-6.1-terra"
python app.py
```

On macOS/Linux, use `export OPENAI_API_KEY='YOUR_ACTUAL_API_KEY'` and `export OPENAI_MODEL='gpt-6.1-terra'`. The model is configurable according to your account access. Choose OpenAI LLM in the interface. This sends only the condensed summary (not the complete raw logs) plus the system prompt to the OpenAI API. The prompt requires JSON hypotheses, heuristic confidence, evidence pattern IDs, explanation, next steps and timeline highlights. The backend validates IDs, timestamps and schema and independently builds the factual timeline. If the API is inaccessible, select offline mode; it is rule-based, NOT an LLM. Public hosting disables AI calls to prevent unauthenticated visitors from spending your API credits. Run `python evaluate_llm.py` to evaluate the live model separately; five billable calls. Manually review semantic matches as well as exact matches.

## 5. Reproduce evaluation
Run these commands from the project folder (a second terminal is fine):

```text
python generate_samples.py
python evaluate.py
python -m unittest discover -v
```

Actual offline results: 1,476 raw lines, 1,200 parsed events, 25 distinct patterns (five each), 1,175 duplicate events grouped; 22,588 estimated raw tokens versus 2,269 estimated summary tokens (89.95% weighted reduction). Top-ranked root cause matched 5 of 5 planted incidents. 15 unit/HTTP tests passed. The token metric counts regex word/punctuation units, not the model's exact billable tokens; fixed prompt overhead is excluded. The live API reports actual prompt usage when available. This small synthetic test is not evidence of production accuracy or MTTR reduction. The API response was mocked in tests; no real LLM call was made. Browser automation was blocked by the environment; HTTP endpoints and JavaScript syntax were checked, but manually verify frontend interactions on your computer.

## 6. Public deployment (Render)
1. Create a GitHub repository and upload the project files (do not upload API keys, .env or confidential logs).
2. Sign in at https://render.com/ and create a Web Service connected to the repository.
3. Select Python runtime. Build command: `pip install -r requirements.txt`. Start command: `python app.py`.
4. Environment variable: `HOST=0.0.0.0`. Render sets `PORT`; health check path `/health`. Select a plan suitable for your class demo.
5. Deploy, open the resulting `onrender.com` URL, and test offline sample logs. The supplied `render.yaml` is an alternative Blueprint configuration.
6. Save your actual URL and screenshots of the deployed service for submission. Public deployment has NOT been performed here; it needs your account. This Python standard-library server is a demo, not a production-hardened service. Public AI mode is disabled; demonstrate the real LLM locally.

Optional Docker local demo: `docker build -t incident-log-analyzer .` then `docker run --rm -p 8000:8000 incident-log-analyzer` (offline mode).

## 7. Demo and viva
Start server; choose database pool; explain raw logs, preprocessing table, grouping and estimated token reduction. Expand timeline; show evidence IDs, ranking, and next steps. Repeat using Python traceback. If an API key is configured, repeat in AI mode and show returned structured analysis. Explain that the root cause is a hypothesis and engineers must verify with metrics. Show evaluation.csv and test_results.txt. Be clear about live API and deployment status.

Resume statement (accurate): Designed and evaluated a log-compression and incident-triage prototype that reduced estimated log-payload tokens by 89.95% and ranked the planted root cause first in 5/5 synthetic incidents using offline rules; integrated optional LLM-based structured analysis.

References: https://developers.openai.com/api/docs/models/gpt-6.1-terra ; https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create ; https://render.com/docs/web-services .
