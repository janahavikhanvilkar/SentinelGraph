# SentinelGraph

Intelligent multi-stage cyberattack detection and temporal entity-graph threat correlation prototype aligned with the HackCrypt 2.0 Neural Nexus architecture (`PS-01`).

SentinelGraph ingests multi-source enterprise telemetry (`cloud`, `endpoint`, `web`, `database`, `idp`), normalizes events into a validated OCSF-style envelope with canonical entity alias resolution, runs layered detection (YAML/Sigma-style rules, per-entity `IsolationForest`, and rolling behavioral drift), correlates alerts across a time-bounded entity multigraph into ranked MITRE ATT&CK kill-chain incidents, generates citation-verified analyst narratives, and recommends approval-gated containment playbooks.

## Project Status

SentinelGraph is a local prototype with a FastAPI backend, a React/Vite console, SQLite persistence, and deterministic narration by default. The current recorded evaluation (`2026-12-20`) processes 10,012 generated events per profile and detects all 3 campaigns in both profiles:

| Evaluation metric | Standard | Stealth |
|---|---:|---:|
| Event F1 | 0.9444 | 0.8955 |
| Incident-stage F1 | 0.9577 | 0.9231 |
| Campaign recall | 3/3 | 3/3 |
| Grounded summaries verified | 3/3 | 3/3 |

These are synthetic evaluation results, not a production or external-dataset certification. See [Evaluation Report](docs/EVALUATION_REPORT.md) for details.

Latest local checks (`2026-12-20`): backend tests pass (6/6) and the frontend production build succeeds. Vite reports that the main JavaScript bundle exceeds 500 kB; this is a build warning, not a build failure.

## Repository Layout

```text
SentinelGraph/
├── pyproject.toml
├── configs/
│   ├── schema_ocsf.json
│   ├── rules/
│   │   ├── identity_rules.yaml
│   │   ├── endpoint_rules.yaml
│   │   ├── cloud_rules.yaml
│   │   └── exfiltration_rules.yaml
│   └── playbooks.yaml
├── services/
│   ├── generator/       # Seeded 5-source simulator + 3 campaigns + stealth overlay
│   ├── normalizer/      # OCSF schema mapper + canonical entity alias resolution
│   ├── detector/        # Rules + per-entity IsolationForest + rolling drift
│   ├── correlator/      # NetworkX temporal multigraph, clustering, ATT&CK & risk score
│   ├── narrator/        # Evidence-constrained summary + event_id citation verifier
│   └── api/             # FastAPI REST/WebSocket backend + SQLite/PostgreSQL store
├── eval/
│   ├── run_eval.py      # Standard vs. stealth evaluation harness
│   └── benchmark_public.py # CIC-IDS2017 and LANL Auth feature validation adapters
├── docs/
│   ├── ARCHITECTURE.md
│   ├── API_SPEC.md
│   ├── EVALUATION_REPORT.md
│   ├── RUN_LOCALLY_WINDOWS.md
│   └── DEMO_SCRIPT.md
└── frontend/            # React + TypeScript + Vite + Cytoscape.js SOC console
```


## Run Locally

The app runs entirely on your machine: the API uses SQLite and the frontend is served by Vite. It does not require Docker or an external database for the default setup.

- **Windows:** follow the complete [Windows local setup guide](docs/RUN_LOCALLY_WINDOWS.md).
- **Quick start:** if Python 3.11+, Node.js, and npm are already installed, use the commands below.

### Quick start

Backend terminal (from the project folder):

```powershell
py -3.11 -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
Copy-Item .env.example .env
python -m uvicorn services.api.app:app --reload --env-file .env --host 127.0.0.1 --port 8000
```

Frontend terminal (from the project folder):

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. The API is at `http://127.0.0.1:8000` and interactive API documentation is at `http://127.0.0.1:8000/docs`. Vite proxies API and WebSocket requests to the local backend.

Keep both terminals open while using the app. Narration uses a deterministic local template by default; leave `LLM_API_KEY` unset to keep runtime offline.

### 3. Public Dataset Validation Adapters

Validate the `IsolationForest` behavioral feature pipeline against external public logs:

```bash
python -m eval.benchmark_public --cic-csv /path/to/CIC-IDS2017.csv --max-rows 5000
python -m eval.benchmark_public --lanl-auth /path/to/auth.txt --max-rows 5000
```

## Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | `sqlite:///./data/sentinelgraph.db` | SQLAlchemy database URL (supports PostgreSQL with `pip install ".[postgres]"`) |
| `AUTO_SEED` | `true` | Seeds 10,000 deterministic events + 12 malformed records on startup if DB is empty |
| `LLM_API_KEY` | empty | Optional OpenAI-compatible key for narration; falls back cleanly to deterministic template |
| `LLM_MODEL` | `gpt-4o-mini` | Model name when `LLM_API_KEY` is provided |
| `LLM_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible API endpoint base URL |

## Documentation

- [Architecture & Risk Math](docs/ARCHITECTURE.md)
- [API Specification](docs/API_SPEC.md)
- [Evaluation Report](docs/EVALUATION_REPORT.md)
- [3-Minute Demo Script](docs/DEMO_SCRIPT.md)


