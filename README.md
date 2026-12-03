# SentinelAI

![SentinelAI dashboard](docs/dashboard.png)


A security scanning platform that analyzes GitHub repositories for exposed secrets, insecure code patterns and vulnerable dependencies, then scores the risk and explains how to fix each finding.

SentinelAI is an **orchestration layer**: it integrates existing open-source scanners into one pipeline with a unified finding format, deduplication, risk scoring and remediation guidance. It does not claim to be a new vulnerability detector.

## Features

- **Three scanners in one pipeline:** Gitleaks (secrets), Semgrep (insecure code, with custom rules) and OSV (vulnerable dependencies)
- **Unified `Finding` model** so every tool's output looks the same
- **Safe repository cloning:** GitHub URLs only, shallow clone, 60-second timeout, 50 MB size limit, scanned code is never executed
- **Risk scoring** from 0 to 100 where the score and label always agree with the worst finding
- **Remediation guidance** for every finding: what it means, how it can be abused, how to fix it
- **Scan history** stored in SQLite
- **React dashboard** with severity filters and a finding detail panel
- **Benchmark** with 7 planted vulnerabilities across the three scanners
- **36 automated tests**

## Tech stack

Python, FastAPI, SQLAlchemy, SQLite, React, TypeScript, Vite, Semgrep, Gitleaks, OSV API, pytest.

## Architecture

```
React dashboard  ->  FastAPI  ->  scan pipeline  ->  Gitleaks / Semgrep / OSV
                        |
                     SQLite
```

## Run it locally

Requirements: Python 3.11+, Node.js 20+, Git, Gitleaks, and Semgrep (installed in its own environment).

```bash
# Backend
cd backend
python -m venv .venv
.venv\Scripts\activate
pip install fastapi "uvicorn[standard]" sqlalchemy pydantic pytest httpx
uvicorn app.main:app --reload

# Frontend (second terminal)
cd frontend
npm install
npm run dev
```

Open http://localhost:5173 and paste a GitHub repository URL.

Run the tests: `cd backend` then `python -m pytest`
Run the benchmark: `python -m benchmark.run_benchmark`

## Benchmark

Validated against a small project with 7 planted flaws (5 insecure code patterns, 1 exposed token, 1 vulnerable dependency): all 7 detected, 0 missed, 0 extra. The benchmark and the rules were written by the same author, so this shows the pipeline is wired correctly, not that it catches every real-world flaw.

## Known limitations

- Custom Semgrep rules currently cover Python only
- OSV checks `requirements.txt` and `package-lock.json` only
- Gitleaks can report false positives (for example, example keys in documentation)
- Remediation guidance is rule-based, not AI-generated

## Roadmap

- JavaScript and PHP rules
- Downloadable PDF report
- Optional local LLM explainer behind the same interface