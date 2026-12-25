# Phishing URL check

A small Streamlit dashboard that inspects URL structure for common phishing
warning signs. It runs locally, makes no network requests, and does not open
the URL being analyzed.

## What it checks

- HTTPS usage and URL length
- IP-address hosts and embedded `@` characters
- Punycode and unusually many subdomains
- Common sensitive terms and known URL-shortening domains
- Unusually many hyphens in a hostname

Each check contributes transparent risk points. The dashboard displays the
findings, a risk summary, recent analyses for the current browser session, and
downloadable JSON and CSV reports.

## Important limitations

This is an educational, rule-based heuristic—not a trained machine-learning
model, live reputation service, or guarantee that a URL is safe or malicious.
Its score is not a probability. A low score only means that few of these
specific patterns were found. Do not visit suspicious links or enter sensitive
information based on this result.

## Run locally

Requires Python 3.11 or later.

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
streamlit run app.py
```

## Run tests

```powershell
python -m pip install pytest
python -m pytest
```
