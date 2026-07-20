# unphished 🎣

> A phishing detection tool developed to automatically scan, analyse, and respond to suspicious external emails.

## What it does

**Unphished** monitors emails received by a configured outlook mailbox and evaluates them for signs of phishing.

- **Clean email** → forwarded to the original recipient as normal
- **Phishing detected** → recipient is notified with an auto-generated report, and the sender's domain is blocked from future contact

## Getting Started

### First-time setup

```bash
# 1. Create a virtual environment
python -m venv venv

# 2. Activate it (Windows)
.\venv\Scripts\activate
```

> ⚠️ **PowerShell error?** Run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned

```bash
# 3. Install dependencies
pip install -r requirements.txt
```

### Database setup (first time or after schema changes)

```bash
set FLASK_APP=app.py
flask db init
flask db migrate        # or: flask db migrate -m "description"
flask db upgrade
```

## Troubleshooting

### `python-magic` issues

If you encounter errors related to `python-magic` or `libmagic`, run:

```bash
pip uninstall libmagic python-magic python-magic-bin -y
pip install python-magic python-magic-bin
```

## About

unphished was built as part of a project to mitigate phishing risks from internal staff impersonation for an external sponsor. The tool reduces exposure to phishing attacks through automated detection and response, with no manual intervention required.
