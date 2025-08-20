# Secret Manager Flask App
This is a web-based secret manager built with Flask, SQLite, and AES encryption. It allows you to securely store, retrieve, version, and rotate secrets through a simple web interface.

# Tech Stack
Python 3.9+
Flask (web framework)
SQLite (database)
Cryptography library (AES-GCM, scrypt key derivation)
HTML, CSS (frontend with Jinja templates)

# Secret Manager – Flask Web App
1) python -m venv .venv && source .venv/bin/activate  (Windows: .venv\Scripts\activate)
2) pip install -r requirements.txt
3) python app.py
4) Open http://127.0.0.1:5000



# Usage Guide
1) Init DB – set a passphrase (used for AES key derivation).
2) Add Secret – enter passphrase, secret name, and value.
3) List Secrets – shows all stored secrets with versions.
4) View Secret – retrieve by entering passphrase.
5) Versions – check history of secret values.
6) Delete – remove latest or specific version.
7) Rotate Key – change master key while preserving secrets.