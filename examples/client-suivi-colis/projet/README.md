# suivi-colis

API de suivi de colis (Python, Flask, SQLite).

| Route | Rôle |
|---|---|
| `GET /sante` | l'application est-elle vivante ? |
| `GET /colis/<reference>` | état d'un colis |

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q
.venv/bin/python -m flask --app suivi.app:creer_app run
```
