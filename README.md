# Local
python app.py  ->  http://127.0.0.1:8000   (Python 3.8+, no pip installs)

# Netlify
1. Deploy backend (python app.py) to a Python host with a persistent disk, or swap sqlite for Postgres.
   Env: COOKIE_SECURE=1 BEHIND_PROXY=1 BIND=0.0.0.0 PEPPER=<random 64 hex> ALLOWED_ORIGINS=https://yoursite.netlify.app
2. Put the backend URL in netlify.toml, deploy the repo.
