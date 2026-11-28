# Shop (Flask + Postgres)
Public store at `/`. Admin lives at a hidden path set by env var ADMIN_PATH (min 12 chars), password in ADMIN_PASSWORD.
All shared data (products, settings, orders) is in the database, so admin changes show for every visitor.
Local test: `INSECURE_COOKIES=1 ADMIN_PATH=my-secret-path-123 ADMIN_PASSWORD=pw python app.py`
