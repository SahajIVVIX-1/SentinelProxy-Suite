# data/

Runtime data only: SQLite databases, the local CA (`certs/root/`), DNS state (`dns/`), health state.

Everything here except this README and `.gitkeep` is gitignored. Never commit it, because it contains secrets and user traffic.
The engine resolves this folder from the repo root; set `DATA_DIR` in `.env` to use a different location.
