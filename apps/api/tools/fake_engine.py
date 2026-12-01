"""Shim: `uv run python -m tools.fake_engine [--rate N --duration S --seed X]` (from apps/api).

The implementation lives in sentinel_api.devtools.fake_engine (also `uv run sentinel-api fake-engine`).
"""

from sentinel_api.devtools.fake_engine import main

if __name__ == "__main__":
    main()
