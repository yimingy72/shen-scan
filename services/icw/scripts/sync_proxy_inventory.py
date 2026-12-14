"""Repository entry point; the installed image uses python -m app.proxy_inventory_cli."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.proxy_inventory_cli import main

if __name__ == "__main__":
    raise SystemExit(main())
