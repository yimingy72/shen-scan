"""Explicit source-management launcher; same kernel UDS gate, no inventory prerequisite."""
from app.proxy_inventory_admin import main

if __name__ == "__main__":
    main(require_inventory=False)
