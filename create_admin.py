"""CLI untuk membuat atau mempromosikan akun admin META.PORTAL.

Penggunaan:
  python create_admin.py <username> <email> <password>
Contoh:
  python create_admin.py zai admin@metaportal.local Admin123!
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

from web_models import UserStore

BASE = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", BASE))
USERS_FILE = DATA_DIR / "users.json"


def main() -> int:
    if len(sys.argv) != 4:
        print("Penggunaan: python create_admin.py <username> <email> <password>")
        return 1
    username, email, password = sys.argv[1], sys.argv[2], sys.argv[3]
    store = UserStore(USERS_FILE)
    ok, msg = store.create_or_promote_admin(username, email, password)
    print(msg)
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
