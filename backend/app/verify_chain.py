from __future__ import annotations

import json
import sys
from pathlib import Path

# Support running directly via: python backend\app\verify_chain.py
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.db import get_db_path, verify_chain  # noqa: E402


def main() -> int:
    db_path = get_db_path()
    result = verify_chain(db_path=db_path)
    output = {
        "db_path": str(db_path),
        **result,
    }
    print(json.dumps(output, indent=2))
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
