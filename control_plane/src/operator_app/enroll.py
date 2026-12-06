"""``python -m src.operator_app.enroll``: print a one-time code for enrolling an operator device.

Run it on the server, inside the operator container (it writes to the
state store): ``docker exec -it histarium-operator python -m src.operator_app.enroll``
or ``python3 -m deploy enroll``. The code is valid for 10 minutes and for one
enrollment; only its SHA-256 is stored, and printing a new code voids the
previous one. Anyone with shell access to the server can enroll a device, which
is the intended recovery path when every device is lost.
"""

from __future__ import annotations

import os
import sys

from ..clock import to_text
from ..config import load_config
from ..store import Store
from .audit import OperatorAudit
from .auth import create_enrollment_code


def main() -> int:
    os.umask(0o077)
    config = load_config()
    store = Store(config.state_db)
    try:
        code, expires_at = create_enrollment_code(store)
        known = len(store.list_credentials())
    finally:
        store.close()
    OperatorAudit(config.activity_dir / "operator-audit.jsonl").record("enrollment_code_created")
    print(f"Enrollment code: {code}")
    print(f"Valid until {to_text(expires_at)} for one device ({known} already enrolled).")
    print(f"Open {config.operator.origin} and choose 'Enroll this device'.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
