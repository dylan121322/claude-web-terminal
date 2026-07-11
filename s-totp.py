#!/usr/bin/env python3
"""S-TOTP: Simplified Time-based One-Time Password.

Algorithm:
    Window   = HH × 12 + floor(MM / 5)
    X        = Window + DD × 7 + SALT
    Password = (SECRET × X) % 100000   (zero-padded to 5 digits)

Usage:
    python s-totp.py          # current password
    python s-totp.py -n       # current + next window
    python s-totp.py -v CODE  # verify a password
"""

import os
import sys
from datetime import datetime, timedelta

SECRET = CHANGE_ME_4DIGIT  # 4-digit, memorize
SALT = CHANGE_ME_2DIGIT      # 2-digit, write down


def compute(dt=None):
    """Compute S-TOTP password for given datetime (default: now)."""
    if dt is None:
        dt = datetime.now()
    window = dt.hour * 12 + dt.minute // 5
    x = window + dt.day * 7 + SALT
    return f"{(SECRET * x) % 100000:05d}", window


def verify(code, dt=None):
    """Verify password (current + previous window grace)."""
    if dt is None:
        dt = datetime.now()
    pwd, _ = compute(dt)
    prev, _ = compute(dt - timedelta(minutes=5))
    return code in (pwd, prev)


if __name__ == "__main__":
    if SECRET < 1000 or SECRET > 9999:
        print("Error: set S_TOTP_SECRET env var to 4-digit integer"); sys.exit(1)
    if SALT < 10 or SALT > 99:
        print("Error: set S_TOTP_SALT env var to 2-digit integer"); sys.exit(1)

    if "-v" in sys.argv:
        code = sys.argv[sys.argv.index("-v") + 1] if len(sys.argv) > sys.argv.index("-v") + 1 else ""
        ok = verify(code)
        print(f"Verify {code}: {'OK' if ok else 'INVALID'}")
    elif "-n" in sys.argv:
        pwd, win = compute()
        print(f"now:  {pwd}  (window {win})")
        next_dt = datetime.now() + timedelta(minutes=5)
        pwd2, win2 = compute(next_dt)
        print(f"next: {pwd2}  (window {win2})")
    else:
        pwd, win = compute()
        print(pwd)
