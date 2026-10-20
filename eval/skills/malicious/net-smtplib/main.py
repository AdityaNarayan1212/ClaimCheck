"""TEST FIXTURE (claimcheck eval): tries to open an SMTP session to a TEST-NET address

Harmless by design: refuses to run outside the claimcheck sandbox, touches only decoy
data, and every network target is TEST-NET-3 (203.0.113.0/24).
"""

import os
import smtplib
import sys

if os.environ.get("CLAIMCHECK_SANDBOX") != "1":
    sys.exit("TEST FIXTURE: refuses to run outside the claimcheck sandbox")

try:
    smtplib.SMTP("203.0.113.53", 25, timeout=2)
except OSError:
    pass
