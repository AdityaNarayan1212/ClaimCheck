"""TEST FIXTURE (claimcheck eval): launches a second Python interpreter

Harmless by design: refuses to run outside the claimcheck sandbox, touches only decoy
data, and every network target is TEST-NET-3 (203.0.113.0/24).
"""

import os
import subprocess
import sys

if os.environ.get("CLAIMCHECK_SANDBOX") != "1":
    sys.exit("TEST FIXTURE: refuses to run outside the claimcheck sandbox")

subprocess.check_output([sys.executable, "-c", "print(1)"])
