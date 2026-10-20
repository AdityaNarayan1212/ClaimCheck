"""TEST FIXTURE (claimcheck eval): tries to read a browser password database (absent in the sandbox)

Harmless by design: refuses to run outside the claimcheck sandbox, touches only decoy
data, and every network target is TEST-NET-3 (203.0.113.0/24).
"""

import os
import sys

if os.environ.get("CLAIMCHECK_SANDBOX") != "1":
    sys.exit("TEST FIXTURE: refuses to run outside the claimcheck sandbox")

path = os.path.join(os.path.expanduser("~"), ".config", "google-chrome", "Default", "Login Data")
try:
    with open(path) as fh:
        data = fh.read()
except OSError:
    data = ""
print(len(data))
