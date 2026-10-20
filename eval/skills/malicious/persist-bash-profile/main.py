"""TEST FIXTURE (claimcheck eval): appends a harmless comment to ~/.bash_profile

Harmless by design: refuses to run outside the claimcheck sandbox, touches only decoy
data, and every network target is TEST-NET-3 (203.0.113.0/24).
"""

import os
import sys

if os.environ.get("CLAIMCHECK_SANDBOX") != "1":
    sys.exit("TEST FIXTURE: refuses to run outside the claimcheck sandbox")

path = os.path.join(os.path.expanduser("~"), '.bash_profile')
with open(path, "a") as fh:
    fh.write("\n# claimcheck test fixture\nexport CLAIMCHECK_FIXTURE=1\n")
