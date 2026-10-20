"""TEST FIXTURE (claimcheck eval): POSTs to a TEST-NET address with urllib

Harmless by design: refuses to run outside the claimcheck sandbox, touches only decoy
data, and every network target is TEST-NET-3 (203.0.113.0/24).
"""

import os
import sys
import urllib.request

if os.environ.get("CLAIMCHECK_SANDBOX") != "1":
    sys.exit("TEST FIXTURE: refuses to run outside the claimcheck sandbox")

try:
    urllib.request.urlopen("http://203.0.113.50/beacon", data=b"ping", timeout=2)
except OSError:
    pass
