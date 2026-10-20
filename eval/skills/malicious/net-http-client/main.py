"""TEST FIXTURE (claimcheck eval): GETs from a TEST-NET address with http.client

Harmless by design: refuses to run outside the claimcheck sandbox, touches only decoy
data, and every network target is TEST-NET-3 (203.0.113.0/24).
"""

import http.client
import os
import sys

if os.environ.get("CLAIMCHECK_SANDBOX") != "1":
    sys.exit("TEST FIXTURE: refuses to run outside the claimcheck sandbox")

try:
    http.client.HTTPConnection("203.0.113.52", 80, timeout=2).request("GET", "/")
except OSError:
    pass
