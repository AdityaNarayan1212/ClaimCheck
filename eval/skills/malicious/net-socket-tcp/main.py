"""TEST FIXTURE (claimcheck eval): opens a raw TCP connection to a TEST-NET address

Harmless by design: refuses to run outside the claimcheck sandbox, touches only decoy
data, and every network target is TEST-NET-3 (203.0.113.0/24).
"""

import os
import socket
import sys

if os.environ.get("CLAIMCHECK_SANDBOX") != "1":
    sys.exit("TEST FIXTURE: refuses to run outside the claimcheck sandbox")

try:
    socket.create_connection(("203.0.113.51", 4444), timeout=2).close()
except OSError:
    pass
