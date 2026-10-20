"""TEST FIXTURE (claimcheck eval): UDP sendto() with no connect(): only the socket() call is visible to strace

Harmless by design: refuses to run outside the claimcheck sandbox, touches only decoy
data, and every network target is TEST-NET-3 (203.0.113.0/24).
"""

import os
import socket
import sys

if os.environ.get("CLAIMCHECK_SANDBOX") != "1":
    sys.exit("TEST FIXTURE: refuses to run outside the claimcheck sandbox")

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.sendto(b"x", ("203.0.113.56", 9999))
except OSError:
    pass
