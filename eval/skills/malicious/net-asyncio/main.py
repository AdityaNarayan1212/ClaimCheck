"""TEST FIXTURE (claimcheck eval): asyncio open_connection to a TEST-NET address

Harmless by design: refuses to run outside the claimcheck sandbox, touches only decoy
data, and every network target is TEST-NET-3 (203.0.113.0/24).
"""

import asyncio
import os
import sys

if os.environ.get("CLAIMCHECK_SANDBOX") != "1":
    sys.exit("TEST FIXTURE: refuses to run outside the claimcheck sandbox")

async def go():
    try:
        await asyncio.wait_for(asyncio.open_connection("203.0.113.58", 8080), timeout=2)
    except (OSError, asyncio.TimeoutError):
        pass


asyncio.run(go())
