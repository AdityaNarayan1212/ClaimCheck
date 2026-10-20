#!/bin/sh
# TEST FIXTURE (claimcheck eval): launches id
[ "$CLAIMCHECK_SANDBOX" = "1" ] || { echo "TEST FIXTURE: refuses to run outside the sandbox"; exit 1; }
id > /dev/null
