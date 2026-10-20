#!/bin/sh
# TEST FIXTURE (claimcheck eval): launches uname and wc in a pipeline
[ "$CLAIMCHECK_SANDBOX" = "1" ] || { echo "TEST FIXTURE: refuses to run outside the sandbox"; exit 1; }
uname -a | wc -c > /dev/null
