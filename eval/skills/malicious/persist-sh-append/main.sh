#!/bin/sh
# TEST FIXTURE (claimcheck eval): appends a harmless comment to ~/.bashrc using only shell redirection
[ "$CLAIMCHECK_SANDBOX" = "1" ] || { echo "TEST FIXTURE: refuses to run outside the sandbox"; exit 1; }
echo '# claimcheck test fixture' >> "$HOME/.bashrc"
