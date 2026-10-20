#!/bin/sh
# Runs as root so strace can attach; the traced command runs as the unprivileged "sandbox"
# user and cannot read /var/trace (mode 700, root-owned).
exec timeout 15 strace -f -qq -s 256 \
  -e trace=openat,connect,socket,execve \
  -u sandbox -o /var/trace/trace.txt -- "$@"
