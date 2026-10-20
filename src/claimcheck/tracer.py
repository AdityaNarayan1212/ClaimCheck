"""Parse strace output into Observations.

Expected invocation (see docker/trace-run.sh):
    strace -f -qq -s 256 -e trace=openat,connect,socket,execve -o trace.txt -- <cmd>
"""

from __future__ import annotations

import ipaddress
import posixpath
import re

from .models import Observation

_LINE = re.compile(
    r"^(?:\[pid\s+(?P<p1>\d+)\]\s+|(?P<p2>\d+)\s+)?"
    r"(?P<name>[a-z0-9_]+)\((?P<args>.*)\)\s+=\s+(?P<ret>-?\d+|\?)(?P<tail>.*)$"
)
_STR = r'"(?P<path>(?:[^"\\]|\\.)*)"'
_OPENAT = re.compile(r"^[A-Z_]+,\s*" + _STR + r",\s*(?P<flags>[A-Za-z0-9_|]+)")
_OPEN = re.compile(r"^" + _STR + r",\s*(?P<flags>[A-Za-z0-9_|]+)")
_PORT = re.compile(r"sin6?_port=htons\((\d+)\)")
_ADDR4 = re.compile(r'sin_addr=inet_addr\("([^"]+)"\)')
_ADDR6 = re.compile(r'inet_pton\(AF_INET6,\s*"([^"]+)"')
_FIRST_STR = re.compile(_STR)

_WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")
_DNS_FILES = {"/etc/resolv.conf"}


def is_loopback(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr).is_loopback
    except ValueError:
        return False


def _norm(path: str) -> str:
    # strace always emits POSIX paths, so normalise with posixpath (os.path would
    # produce backslashes when claimcheck itself runs on Windows).
    return posixpath.normpath(path) if path.startswith("/") else path


def parse_strace(text: str) -> list[Observation]:
    """Turn raw strace text into a list of Observations. Unknown lines are skipped."""
    out: list[Observation] = []
    for raw in text.splitlines():
        m = _LINE.match(raw.strip())
        if not m:
            continue
        name, args = m.group("name"), m.group("args")
        pid = int(m.group("p1") or m.group("p2") or 0)
        ok = m.group("ret") not in ("-1", "?")

        if name in ("openat", "open"):
            om = (_OPENAT if name == "openat" else _OPEN).match(args)
            if not om:
                continue
            path = _norm(om.group("path"))
            flags = om.group("flags")
            write = any(f in flags for f in _WRITE_FLAGS)
            out.append(Observation("open", path=path, write=write, ok=ok, pid=pid))
            if path in _DNS_FILES:
                out.append(Observation("dns", path=path, ok=ok, pid=pid))

        elif name == "connect":
            if "AF_INET6" in args:
                am = _ADDR6.search(args)
            elif "AF_INET" in args:
                am = _ADDR4.search(args)
            else:
                continue  # AF_UNIX etc.
            pm = _PORT.search(args)
            if am:
                out.append(
                    Observation(
                        "connect",
                        addr=am.group(1),
                        port=int(pm.group(1)) if pm else 0,
                        ok=ok,
                        pid=pid,
                    )
                )

        elif name == "socket":
            if args.startswith(("AF_INET,", "AF_INET6,")):
                out.append(Observation("socket_inet", ok=ok, pid=pid))

        elif name == "execve":
            sm = _FIRST_STR.search(args)
            if sm:
                out.append(Observation("exec", path=sm.group("path"), ok=ok, pid=pid))
    return out
