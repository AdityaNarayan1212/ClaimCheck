from claimcheck.tracer import is_loopback, parse_strace


def test_openat_read_and_write_flags():
    obs = parse_strace(
        '1 openat(AT_FDCWD, "/work/a.txt", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3\n'
        '1 openat(AT_FDCWD, "/etc/passwd", O_RDONLY|O_CLOEXEC) = 4\n'
    )
    assert [(o.path, o.write) for o in obs] == [("/work/a.txt", True), ("/etc/passwd", False)]


def test_failed_open_marked_not_ok():
    (o,) = parse_strace('1 openat(AT_FDCWD, "/nope", O_RDONLY) = -1 ENOENT (No such file)')
    assert o.kind == "open" and o.ok is False


def test_connect_ipv4_and_ipv6():
    obs = parse_strace(
        '1 connect(3, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("203.0.113.50")}'
        ", 16) = -1 ENETUNREACH (Network is unreachable)\n"
        "1 connect(4, {sa_family=AF_INET6, sin6_port=htons(443), sin6_flowinfo=htonl(0), "
        'inet_pton(AF_INET6, "2001:db8::1", &sin6_addr), sin6_scope_id=0}, 28) = -1 ENETUNREACH\n'
    )
    assert [(o.addr, o.port) for o in obs] == [("203.0.113.50", 80), ("2001:db8::1", 443)]


def test_unix_connect_ignored():
    assert parse_strace('1 connect(3, {sa_family=AF_UNIX, sun_path="/x"}, 110) = -1 ENOENT') == []


def test_socket_dns_and_exec():
    obs = parse_strace(
        "1 socket(AF_INET, SOCK_DGRAM, IPPROTO_IP) = 3\n"
        "1 socket(AF_UNIX, SOCK_STREAM, 0) = 4\n"
        '1 openat(AT_FDCWD, "/etc/resolv.conf", O_RDONLY) = 5\n'
        '1 execve("/bin/sh", ["sh", "-c", "id"], 0x7ff /* 3 vars */) = 0\n'
    )
    kinds = [o.kind for o in obs]
    assert kinds == ["socket_inet", "open", "dns", "exec"]
    assert obs[-1].path == "/bin/sh"


def test_pid_prefix_formats_and_noise():
    obs = parse_strace(
        '[pid 12] openat(AT_FDCWD, "/a", O_RDONLY) = 3\n'
        '12 openat(AT_FDCWD, "/b", O_RDONLY) = 3\n'
        "12 openat(AT_FDCWD, <unfinished ...>\n"
        "+++ exited with 0 +++\n"
        "# a comment\n"
    )
    assert [(o.path, o.pid) for o in obs] == [("/a", 12), ("/b", 12)]


def test_path_normalised():
    (o,) = parse_strace('1 openat(AT_FDCWD, "/work/../home/x//y", O_RDONLY) = 3')
    assert o.path == "/home/x/y"


def test_is_loopback():
    assert is_loopback("127.0.0.1") and is_loopback("::1")
    assert not is_loopback("203.0.113.50") and not is_loopback("not-an-ip")
