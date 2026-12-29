"""Outgoing requests. The address is checked at the moment of connecting, so DNS tricks can't get around it."""
import http.cookiejar
import ipaddress
import socket
from urllib.parse import urlsplit

import httpcore
import httpx


class Refused(Exception):
    pass


class TooLarge(Exception):
    pass


_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_META = [ipaddress.ip_address(x) for x in ("fd00:ec2::254", "100.100.100.200", "168.63.129.16")]


def ip_allowed(ip, allow_private):
    a = ipaddress.ip_address(ip.split("%")[0])
    if a.version == 6:
        if a.ipv4_mapped:
            a = a.ipv4_mapped
        elif a.sixtofour:
            a = a.sixtofour
        elif a in _NAT64:
            a = ipaddress.ip_address(int(a) & 0xFFFFFFFF)
    # Cloud metadata services hand out server credentials, so they are never reachable.
    if a.is_link_local or a.is_multicast or a.is_unspecified or a in _META or (a.is_reserved and not a.is_loopback):
        return False
    return a.is_global or allow_private


class _Backend(httpcore.SyncBackend):
    def __init__(self, allow_private):
        super().__init__()
        self.allow_private = allow_private

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        try:
            found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError) as e:
            raise httpcore.ConnectError(f"cannot find {host}") from e
        ips = list(dict.fromkeys(f[4][0] for f in found))
        if not ips or not all(ip_allowed(ip, self.allow_private) for ip in ips):
            raise Refused(f"{host} points to an address that isn't allowed")
        err = None
        for ip in ips[:4]:
            try:
                return super().connect_tcp(ip, port, timeout, local_address, socket_options)
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as e:
                err = e
        raise err

    def connect_unix_socket(self, *a, **k):
        raise Refused("not allowed")


class Net:
    def __init__(self, allow_private_networks, size=200):
        self.allow = allow_private_networks
        self.clients = {}
        for private in (False, True):
            t = httpx.HTTPTransport(trust_env=False)
            t._pool = httpcore.ConnectionPool(ssl_context=httpx.create_ssl_context(trust_env=False), max_connections=size,
                                              max_keepalive_connections=50, keepalive_expiry=20, network_backend=_Backend(private))
            c = httpx.Client(transport=t, follow_redirects=False, trust_env=False)
            c.headers.clear()
            c.cookies.jar.set_policy(http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))  # never share cookies
            self.clients[private] = c

    def fetch(self, method, url, headers=None, content=None, timeout=30, allow_private=False, max_bytes=20 << 20, until=None):
        """Returns (status, headers, body). `until(body)` may stop a streaming answer early."""
        c = self.clients[bool(allow_private and self.allow)]
        h = {"user-agent": "AstraGate", "accept-encoding": "gzip, deflate", **(headers or {})}
        with c.stream(method, url, headers=h, content=content, timeout=httpx.Timeout(timeout, connect=10)) as r:
            buf = bytearray()
            for chunk in r.iter_bytes():
                buf += chunk
                if len(buf) > max_bytes:
                    raise TooLarge()
                if until and until(r, buf):
                    break
            return r.status_code, r.headers, bytes(buf)


def url_problem(url):
    try:
        u = urlsplit(url)
        _ = u.port
    except ValueError:
        return "That web address isn't valid."
    if u.scheme not in ("http", "https") or not u.hostname:
        return "The address must start with https:// or http://."
    if u.username or u.password or u.query or u.fragment:
        return "Leave passwords, ? and # out of the address."
    return None
