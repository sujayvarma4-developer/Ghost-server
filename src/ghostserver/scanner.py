"""Finds live servers and what they run, using ordinary TCP connections.

It connects, reads the greeting and hangs up. It never logs in, never tries a
password and never sends an exploit.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re

PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 80: "HTTP", 443: "HTTPS", 445: "SMB", 3306: "MySQL",
         3389: "Remote Desktop", 5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP"}
MAX_ADDRESSES = 256
MAX_BANNER = 300
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_HEAD = b"HEAD / HTTP/1.0\r\n\r\n"
_PROBE = {80: _HEAD, 443: _HEAD, 8080: _HEAD, 6379: b"PING\r\n"}
_SILENT = {445, 3306, 3389, 5432}  # an open port is all we need to know


def allowed_addresses(cidr: str) -> list[str]:
    """Addresses in a range, refusing public or very large ranges."""
    network = ipaddress.ip_network(cidr, strict=False)
    if not network.is_private:
        raise ValueError(f"{cidr} is not a private network. GhostServer only scans private addresses.")
    if network.num_addresses > MAX_ADDRESSES:
        raise ValueError(f"{cidr} is too big. The limit is {MAX_ADDRESSES} addresses per scan.")
    return [str(ip) for ip in network.hosts()]


async def _check(ip: str, port: int, offset: int, timeout: float, limit: asyncio.Semaphore):
    data = b""
    async with limit:
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port + offset), timeout)
        except ConnectionRefusedError:
            return False  # a clear "closed": no need to ask again
        except OSError:
            return None  # no answer in time: could be closed, or we were too busy
        try:
            if port in _PROBE:
                writer.write(_PROBE[port])
            if port not in _SILENT:
                data = await asyncio.wait_for(reader.read(1024), timeout)
        except OSError:
            pass  # open, but it said nothing
        finally:
            writer.close()
    text = data.decode("utf-8", "replace")
    if _PROBE.get(port) == _HEAD:
        found = re.search(r"^server:[ \t]*(.*)$", text, re.I | re.M)
        text = found.group(1) if found else ""
    return ip, {"port": port, "name": PORTS[port], "banner": _CONTROL.sub(" ", text).strip()[:MAX_BANNER]}


def scan(addresses: list[str], offset: int = 0, timeout: float = 0.6,
         known: frozenset[tuple[str, int]] = frozenset()) -> dict[str, list[dict]]:
    """Return {ip: [open services]} for every address that answers.

    A busy computer can miss an answer, and a missed answer looks just like a
    closed port. So every silent port is tried twice, and ports in `known`
    (open last time) get two more patient tries before we believe they closed.
    """
    jobs = [(ip, port) for ip in addresses for port in PORTS]
    hits: dict[tuple[str, int], dict] = {}
    refused: set[tuple[str, int]] = set()

    async def look(todo, seconds, at_once):
        limit = asyncio.Semaphore(at_once)
        results = await asyncio.gather(*(_check(*job, offset, seconds, limit) for job in todo))
        for job, hit in zip(todo, results):
            if hit is False:
                refused.add(job)
            elif hit:
                hits[hit[0], hit[1]["port"]] = hit[1]

    async def look_carefully():
        await look(jobs, timeout, 200)
        await look([j for j in jobs if j not in hits and j not in refused], timeout, 100)
        for _ in range(2):
            missing = [j for j in jobs if j in known and j not in hits and j not in refused]
            if missing:
                await look(missing, 3, 20)

    asyncio.run(look_carefully())
    found: dict[str, list[dict]] = {}
    for job in jobs:
        if job in hits:
            found.setdefault(job[0], []).append(hits[job])
    return found
