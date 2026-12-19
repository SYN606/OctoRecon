"""
Local IPInfo NDJSON CIDR Database Engine
Parses newline-delimited JSON (NDJSON) IP geolocation datasets line-by-line
using aiofiles and indexes CIDRs for fast longest-prefix IPv4/IPv6 lookup.
"""

import asyncio
from bisect import bisect_right
import ipaddress
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import weakref

import aiofiles

from config import BASE_DIR, IPINFO_DB_PATH
from core.data_loader import DATA_DIR

# Entry tuple: (start_int, end_int, prefixlen, record_dict)
_CIDREntry = Tuple[int, int, int, Dict[str, Any]]


class IPInfoCIDRIndex:
    def __init__(self, v4_entries: List[_CIDREntry], v6_entries: List[_CIDREntry]):
        self.v4_entries = sorted(v4_entries, key=lambda x: (x[0], -x[2]))
        self.v4_starts = [e[0] for e in self.v4_entries]
        self.v6_entries = sorted(v6_entries, key=lambda x: (x[0], -x[2]))
        self.v6_starts = [e[0] for e in self.v6_entries]

    @property
    def total_records(self) -> int:
        return len(self.v4_entries) + len(self.v6_entries)

    def lookup(self, ip_str: str) -> Optional[Dict[str, Any]]:
        """Find the most specific (longest-prefix) CIDR record containing ip_str."""
        try:
            ip_obj = ipaddress.ip_address(ip_str.strip())
        except ValueError:
            return None

        ip_int = int(ip_obj)
        if ip_obj.version == 4:
            entries, starts = self.v4_entries, self.v4_starts
        else:
            entries, starts = self.v6_entries, self.v6_starts

        if not entries:
            return None

        idx = bisect_right(starts, ip_int) - 1
        best: Optional[_CIDREntry] = None
        # Walk backwards from idx to check overlapping supernets; stop once start is too far or best found
        for i in range(idx, -1, -1):
            start, end, prefixlen, rec = entries[i]
            if start <= ip_int <= end:
                if best is None or prefixlen > best[2]:
                    best = entries[i]
            # Early exit if we've moved past possible containing /8 blocks when a match is found
            if best is not None and (ip_int - start) > (1 << 24) and ip_obj.version == 4:
                break

        if not best:
            return None

        rec = dict(best[3])
        rec["ip"] = ip_str
        if "loc" not in rec and rec.get("latitude") is not None and rec.get("longitude") is not None:
            rec["loc"] = f"{rec['latitude']}, {rec['longitude']}"
        if "postal" not in rec and rec.get("postal_code"):
            rec["postal"] = rec["postal_code"]
        if "org" not in rec:
            asn = rec.get("asn") or ""
            as_name = rec.get("as_name") or rec.get("as_domain") or ""
            if asn or as_name:
                rec["org"] = f"{asn} {as_name}".strip()
        return rec


_INDEX_CACHE: Dict[Path, IPInfoCIDRIndex] = {}
_LOOP_LOCKS: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock]" = weakref.WeakKeyDictionary()


def _resolve_db_path() -> Optional[Path]:
    if IPINFO_DB_PATH:
        p = Path(IPINFO_DB_PATH)
        p = p if p.is_absolute() else (BASE_DIR / p)
        if p.is_file():
            return p
    for name in ("ipinfo.ndjson", "ipinfo.json", "ipinfo_db.ndjson", "ipinfo_db.json"):
        candidate = DATA_DIR / name
        if candidate.is_file():
            return candidate
    return None


def _parse_ndjson_line(raw_line: str, v4_entries: List[_CIDREntry], v6_entries: List[_CIDREntry]) -> None:
    line = raw_line.strip().rstrip(",")
    if not line or line in ("[", "]"):
        return
    try:
        obj = json.loads(line)
    except Exception:
        return
    if not isinstance(obj, dict):
        return
    net_raw = obj.get("network") or obj.get("cidr") or obj.get("ip")
    if not net_raw:
        return
    try:
        net = ipaddress.ip_network(str(net_raw).strip(), strict=False)
    except ValueError:
        return
    entry: _CIDREntry = (int(net.network_address), int(net.broadcast_address), net.prefixlen, obj)
    if net.version == 4:
        v4_entries.append(entry)
    else:
        v6_entries.append(entry)


async def load_ipinfo_index(db_path: Optional[Path] = None) -> Optional[IPInfoCIDRIndex]:
    """Load and cache the local NDJSON IPInfo CIDR index asynchronously."""
    target_path = db_path or _resolve_db_path()
    if target_path is None or not target_path.is_file():
        return None

    if target_path in _INDEX_CACHE:
        return _INDEX_CACHE[target_path]

    loop = asyncio.get_running_loop()
    lock = _LOOP_LOCKS.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        _LOOP_LOCKS[loop] = lock

    async with lock:
        if target_path in _INDEX_CACHE:
            return _INDEX_CACHE[target_path]

        v4_entries: List[_CIDREntry] = []
        v6_entries: List[_CIDREntry] = []
        async with aiofiles.open(target_path, mode="r", encoding="utf-8") as f:
            async for line in f:
                _parse_ndjson_line(line, v4_entries, v6_entries)

        index = IPInfoCIDRIndex(v4_entries, v6_entries)
        _INDEX_CACHE[target_path] = index
        return index


async def lookup_local_ipinfo(ip_str: str, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """Lookup an IP in the local NDJSON CIDR database."""
    index = await load_ipinfo_index(db_path=db_path)
    if index is None:
        return None
    return index.lookup(ip_str)


def clear_ipinfo_index_cache() -> None:
    _INDEX_CACHE.clear()
