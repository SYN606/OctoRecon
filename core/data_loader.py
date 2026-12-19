"""
Asynchronous JSON Data Loader for OctoRecon Modules
Loads signatures, wordlists, and rule sets from data/*.json using aiofiles
with an in-memory cache and loop-scoped async locks (no event-loop leaks).
"""

import asyncio
import json
import weakref
from pathlib import Path
from typing import Any, Dict, Optional

import aiofiles

from config import BASE_DIR

DATA_DIR = BASE_DIR / "data"

_DATA_CACHE: Dict[str, Any] = {}
_LOOP_LOCKS: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, Dict[str, asyncio.Lock]]" = weakref.WeakKeyDictionary()


def _get_lock(key: str) -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    locks = _LOOP_LOCKS.setdefault(loop, {})
    lock = locks.get(key)
    if lock is None:
        lock = asyncio.Lock()
        locks[key] = lock
    return lock


async def load_json_data(filename: str, default: Optional[Any] = None) -> Any:
    """Asynchronously load and cache a JSON file from the data/ directory."""
    if filename in _DATA_CACHE:
        return _DATA_CACHE[filename]

    lock = _get_lock(filename)
    async with lock:
        if filename in _DATA_CACHE:
            return _DATA_CACHE[filename]

        path: Path = DATA_DIR / filename
        if not path.is_file():
            return {} if default is None else default

        try:
            async with aiofiles.open(path, mode="r", encoding="utf-8") as f:
                raw = await f.read()
            parsed = json.loads(raw)
            _DATA_CACHE[filename] = parsed
            return parsed
        except Exception:
            return {} if default is None else default


def clear_data_cache() -> None:
    """Clear the in-memory JSON data cache (useful for testing or hot-reloading)."""
    _DATA_CACHE.clear()
