"""
Random User-Agent & Coherent Browser Profile Rotation System
Loads realistic browser profiles from data/user_agents.json (synchronously at
import or asynchronously via core.data_loader) to reduce false positives and
bot-filtering blocks during reconnaissance and WAF analysis.
"""

import json
import random
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from core.data_loader import DATA_DIR, load_json_data


@dataclass(frozen=True)
class BrowserProfile:
    user_agent: str
    accept: str
    accept_language: str
    sec_ch_ua: Optional[str] = None
    sec_ch_ua_mobile: Optional[str] = None
    sec_ch_ua_platform: Optional[str] = None
    sec_fetch_dest: str = "document"
    sec_fetch_mode: str = "navigate"
    sec_fetch_site: str = "none"


_FALLBACK_PROFILES: Tuple[BrowserProfile, ...] = (
    BrowserProfile(
        user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        accept="text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
        accept_language="en-US,en;q=0.9",
        sec_ch_ua='"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
        sec_ch_ua_mobile="?0",
        sec_ch_ua_platform='"Windows"',
    ),
)


def _parse_profiles(raw_data: dict) -> Tuple[BrowserProfile, ...]:
    items = raw_data.get("profiles") or []
    parsed = [
        BrowserProfile(
            user_agent=item["user_agent"],
            accept=item.get("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
            accept_language=item.get("accept_language", "en-US,en;q=0.9"),
            sec_ch_ua=item.get("sec_ch_ua"),
            sec_ch_ua_mobile=item.get("sec_ch_ua_mobile"),
            sec_ch_ua_platform=item.get("sec_ch_ua_platform"),
        )
        for item in items
        if isinstance(item, dict) and item.get("user_agent")
    ]
    return tuple(parsed) if parsed else _FALLBACK_PROFILES


def _load_initial_profiles() -> Tuple[BrowserProfile, ...]:
    path = DATA_DIR / "user_agents.json"
    if path.is_file():
        try:
            return _parse_profiles(json.loads(path.read_text(encoding="utf-8")))
        except Exception:
            pass
    return _FALLBACK_PROFILES


_BROWSER_PROFILES: Tuple[BrowserProfile, ...] = _load_initial_profiles()
USER_AGENTS: Tuple[str, ...] = tuple(p.user_agent for p in _BROWSER_PROFILES)


async def ensure_profiles_loaded() -> Tuple[BrowserProfile, ...]:
    """Asynchronously refreshes browser profiles from data/user_agents.json."""
    global _BROWSER_PROFILES, USER_AGENTS
    raw = await load_json_data("user_agents.json")
    if raw:
        _BROWSER_PROFILES = _parse_profiles(raw)
        USER_AGENTS = tuple(p.user_agent for p in _BROWSER_PROFILES)
    return _BROWSER_PROFILES


def _build_headers(profile: BrowserProfile) -> Dict[str, str]:
    headers: Dict[str, str] = {
        "User-Agent": profile.user_agent,
        "Accept": profile.accept,
        "Accept-Language": profile.accept_language,
        "Upgrade-Insecure-Requests": "1",
    }
    if profile.sec_ch_ua:
        headers["Sec-CH-UA"] = profile.sec_ch_ua
    if profile.sec_ch_ua_mobile:
        headers["Sec-CH-UA-Mobile"] = profile.sec_ch_ua_mobile
    if profile.sec_ch_ua_platform:
        headers["Sec-CH-UA-Platform"] = profile.sec_ch_ua_platform
    headers["Sec-Fetch-Dest"] = profile.sec_fetch_dest
    headers["Sec-Fetch-Mode"] = profile.sec_fetch_mode
    headers["Sec-Fetch-Site"] = profile.sec_fetch_site
    return headers


def get_random_profile(exclude_ua: Optional[str] = None) -> BrowserProfile:
    """Returns a random realistic BrowserProfile, optionally excluding a specific User-Agent."""
    candidates = [p for p in _BROWSER_PROFILES if p.user_agent != exclude_ua]
    return random.choice(candidates or _BROWSER_PROFILES)


def get_random_user_agent(exclude_ua: Optional[str] = None) -> str:
    """Returns a random realistic browser User-Agent string."""
    return get_random_profile(exclude_ua=exclude_ua).user_agent


def get_random_browser_headers(exclude_ua: Optional[str] = None) -> Dict[str, str]:
    """Returns a coherent set of HTTP headers matching a randomly selected browser profile."""
    return _build_headers(get_random_profile(exclude_ua=exclude_ua))
