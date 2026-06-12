"""
PhishGuard – Threat intelligence feed (URLhaus + OpenPhish).

Downloads and caches known-bad URLs from two free, no-registration feeds.
Refreshes automatically every hour in a background thread.
"""
import time
import logging
import threading

import requests

from config import THREAT_FEED_TTL_SECONDS

logger = logging.getLogger(__name__)

FEEDS = {
    'URLhaus':   'https://urlhaus.abuse.ch/downloads/text_online/',
    'OpenPhish': 'https://openphish.com/feed.txt',
}
_TIMEOUT = 20   # seconds per feed download

_lock        = threading.Lock()
_urls: set   = set()
_last_update = 0.0


def _download(name: str, feed_url: str) -> set:
    try:
        r = requests.get(
            feed_url, timeout=_TIMEOUT,
            headers={'User-Agent': 'PhishGuard/2.0'},
        )
        r.raise_for_status()
        urls = {
            line.strip()
            for line in r.text.splitlines()
            if line.strip() and not line.startswith('#')
        }
        logger.info(f"[ThreatFeed] {name}: {len(urls):,} URLs")
        return urls
    except Exception as exc:
        logger.warning(f"[ThreatFeed] {name} failed: {exc}")
        return set()


def refresh(force: bool = False) -> None:
    global _urls, _last_update
    now = time.monotonic()
    if not force and now - _last_update < THREAT_FEED_TTL_SECONDS:
        return
    combined: set = set()
    for name, url in FEEDS.items():
        combined |= _download(name, url)
    with _lock:
        _urls        = combined
        _last_update = now
    logger.info(f"[ThreatFeed] Total loaded: {len(_urls):,} threat URLs")


def is_known_threat(url: str) -> bool:
    """Return True if the URL (or its stripped form) appears in the threat feed."""
    with _lock:
        return url in _urls or url.rstrip('/') in _urls


def start_background_refresh() -> None:
    """Kick off an initial refresh immediately, then refresh every TTL seconds."""
    threading.Thread(target=lambda: refresh(force=True), daemon=True).start()
