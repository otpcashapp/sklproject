"""
PhishGuard – Domain age via WHOIS.
Requires:  pip install python-whois
"""
import time
import logging
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

try:
    import whois as _whois
    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False
    logger.warning("[DomainInfo] python-whois not installed — domain age checks disabled. "
                   "Run: pip install python-whois")

# In-process cache: domain → (age_days, fetched_at_monotonic)
_cache: dict = {}
_CACHE_TTL  = 86_400   # 24 hours — WHOIS data doesn't change often


def get_domain_age_days(domain: str) -> int:
    """
    Returns how many days old the domain is (since creation_date),
    or -1 if the age cannot be determined (WHOIS unavailable, timeout, etc.).
    """
    if not HAS_WHOIS or not domain:
        return -1

    now = time.monotonic()
    if domain in _cache:
        age, fetched = _cache[domain]
        if now - fetched < _CACHE_TTL:
            return age

    try:
        info    = _whois.whois(domain)
        created = info.creation_date
        if isinstance(created, list):
            created = created[0]
        if created is None:
            _cache[domain] = (-1, now)
            return -1

        # Ensure timezone-aware comparison
        if isinstance(created, datetime) and created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        age_days = (datetime.now(timezone.utc) - created).days
        age_days = max(0, age_days)
        _cache[domain] = (age_days, now)
        return age_days

    except Exception as exc:
        logger.debug(f"[DomainInfo] WHOIS failed for {domain!r}: {exc}")
        _cache[domain] = (-1, now)
        return -1
