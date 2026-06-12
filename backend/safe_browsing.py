"""
PhishGuard – Google Safe Browsing v4 lookup.

Setup:
  1. Get a free API key at https://developers.google.com/safe-browsing/v4/get-started
  2. Set the environment variable:
       Windows PowerShell:  $env:SAFE_BROWSING_KEY = "YOUR_KEY"
       .env file:           SAFE_BROWSING_KEY=YOUR_KEY

The function returns gracefully (is_threat=False) when no key is configured,
so the rest of the prediction pipeline is never blocked.
"""
import os
import logging
import requests

logger = logging.getLogger(__name__)

_ENDPOINT     = 'https://safebrowsing.googleapis.com/v4/threatMatches:find'
_THREAT_TYPES = [
    'MALWARE', 'SOCIAL_ENGINEERING',
    'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION',
]
_TIMEOUT = 5   # seconds


def check_safe_browsing(url: str) -> dict:
    """
    Query the Google Safe Browsing v4 API for the given URL.

    Returns:
        {'is_threat': bool, 'threat_type': str | None}
    """
    key = os.getenv('SAFE_BROWSING_KEY', '').strip()
    if not key:
        return {'is_threat': False, 'threat_type': None}

    payload = {
        'client': {'clientId': 'phishguard', 'clientVersion': '2.0'},
        'threatInfo': {
            'threatTypes':      _THREAT_TYPES,
            'platformTypes':    ['ANY_PLATFORM'],
            'threatEntryTypes': ['URL'],
            'threatEntries':    [{'url': url}],
        },
    }
    try:
        r = requests.post(
            f"{_ENDPOINT}?key={key}",
            json=payload,
            timeout=_TIMEOUT,
        )
        r.raise_for_status()
        data = r.json()
        if data.get('matches'):
            threat_type = data['matches'][0].get('threatType', 'UNKNOWN')
            logger.info(f"[SafeBrowsing] THREAT detected ({threat_type}): {url}")
            return {'is_threat': True, 'threat_type': threat_type}
        return {'is_threat': False, 'threat_type': None}

    except Exception as exc:
        logger.debug(f"[SafeBrowsing] API error: {exc}")
        return {'is_threat': False, 'threat_type': None}
