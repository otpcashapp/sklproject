"""
PhishGuard – Feature extraction.
Produces a fixed-length numeric vector from a URL and optional page/DOM features.
"""
import re
import math
from urllib.parse import urlparse, parse_qs

import tldextract

from config import SUSPICIOUS_WORDS, BRAND_KEYWORDS, SUSPICIOUS_TLDS

# Zero-width / invisible Unicode characters used in homograph attacks
_ZERO_WIDTH = frozenset('​‌‍‎‏﻿⁠­')

# ---------------------------------------------------------------------------
# Feature order — MUST match training order exactly
# ---------------------------------------------------------------------------
FEATURE_ORDER = [
    # URL structural
    'url_length', 'domain_length', 'path_length',
    'has_ip', 'has_at_symbol', 'has_double_slash_in_path',
    'has_dash_in_domain', 'num_dots', 'num_subdomains',
    'is_http', 'num_digits', 'num_special_chars',
    'has_suspicious_words', 'num_query_params', 'has_port',
    'suspicious_tld', 'url_entropy', 'num_slashes', 'has_hex_encoding',
    # Advanced URL / obfuscation
    'brand_typosquat_score', 'is_punycode', 'has_zero_width_chars',
    # Page / DOM  (sent by content.js; zero during URL-only training)
    'num_iframes', 'num_hidden_iframes', 'external_link_ratio',
    'has_password_input', 'num_forms', 'num_forms_external_action',
    'has_right_click_disabled', 'num_hidden_elements',
    'num_external_scripts', 'has_favicon', 'num_meta_redirects',
    # Advanced DOM
    'title_brand_mismatch', 'has_invisible_overlay',
    'has_form_target_blank', 'has_autocomplete_off',
]

PAGE_FEATURE_DEFAULTS = {
    'num_iframes': 0, 'num_hidden_iframes': 0, 'external_link_ratio': 0.0,
    'has_password_input': 0, 'num_forms': 0, 'num_forms_external_action': 0,
    'has_right_click_disabled': 0, 'num_hidden_elements': 0,
    'num_external_scripts': 0, 'has_favicon': 1, 'num_meta_redirects': 0,
    'title_brand_mismatch': 0, 'has_invisible_overlay': 0,
    'has_form_target_blank': 0, 'has_autocomplete_off': 0,
}


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------

def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in freq.values())


def _has_ip(domain: str) -> int:
    return 1 if re.match(r'^(\d{1,3}\.){3}\d{1,3}$', domain) else 0


def _edit_distance(a: str, b: str) -> int:
    """Wagner-Fischer Levenshtein distance (O(min(m,n)) space)."""
    if len(a) < len(b):
        a, b = b, a
    row = list(range(len(b) + 1))
    for ca in a:
        prev, row[0] = row[0], row[0] + 1
        for j, cb in enumerate(b):
            prev, row[j + 1] = row[j + 1], min(
                row[j + 1] + 1, row[j] + 1, prev + (ca != cb)
            )
    return row[len(b)]


def _brand_typosquat_score(registered_domain: str) -> float:
    """
    Returns 0.0-1.0 indicating how suspiciously close the registered domain
    is to a known brand (excluding exact matches, which are caught separately).
    """
    if not registered_domain:
        return 0.0
    rd = registered_domain.lower()
    if rd in BRAND_KEYWORDS:
        return 0.0  # it IS the brand — handled by impersonation check
    best = min(_edit_distance(rd, b) for b in BRAND_KEYWORDS)
    if best == 1:
        return 0.8   # e.g. "paypa1" → "paypal"
    if best == 2:
        return 0.4   # e.g. "paypall"
    if best == 3:
        return 0.1
    return 0.0


# ---------------------------------------------------------------------------
# Public API used by app.py
# ---------------------------------------------------------------------------

def get_registered_part(domain: str) -> str:
    """Return the SLD (e.g. 'google' from 'login.google.com')."""
    return tldextract.extract(domain).domain.lower()


def check_brand_impersonation(url: str, domain: str) -> bool:
    """True when a known brand appears in the URL but the registered domain isn't that brand."""
    registered = get_registered_part(domain)
    url_lower = url.lower()
    return any(b in url_lower and registered != b for b in BRAND_KEYWORDS)


def check_title_brand_mismatch(page_title: str, registered_domain: str) -> int:
    """True when the page <title> contains a brand name but the domain is not that brand."""
    if not page_title or not registered_domain:
        return 0
    tl = page_title.lower()
    rd = registered_domain.lower()
    return int(any(b in tl and rd != b for b in BRAND_KEYWORDS))


# ---------------------------------------------------------------------------
# URL feature extraction
# ---------------------------------------------------------------------------

def extract_url_features(url: str) -> dict:
    try:
        parsed  = urlparse(url)
        netloc  = parsed.netloc or ''
        path    = parsed.path   or ''
        query   = parsed.query  or ''
        domain  = netloc.split(':')[0]
        has_port = 1 if re.search(r':\d+', netloc) else 0

        ext           = tldextract.extract(domain)
        tld           = ('.' + ext.suffix).lower() if ext.suffix else ('.' + domain.split('.')[-1]).lower()
        num_subdomains = len(ext.subdomain.split('.')) if ext.subdomain else 0
        registered    = ext.domain.lower()

        return {
            'url_length':               len(url),
            'domain_length':            len(ext.registered_domain or domain),
            'path_length':              len(path),
            'has_ip':                   _has_ip(domain),
            'has_at_symbol':            1 if '@' in url else 0,
            'has_double_slash_in_path': 1 if '//' in path else 0,
            'has_dash_in_domain':       1 if '-' in domain else 0,
            'num_dots':                 url.count('.'),
            'num_subdomains':           num_subdomains,
            'is_http':                  1 if parsed.scheme == 'http' else 0,
            'num_digits':               sum(c.isdigit() for c in url),
            'num_special_chars':        len(re.findall(r"[!$&'()*+,;=~`]", url)),
            'has_suspicious_words':     1 if (
                any(w in url.lower() for w in SUSPICIOUS_WORDS) or
                check_brand_impersonation(url, domain)
            ) else 0,
            'num_query_params':         len(parse_qs(query)),
            'has_port':                 has_port,
            'suspicious_tld':           1 if tld in SUSPICIOUS_TLDS else 0,
            'url_entropy':              round(_shannon_entropy(url), 4),
            'num_slashes':              url.count('/'),
            'has_hex_encoding':         1 if re.search(r'%[0-9a-fA-F]{2}', url) else 0,
            'brand_typosquat_score':    _brand_typosquat_score(registered),
            'is_punycode':              1 if 'xn--' in domain.lower() else 0,
            'has_zero_width_chars':     1 if any(c in url for c in _ZERO_WIDTH) else 0,
        }
    except Exception:
        return {k: 0 for k in FEATURE_ORDER
                if k not in PAGE_FEATURE_DEFAULTS}


# ---------------------------------------------------------------------------
# Combined extraction (URL + page features)
# ---------------------------------------------------------------------------

def extract_features(url: str, page_features: dict = None):
    url_feats = extract_url_features(url)
    page      = dict(PAGE_FEATURE_DEFAULTS)

    if page_features:
        for k in PAGE_FEATURE_DEFAULTS:
            if k in page_features and isinstance(page_features[k], (int, float)):
                page[k] = page_features[k]

        # page_title is a string → convert to binary feature
        page_title = str(page_features.get('page_title', ''))
        ext = tldextract.extract(urlparse(url).netloc.split(':')[0])
        page['title_brand_mismatch'] = check_title_brand_mismatch(page_title, ext.domain)

    combined = {**url_feats, **page}
    vector   = [combined.get(f, 0) for f in FEATURE_ORDER]
    return vector, FEATURE_ORDER
