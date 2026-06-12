"""
PhishGuard – Central configuration.
All tuneable constants live here; nothing else should hard-code these values.
"""

TRUSTED_DOMAINS = {
    # Global tech & services
    'google.com', 'youtube.com', 'facebook.com', 'twitter.com', 'x.com',
    'instagram.com', 'linkedin.com', 'microsoft.com', 'apple.com',
    'amazon.com', 'netflix.com', 'github.com', 'wikipedia.org',
    'reddit.com', 'twitch.tv', 'discord.com', 'spotify.com',
    'adobe.com', 'dropbox.com', 'slack.com', 'zoom.us',
    'paypal.com', 'ebay.com', 'walmart.com', 'target.com',
    'stackoverflow.com', 'cloudflare.com', 'office.com',
    'live.com', 'outlook.com', 'yahoo.com', 'bing.com',
    'duckduckgo.com', 'mozilla.org', 'python.org',
    'npmjs.com', 'pypi.org', 'gitlab.com', 'bitbucket.org',
    # Nigerian institutions & major services
    'ui.edu.ng', 'unn.edu.ng', 'unilag.edu.ng', 'oau.edu.ng', 'abu.edu.ng',
    'jumia.com.ng', 'konga.com', 'paystack.com', 'flutterwave.com',
    'gtbank.com', 'accessbankplc.com', 'zenithbank.com',
    'firstbanknigeria.com', 'unitedbank4africa.com',
}

# Brand names used for impersonation + typosquatting detection
BRAND_KEYWORDS = {
    'paypal', 'ebay', 'amazon', 'apple', 'microsoft', 'google', 'facebook',
    'instagram', 'twitter', 'netflix', 'dropbox', 'linkedin', 'whatsapp',
    'wellsfargo', 'chase', 'citibank', 'hsbc', 'barclays', 'bankofamerica',
    'dhl', 'fedex', 'usps', 'irs', 'steam', 'roblox', 'coinbase',
    'binance', 'metamask', 'trustwallet',
}

# P(phishing | hard rule fires) — used for Bayesian update in app.py
HARD_RULE_PRIORS = {
    'brand_impersonation':  0.97,
    'ip_address':           0.95,
    'title_brand_mismatch': 0.90,
    'invisible_overlay':    0.88,
    'zero_width_chars':     0.85,
    'punycode':             0.82,
    'external_form_action': 0.88,
    'hidden_iframes':       0.82,
}

# ---------------------------------------------------------------------------
# Safe Browsing — set env var SAFE_BROWSING_KEY to enable
# Free key: https://developers.google.com/safe-browsing/v4/get-started
# ---------------------------------------------------------------------------
SAFE_BROWSING_ENABLED = True   # flip False to skip even when key is present

# ---------------------------------------------------------------------------
# Domain age thresholds (days)
# ---------------------------------------------------------------------------
DOMAIN_AGE_VERY_NEW = 30    # < 30 days  → very high risk prior
DOMAIN_AGE_NEW      = 180   # < 6 months → elevated risk prior
DOMAIN_AGE_OLD      = 730   # > 2 years  → legitimacy signal

# ---------------------------------------------------------------------------
# Threat intelligence feed  (URLhaus + OpenPhish)
# ---------------------------------------------------------------------------
THREAT_FEED_TTL_SECONDS = 3600   # refresh every hour

# ---------------------------------------------------------------------------
# Visual similarity hashing
# ---------------------------------------------------------------------------
VISUAL_HASH_MAX_DISTANCE = 8           # max Hamming bits to call "similar"
VISUAL_HASH_FILE         = 'data/brand_hashes.json'

# Extend Bayesian priors with new signals
HARD_RULE_PRIORS.update({
    'known_threat_feed':     0.99,
    'safe_browsing_threat':  0.98,
    'visual_similarity':     0.90,
    'long_redirect_chain':   0.75,
    'very_new_domain':       0.80,
    'new_domain':            0.70,
    # Legitimacy priors
    'old_domain':            0.15,
    'clean_page':            0.12,
    'mostly_internal_links': 0.20,
    'forms_same_domain':     0.18,
})

# Suspicious generic action words in URLs (not brand names)
SUSPICIOUS_WORDS = {
    'login', 'signin', 'sign-in', 'secure', 'account', 'update',
    'confirm', 'verify', 'password', 'credential', 'suspend', 'limited',
    'unlock', 'validate', 'authenticate', 'webscr', 'billing',
    'verification', 'support', 'recover', 'alert', 'notice', 'helpdesk',
}

# Free / abused TLDs
SUSPICIOUS_TLDS = {
    '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.club',
    '.online', '.site', '.website', '.space', '.click', '.pw', '.cyou',
}

# Human-readable labels shown in the popup threat breakdown
FEATURE_LABELS = {
    'url_length':                'Unusually long URL',
    'domain_length':             'Long domain name',
    'path_length':               'Long URL path',
    'has_ip':                    'IP address instead of domain',
    'has_at_symbol':             '@ symbol in URL',
    'has_double_slash_in_path':  'Double slash in path',
    'has_dash_in_domain':        'Hyphens in domain name',
    'num_dots':                  'Excessive dots in URL',
    'num_subdomains':            'Multiple subdomains',
    'is_http':                   'Insecure HTTP connection',
    'num_digits':                'Many digits in URL',
    'num_special_chars':         'Special characters in URL',
    'has_suspicious_words':      'Phishing keywords in URL',
    'num_query_params':          'Many query parameters',
    'has_port':                  'Non-standard port in URL',
    'suspicious_tld':            'Suspicious top-level domain',
    'url_entropy':               'High URL randomness (obfuscation)',
    'num_slashes':               'Excessive slashes in URL',
    'has_hex_encoding':          'Hex-encoded characters in URL',
    'brand_typosquat_score':     'Typosquatting — domain resembles a known brand',
    'is_punycode':               'Punycode domain (homograph attack)',
    'has_zero_width_chars':      'Invisible characters in URL',
    'num_iframes':               'IFrames present on page',
    'num_hidden_iframes':        'Hidden iframes detected',
    'external_link_ratio':       'Mostly external links',
    'has_password_input':        'Password field present',
    'num_forms':                 'Forms present',
    'num_forms_external_action': 'Form submits to external domain',
    'has_right_click_disabled':  'Right-click disabled',
    'num_hidden_elements':       'Many hidden page elements',
    'num_external_scripts':      'External scripts loaded',
    'has_favicon':               'No favicon (missing site branding)',
    'num_meta_redirects':        'Automatic page redirect',
    'title_brand_mismatch':      'Brand name in title but domain does not match',
    'has_invisible_overlay':     'Invisible clickjacking overlay',
    'has_form_target_blank':     'Form opens submission in new window',
    'has_autocomplete_off':      'Autocomplete disabled on login form',
}
