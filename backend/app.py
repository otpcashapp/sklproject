"""
PhishGuard API – v2
Endpoint: POST /predict   → full phishing analysis
          POST /visual-check → screenshot visual similarity
          POST /feedback    → record user corrections
          GET  /health      → liveness probe
"""
import os
import asyncio
import logging
import json
from datetime import datetime
from urllib.parse import urlparse

import joblib
import numpy as np
import tldextract
from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from config import (
    TRUSTED_DOMAINS, HARD_RULE_PRIORS, FEATURE_LABELS,
    DOMAIN_AGE_VERY_NEW, DOMAIN_AGE_NEW, DOMAIN_AGE_OLD,
    SAFE_BROWSING_ENABLED,
)
from feature_extractor import (
    extract_features, FEATURE_ORDER,
    check_brand_impersonation, check_title_brand_mismatch,
)
from domain_info    import get_domain_age_days
from safe_browsing  import check_safe_browsing
import threat_feed  as tf
from visual_hashing import compare_screenshot, load_hashes

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

MODEL_PATH = os.path.join(os.path.dirname(__file__), 'model', 'phishing_model.joblib')

app = FastAPI(title='PhishGuard API', version='2.0.0')
app.add_middleware(
    CORSMiddleware,
    allow_origins=['*'], allow_methods=['GET', 'POST'], allow_headers=['*'],
)

model       = None
importances: dict = {}
_model_meta: dict = {}


@app.on_event('startup')
async def startup():
    global model, importances, _model_meta

    tf.start_background_refresh()
    load_hashes()

    if os.path.exists(MODEL_PATH):
        raw = joblib.load(MODEL_PATH)
        if isinstance(raw, dict):
            model        = raw['model']
            importances  = raw.get('importances', {})
            _model_meta  = {'name': raw.get('model_name', '?'), 'auc': raw.get('auc', 0)}
        else:
            model = raw   # legacy plain model
            _model_meta = {'name': 'legacy', 'auc': 0}
        logger.info(f"[PhishGuard] Model loaded: {_model_meta}")
    else:
        logger.warning(f"[PhishGuard] No model at {MODEL_PATH} — run train_model.py first.")


# ---------------------------------------------------------------------------
# Core scoring helpers
# ---------------------------------------------------------------------------

def _get_apex(url: str) -> str:
    try:
        netloc = urlparse(url).netloc
        domain = netloc.split(':')[0]
        ext    = tldextract.extract(domain)
        return ext.registered_domain.lower() if ext.registered_domain else domain.lower()
    except Exception:
        return ''


def _bayesian_update(p: float, prior: float) -> float:
    """
    Combine current probability p with a hard-rule P(phishing|rule) using Bayes.
    Sequential calls are valid because each rule is treated as independent evidence.
    """
    num = prior * p
    den = num + (1.0 - prior) * (1.0 - p)
    return num / den if den > 0 else p


def _compute_top_signals(features: list, n: int = 3) -> list:
    """
    Return the n URL/page features that drove the ML score highest.
    Excludes has_favicon (high value = legitimacy, not threat).
    """
    if not importances:
        return []
    EXCLUDE = {'has_favicon'}
    sigs = []
    for name, val in zip(FEATURE_ORDER, features):
        if name in EXCLUDE or val == 0:
            continue
        imp    = importances.get(name, 0.0)
        weight = abs(float(val)) * float(imp)
        if weight > 0:
            sigs.append((name, weight))
    sigs.sort(key=lambda x: -x[1])
    sigs = sigs[:n]
    total = sum(w for _, w in sigs) or 1.0
    return [
        {
            'feature': name,
            'label':   FEATURE_LABELS.get(name, name),
            'pct':     round(w / total * 100),
        }
        for name, w in sigs
    ]


def _build_flags(feat: dict, url: str, page: dict, hard_rules: list) -> list:
    flags = []
    page  = page or {}

    # Surface hard-rule triggers that meaningfully raised the score
    for rule in hard_rules:
        if rule['after'] - rule['before'] > 0.05:
            flags.append(rule['rule'])

    if feat.get('has_at_symbol'):
        flags.append('URL contains @ symbol')
    if feat.get('url_length', 0) > 75:
        flags.append(f"Unusually long URL ({int(feat['url_length'])} chars)")
    if feat.get('is_http'):
        flags.append('Not using HTTPS')
    if feat.get('has_hex_encoding'):
        flags.append('Hex-encoded characters in URL')
    if feat.get('num_subdomains', 0) >= 3:
        flags.append(f"Excessive subdomains ({int(feat['num_subdomains'])})")

    if page.get('num_hidden_iframes', 0) > 0:
        flags.append(f"Hidden iframes ({int(page['num_hidden_iframes'])})")
    if page.get('num_forms_external_action', 0) > 0:
        flags.append('Form submits data to external domain')
    if page.get('has_right_click_disabled'):
        flags.append('Right-click is disabled')
    if page.get('num_meta_redirects', 0) > 0:
        flags.append('Auto-redirect (meta refresh)')
    if page.get('has_invisible_overlay'):
        flags.append('Invisible overlay detected (possible clickjacking)')
    if page.get('has_form_target_blank'):
        flags.append('Form submits to new window (target=_blank)')
    if page.get('has_autocomplete_off'):
        flags.append('Autocomplete disabled on login form')

    return list(dict.fromkeys(flags))   # deduplicate, preserve order


# ---------------------------------------------------------------------------
# Request/response schemas
# ---------------------------------------------------------------------------

class PredictRequest(BaseModel):
    url:           str
    page_features: dict = {}

class FeedbackRequest(BaseModel):
    url:     str
    verdict: str
    correct: bool
    comment: str = ''

class VisualCheckRequest(BaseModel):
    url:        str
    screenshot: str   # base64 data-URI (jpeg/png)


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.get('/health')
async def health():
    return {
        'status':           'ok',
        'model_loaded':     model is not None,
        'model':            _model_meta,
        'threat_feed_size': len(tf._urls),
    }


@app.post('/predict')
async def predict(req: PredictRequest):
    if model is None:
        raise HTTPException(503, 'Model not loaded — run train_model.py first.')
    if not req.url or not req.url.startswith('http'):
        raise HTTPException(400, 'Invalid URL.')

    # ── Fast-path: known trusted domain ──────────────────────────────────────
    apex = _get_apex(req.url)
    if apex in TRUSTED_DOMAINS:
        return {
            'verdict': 'legitimate', 'confidence': 0.97, 'phishing_probability': 0.03,
            'suspicious_flags': [], 'url': req.url, 'top_signals': [],
            'score_breakdown': {
                'ml_score': 0.03, 'hard_rules_applied': [], 'final_score': 0.03,
                'trusted_domain': True,
            },
            'url_checks':  [{'label': 'Known trusted domain', 'pass': True}],
            'page_checks': [],
        }

    # ── Feature extraction ────────────────────────────────────────────────────
    features, _names = extract_features(req.url, req.page_features)
    feat_dict = dict(zip(FEATURE_ORDER, features))
    X         = np.array([features])

    # ── ML base score ─────────────────────────────────────────────────────────
    proba    = model.predict_proba(X)[0]
    ml_score = float(proba[1]) if len(proba) > 1 else float(proba[0])
    p        = ml_score

    hard_rules: list = []

    def _apply(key: str, label: str):
        nonlocal p
        before = p
        p      = _bayesian_update(p, HARD_RULE_PRIORS[key])
        hard_rules.append({'rule': label, 'before': round(before, 4), 'after': round(p, 4)})

    # ── Domain metadata (run concurrently) ────────────────────────────────────
    parsed     = urlparse(req.url)
    domain     = parsed.netloc.split(':')[0]
    ext        = tldextract.extract(domain)
    registered = ext.registered_domain or domain

    if SAFE_BROWSING_ENABLED:
        sb_result, domain_age = await asyncio.gather(
            asyncio.to_thread(check_safe_browsing, req.url),
            asyncio.to_thread(get_domain_age_days, registered),
        )
    else:
        sb_result  = {'is_threat': False, 'threat_type': None}
        domain_age = await asyncio.to_thread(get_domain_age_days, registered)

    # ── Hard rules ────────────────────────────────────────────────────────────

    # Threat intelligence
    if tf.is_known_threat(req.url):
        _apply('known_threat_feed', 'URL confirmed in threat intelligence feed')
    if sb_result.get('is_threat'):
        _apply('safe_browsing_threat',
               f"Google Safe Browsing: {sb_result.get('threat_type', 'THREAT')}")

    # Domain age
    if domain_age != -1:
        if domain_age < DOMAIN_AGE_VERY_NEW:
            _apply('very_new_domain', f'Domain registered only {domain_age} days ago')
        elif domain_age < DOMAIN_AGE_NEW:
            _apply('new_domain', f'Domain is {domain_age} days old (< 6 months)')
        elif domain_age > DOMAIN_AGE_OLD:
            _apply('old_domain', f'Domain is {domain_age} days old (established site)')

    # URL-level deception
    if check_brand_impersonation(req.url, domain):
        _apply('brand_impersonation', 'URL impersonates a known brand')
    if feat_dict.get('has_ip'):
        _apply('ip_address', 'IP address used instead of a domain name')
    if feat_dict.get('is_punycode'):
        _apply('punycode', 'Punycode domain — possible homograph/lookalike attack')
    if feat_dict.get('has_zero_width_chars'):
        _apply('zero_width_chars', 'Invisible characters in URL (obfuscation)')

    # Page-level signals (only when content.js sent real data)
    page           = req.page_features
    has_page_data  = bool(page)

    if has_page_data:
        page_title = str(page.get('page_title', ''))
        if check_title_brand_mismatch(page_title, ext.domain):
            _apply('title_brand_mismatch',
                   f'Page title "{page_title[:50]}" claims a brand the domain does not own')

        if page.get('has_invisible_overlay'):
            _apply('invisible_overlay', 'Invisible overlay detected (clickjacking)')

        redirect_count = int(page.get('redirect_count', 0))
        if redirect_count >= 3:
            _apply('long_redirect_chain',
                   f'{redirect_count} redirects before landing on this page')

        # Legitimacy signals
        no_bad_dom = not any([
            page.get('num_hidden_iframes'),
            page.get('num_forms_external_action'),
            page.get('has_right_click_disabled'),
            page.get('num_meta_redirects'),
            page.get('has_invisible_overlay'),
        ])
        if page.get('has_favicon') and no_bad_dom:
            _apply('clean_page', 'Favicon present, no suspicious DOM behaviour')
        if page.get('external_link_ratio', 1.0) < 0.4:
            _apply('mostly_internal_links', 'Mostly internal links (real site content)')
        if page.get('num_forms', 0) > 0 and not page.get('num_forms_external_action'):
            _apply('forms_same_domain', 'Forms submit to same domain (normal login/contact)')

    # ── Verdict ───────────────────────────────────────────────────────────────
    phishing_prob = round(max(0.0, min(1.0, p)), 4)
    if phishing_prob >= 0.65:
        verdict = 'phishing'
    elif phishing_prob >= 0.40:
        verdict = 'suspicious'
    else:
        verdict = 'legitimate'

    confidence  = phishing_prob if verdict != 'legitimate' else (1.0 - phishing_prob)
    top_signals = _compute_top_signals(features)
    flags       = _build_flags(feat_dict, req.url, page, hard_rules)

    # ── Checklist items ───────────────────────────────────────────────────────
    url_checks = [
        {'label': 'Uses HTTPS',              'pass': not bool(feat_dict.get('is_http'))},
        {'label': 'No IP address in URL',     'pass': not bool(feat_dict.get('has_ip'))},
        {'label': 'No @ symbol',              'pass': not bool(feat_dict.get('has_at_symbol'))},
        {'label': 'Normal URL length',        'pass': feat_dict.get('url_length', 0) <= 75},
        {'label': 'No suspicious keywords',   'pass': not bool(feat_dict.get('has_suspicious_words'))},
        {'label': 'Standard TLD',             'pass': not bool(feat_dict.get('suspicious_tld'))},
        {'label': 'Normal subdomain count',   'pass': feat_dict.get('num_subdomains', 0) < 3},
        {'label': 'No typosquatting',         'pass': feat_dict.get('brand_typosquat_score', 0) < 0.3},
        {'label': 'No Punycode encoding',     'pass': not bool(feat_dict.get('is_punycode'))},
        {'label': 'No invisible characters',  'pass': not bool(feat_dict.get('has_zero_width_chars'))},
    ]
    if domain_age != -1:
        url_checks.append({'label': f'Domain age: {domain_age} days', 'pass': domain_age > 30})
    if sb_result.get('threat_type') is not None or sb_result.get('is_threat') is False:
        url_checks.append({'label': 'Not in Google Safe Browsing', 'pass': not sb_result['is_threat']})

    page_checks = []
    if has_page_data:
        page_checks = [
            {'label': 'Favicon present',                 'pass': bool(page.get('has_favicon', 0))},
            {'label': 'No hidden iframes',               'pass': page.get('num_hidden_iframes', 0) == 0},
            {'label': 'Forms submit to same domain',     'pass': page.get('num_forms_external_action', 0) == 0},
            {'label': 'Right-click not disabled',        'pass': not bool(page.get('has_right_click_disabled', 0))},
            {'label': 'No auto-redirects',               'pass': page.get('num_meta_redirects', 0) == 0},
            {'label': 'Mostly internal links',           'pass': page.get('external_link_ratio', 1.0) < 0.40},
            {'label': 'No invisible overlay',            'pass': not bool(page.get('has_invisible_overlay', 0))},
            {'label': 'No suspicious form attributes',   'pass': not bool(page.get('has_form_target_blank', 0))},
        ]

    return {
        'verdict':              verdict,
        'confidence':           round(confidence, 4),
        'phishing_probability': phishing_prob,
        'suspicious_flags':     flags,
        'url':                  req.url,
        'top_signals':          top_signals,
        'score_breakdown': {
            'ml_score':           round(ml_score, 4),
            'hard_rules_applied': hard_rules,
            'final_score':        phishing_prob,
            'trusted_domain':     False,
        },
        'url_checks':  url_checks,
        'page_checks': page_checks,
    }


@app.post('/visual-check')
async def visual_check(req: VisualCheckRequest):
    """Compare a screenshot against stored brand login-page hashes."""
    if not req.url.startswith('http'):
        raise HTTPException(400, 'Invalid URL.')
    domain     = urlparse(req.url).netloc.split(':')[0]
    registered = tldextract.extract(domain).domain.lower()
    result     = await asyncio.to_thread(compare_screenshot, req.screenshot, registered)

    # If visually similar to a brand page on a different domain → high risk signal
    return result


@app.post('/feedback')
async def feedback(req: FeedbackRequest, bg: BackgroundTasks):
    """Record a user verdict correction for later review / retraining."""
    entry = {
        'timestamp': datetime.utcnow().isoformat(),
        'url':       req.url,
        'verdict':   req.verdict,
        'correct':   req.correct,
        'comment':   req.comment,
    }

    def _write():
        log_path = os.path.join(os.path.dirname(__file__), 'data', 'feedback.jsonl')
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        with open(log_path, 'a', encoding='utf-8') as f:
            f.write(json.dumps(entry) + '\n')
        logger.info(f"[Feedback] {'✓' if req.correct else '✗'} {req.url}")

    bg.add_task(_write)
    return {'status': 'recorded'}
