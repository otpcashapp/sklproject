"""
PhishGuard – Generate reference brand login-page hashes.

Run this ONCE after installing the backend:
    py -3 generate_brand_hashes.py

What it does:
  - Visits each brand's login page.
  - Extracts the OpenGraph image (fastest proxy for visual identity).
  - Computes a perceptual hash (pHash).
  - Saves everything to data/brand_hashes.json.

After running, visual similarity detection in the backend is active.
Re-run if a brand significantly redesigns its login page.

Requires:  pip install requests Pillow imagehash
"""
import os
import re
import sys
import json
import time
import logging
from io import BytesIO

logging.basicConfig(level=logging.INFO, format='%(message)s')
logger = logging.getLogger(__name__)

try:
    import requests
    from PIL import Image
    import imagehash
except ImportError as e:
    sys.exit(f"Missing dependency: {e}\nRun: pip install requests Pillow imagehash")

# Brand login page URLs and their registered domain names
BRAND_PAGES = {
    'paypal':    {'url': 'https://www.paypal.com/signin',               'domain': 'paypal'},
    'google':    {'url': 'https://accounts.google.com/signin/v2/identifier', 'domain': 'google'},
    'microsoft': {'url': 'https://login.microsoftonline.com',            'domain': 'microsoft'},
    'apple':     {'url': 'https://appleid.apple.com',                    'domain': 'apple'},
    'facebook':  {'url': 'https://www.facebook.com/login',               'domain': 'facebook'},
    'amazon':    {'url': 'https://www.amazon.com/ap/signin',             'domain': 'amazon'},
    'netflix':   {'url': 'https://www.netflix.com/login',                'domain': 'netflix'},
    'instagram': {'url': 'https://www.instagram.com/accounts/login/',    'domain': 'instagram'},
    'linkedin':  {'url': 'https://www.linkedin.com/login',               'domain': 'linkedin'},
    'twitter':   {'url': 'https://twitter.com/i/flow/login',             'domain': 'twitter'},
}

OUT_FILE = os.path.join(os.path.dirname(__file__), 'data', 'brand_hashes.json')
HEADERS  = {
    'User-Agent': (
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
        'AppleWebKit/537.36 (KHTML, like Gecko) '
        'Chrome/120.0.0.0 Safari/537.36'
    )
}


def _get_og_image(html: str, base_url: str, session: requests.Session):
    """Try to fetch the OG:image from a page and return a PIL Image."""
    # Try og:image meta tag (two attribute orderings)
    for pattern in [
        r'property=["\']og:image["\'][^>]+content=["\']([^"\']+)["\']',
        r'content=["\']([^"\']+)["\'][^>]+property=["\']og:image["\']',
    ]:
        m = re.search(pattern, html, re.I)
        if m:
            img_url = m.group(1)
            if img_url.startswith('//'):
                img_url = 'https:' + img_url
            elif img_url.startswith('/'):
                from urllib.parse import urljoin
                img_url = urljoin(base_url, img_url)
            try:
                r = session.get(img_url, timeout=10, headers=HEADERS)
                r.raise_for_status()
                return Image.open(BytesIO(r.content)).convert('RGB')
            except Exception:
                pass
    return None


def main():
    os.makedirs(os.path.dirname(OUT_FILE), exist_ok=True)

    existing = {}
    if os.path.exists(OUT_FILE):
        try:
            with open(OUT_FILE) as f:
                existing = json.load(f)
            logger.info(f"Loaded {len(existing)} existing hashes from {OUT_FILE}")
        except Exception:
            pass

    hashes  = dict(existing)
    session = requests.Session()
    success = 0

    for brand, info in BRAND_PAGES.items():
        logger.info(f"\nProcessing [{brand}]  {info['url']}")
        try:
            r = session.get(info['url'], timeout=15, headers=HEADERS, allow_redirects=True)
            img = _get_og_image(r.text, info['url'], session)

            if img is None:
                logger.warning(f"  No OG image found for {brand} — skipping.")
                continue

            h = str(imagehash.phash(img))
            hashes[brand] = {'hash': h, 'domain': info['domain'], 'source': info['url']}
            logger.info(f"  ✓  hash={h}")
            success += 1
            time.sleep(1.0)   # be polite

        except Exception as exc:
            logger.warning(f"  ✗  {exc}")

    with open(OUT_FILE, 'w', encoding='utf-8') as f:
        json.dump(hashes, f, indent=2)

    logger.info(f"\n[Done] {success}/{len(BRAND_PAGES)} brands hashed → {OUT_FILE}")
    if success == 0:
        logger.warning("No hashes generated. Visual similarity detection will be inactive.")
    else:
        logger.info("Visual similarity detection is now active.")


if __name__ == '__main__':
    main()
