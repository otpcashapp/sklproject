"""
PhishGuard – Visual similarity detection via perceptual hashing.

How it works:
  1. Run  py -3 generate_brand_hashes.py  once to build data/brand_hashes.json.
  2. When the extension sends a page screenshot, compare its pHash against stored
     brand reference hashes.  A small Hamming distance + domain mismatch = phishing.

Requires:  pip install Pillow imagehash
"""
import os
import json
import base64
import logging
from io import BytesIO

from config import VISUAL_HASH_MAX_DISTANCE, VISUAL_HASH_FILE

logger = logging.getLogger(__name__)

try:
    from PIL import Image
    import imagehash
    HAS_IMAGEHASH = True
except ImportError:
    HAS_IMAGEHASH = False
    logger.warning("[Visual] Pillow/imagehash not installed — visual similarity disabled. "
                   "Run: pip install Pillow imagehash")

_HASH_FILE    = os.path.join(os.path.dirname(__file__), VISUAL_HASH_FILE)
_brand_hashes: dict = {}   # brand → {'hash': str, 'domain': str}


def load_hashes() -> None:
    global _brand_hashes
    if not os.path.exists(_HASH_FILE):
        logger.info("[Visual] No brand hash file — run generate_brand_hashes.py to enable.")
        return
    try:
        with open(_HASH_FILE, 'r', encoding='utf-8') as f:
            _brand_hashes = json.load(f)
        logger.info(f"[Visual] Loaded {len(_brand_hashes)} brand reference hashes.")
    except Exception as exc:
        logger.warning(f"[Visual] Could not load brand hashes: {exc}")


def compare_screenshot(screenshot_b64: str, registered_domain: str) -> dict:
    """
    Compare a base64-encoded JPEG/PNG screenshot against stored brand hashes.

    Returns:
        {
            'match':    bool,
            'brand':    str | None,   # matched brand name
            'distance': int,          # Hamming distance (0 = identical)
        }
    """
    if not HAS_IMAGEHASH or not _brand_hashes:
        return {'match': False, 'brand': None, 'distance': 999}

    try:
        # Strip data-URI prefix if present  (data:image/jpeg;base64,...)
        if ',' in screenshot_b64:
            screenshot_b64 = screenshot_b64.split(',', 1)[1]
        img   = Image.open(BytesIO(base64.b64decode(screenshot_b64))).convert('RGB')
        phash = imagehash.phash(img)
    except Exception as exc:
        logger.debug(f"[Visual] Decode error: {exc}")
        return {'match': False, 'brand': None, 'distance': 999}

    best_brand = None
    best_dist  = 999

    for brand, info in _brand_hashes.items():
        # Skip: if the user is actually ON the brand's real domain
        if info.get('domain') == registered_domain:
            continue
        try:
            ref_dist = imagehash.hex_to_hash(info['hash']) - phash
            if ref_dist < best_dist:
                best_dist  = ref_dist
                best_brand = brand
        except Exception:
            continue

    matched = best_dist <= VISUAL_HASH_MAX_DISTANCE
    return {
        'match':    matched,
        'brand':    best_brand if matched else None,
        'distance': best_dist,
    }
