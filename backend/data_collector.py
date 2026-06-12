"""
PhishGuard – Dataset collector
================================
Downloads phishing URLs from multiple threat feeds and legitimate URLs from
the Tranco top-1M list, then saves a balanced CSV to data/dataset.csv.

Sources:
  Phishing  → PhishTank (verified), OpenPhish (live feed), URLhaus (abuse.ch)
  Legitimate → Tranco top-1M  +  Majestic Million (more diverse, fewer US-centric)

Usage:
    py -3 data_collector.py
    py -3 data_collector.py --phishing 8000 --legit 8000
"""
import os
import csv
import io
import time
import random
import zipfile
import argparse
import logging

try:
    import requests
except ImportError:
    raise SystemExit("requests not installed: pip install requests")

logging.basicConfig(level=logging.INFO, format='%(message)s')
logger = logging.getLogger(__name__)

DATA_DIR = os.path.join(os.path.dirname(__file__), 'data')
OUT_FILE = os.path.join(DATA_DIR, 'dataset.csv')

HEADERS  = {'User-Agent': 'PhishGuard/2.0 Dataset Collector'}

# Feed URLs
PHISHTANK_URL  = 'http://data.phishtank.com/data/online-valid.csv'
OPENPHISH_URL  = 'https://openphish.com/feed.txt'
URLHAUS_URL    = 'https://urlhaus.abuse.ch/downloads/text_online/'
TRANCO_URL     = 'https://tranco-list.eu/top-1m.csv.zip'
MAJESTIC_URL   = 'https://downloads.majestic.com/majestic_million.csv'


# ---------------------------------------------------------------------------
# Phishing sources
# ---------------------------------------------------------------------------

def fetch_phishtank(limit: int) -> list:
    logger.info(f"[PhishTank] Fetching up to {limit} URLs…")
    try:
        r = requests.get(PHISHTANK_URL, timeout=60, headers=HEADERS)
        r.raise_for_status()
        reader = csv.DictReader(io.StringIO(r.text))
        urls = [
            row['url'].strip()
            for row in reader
            if row.get('url', '').startswith('http')
        ][:limit]
        logger.info(f"[PhishTank] Got {len(urls):,}")
        return urls
    except Exception as e:
        logger.warning(f"[PhishTank] Failed: {e}  (may require free registration)")
        return []


def fetch_openphish(limit: int) -> list:
    logger.info(f"[OpenPhish] Fetching up to {limit} URLs…")
    try:
        r = requests.get(OPENPHISH_URL, timeout=30, headers=HEADERS)
        r.raise_for_status()
        urls = [
            line.strip()
            for line in r.text.splitlines()
            if line.strip().startswith('http')
        ][:limit]
        logger.info(f"[OpenPhish] Got {len(urls):,}")
        return urls
    except Exception as e:
        logger.warning(f"[OpenPhish] Failed: {e}")
        return []


def fetch_urlhaus(limit: int) -> list:
    logger.info(f"[URLhaus] Fetching up to {limit} URLs…")
    try:
        r = requests.get(URLHAUS_URL, timeout=30, headers=HEADERS)
        r.raise_for_status()
        urls = [
            line.strip()
            for line in r.text.splitlines()
            if line.strip().startswith('http') and not line.startswith('#')
        ][:limit]
        logger.info(f"[URLhaus] Got {len(urls):,}")
        return urls
    except Exception as e:
        logger.warning(f"[URLhaus] Failed: {e}")
        return []


# ---------------------------------------------------------------------------
# Legitimate sources
# ---------------------------------------------------------------------------

def fetch_tranco(limit: int) -> list:
    logger.info(f"[Tranco] Fetching top-{limit} list…")
    try:
        r = requests.get(TRANCO_URL, timeout=120, headers=HEADERS)
        r.raise_for_status()
        z     = zipfile.ZipFile(io.BytesIO(r.content))
        lines = z.read(z.namelist()[0]).decode('utf-8').splitlines()
        urls  = []
        for line in lines:
            parts = line.split(',')
            if len(parts) >= 2:
                urls.append(f"https://{parts[1].strip()}")
            if len(urls) >= limit:
                break
        logger.info(f"[Tranco] Got {len(urls):,}")
        return urls
    except Exception as e:
        logger.warning(f"[Tranco] Failed: {e}")
        return []


def fetch_majestic(limit: int) -> list:
    logger.info(f"[Majestic] Fetching top-{limit} list…")
    try:
        r = requests.get(MAJESTIC_URL, timeout=120, headers=HEADERS)
        r.raise_for_status()
        reader = csv.DictReader(io.StringIO(r.text))
        urls   = []
        for row in reader:
            domain = (row.get('Domain') or '').strip()
            if domain:
                urls.append(f"https://{domain}")
            if len(urls) >= limit:
                break
        logger.info(f"[Majestic] Got {len(urls):,}")
        return urls
    except Exception as e:
        logger.warning(f"[Majestic] Failed: {e}")
        return []


# ---------------------------------------------------------------------------
# Save
# ---------------------------------------------------------------------------

def save_dataset(phishing: list, legit: list) -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    rows = [(u, 1) for u in phishing] + [(u, 0) for u in legit]
    random.shuffle(rows)
    with open(OUT_FILE, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['url', 'label'])
        writer.writerows(rows)
    logger.info(f"\n[Saved] {len(rows):,} rows → {OUT_FILE}")
    logger.info(f"  Phishing:   {len(phishing):,}")
    logger.info(f"  Legitimate: {len(legit):,}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description='PhishGuard dataset collector')
    parser.add_argument('--phishing', type=int, default=6000,
                        help='Total phishing URLs to collect (split across feeds)')
    parser.add_argument('--legit',    type=int, default=6000,
                        help='Total legitimate URLs (split across Tranco + Majestic)')
    args = parser.parse_args()

    per_phish_feed = args.phishing // 3

    # --- Phishing ---
    phishing: list = []
    phishing += fetch_openphish(per_phish_feed)
    phishing += fetch_urlhaus(per_phish_feed)
    if len(phishing) < args.phishing:
        phishing += fetch_phishtank(args.phishing - len(phishing))
    phishing = list(dict.fromkeys(phishing))[:args.phishing]   # deduplicate

    if not phishing:
        logger.error("No phishing URLs collected — all feeds failed. Check your connection.")

    # --- Legitimate ---
    per_legit_feed = args.legit // 2
    legit: list = []
    legit += fetch_tranco(per_legit_feed)
    legit += fetch_majestic(per_legit_feed)
    legit = list(dict.fromkeys(legit))[:args.legit]

    if not legit:
        logger.warning("No legitimate URLs — using placeholders.")
        legit = [f"https://example{i}.com" for i in range(args.legit)]

    if not phishing and not legit:
        logger.error("Nothing to save. Check network connectivity.")
        return

    save_dataset(phishing, legit)
    logger.info("\nNext: py -3 train_model.py")


if __name__ == '__main__':
    main()
