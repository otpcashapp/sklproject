# Dataset Instructions

Place your dataset CSV here as `dataset.csv`.

The file must have two columns:
```
url,label
https://google.com,0
http://192.168.1.1/paypal-login,1
```
- **label 0** = legitimate website
- **label 1** = phishing website

---

## Where to download a dataset

### Option A — Kaggle (Recommended, ~88k URLs)
1. Go to: https://www.kaggle.com/datasets/eswarchandt/phishing-website-detector
2. Download and extract. Rename the file to `dataset.csv` and place it here.

### Option B — Kaggle Web Page Phishing Dataset
1. Go to: https://www.kaggle.com/datasets/shashwatwork/web-page-phishing-detection-dataset
2. The file has columns `url` and `status` (phishing / legitimate). The training script handles both formats.

### Option C — PhishTank + Tranco (automated)
Run the data collector script (requires internet access):
```
cd backend
python data_collector.py
```
This downloads recent phishing URLs from PhishTank and legitimate URLs from the Tranco top-1M list.
