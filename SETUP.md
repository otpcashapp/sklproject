# PhishGuard - Setup Guide

## Project Structure

```
phishing-detector/
├── extension/          <- Chrome/Edge browser extension
│   ├── manifest.json
│   ├── background.js   <- Service worker (calls backend API)
│   ├── content.js      <- Extracts page features from DOM
│   ├── popup.html/js/css  <- Extension popup UI
│   └── icons/          <- Add icon16.png, icon48.png, icon128.png here
│
└── backend/            <- Python ML backend
    ├── app.py          <- FastAPI server (port 5000)
    ├── feature_extractor.py  <- URL + page feature extraction
    ├── train_model.py  <- Train Random Forest + XGBoost
    ├── data_collector.py     <- Download dataset from PhishTank/Tranco
    ├── requirements.txt
    ├── data/           <- Put your dataset.csv here
    └── model/          <- Trained model saved here automatically
```

---

## Step 1 — Set up the Python backend

```bash
cd backend

# Create a virtual environment (recommended)
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # Linux/Mac

# Install dependencies
pip install -r requirements.txt
```

---

## Step 2 — Get a dataset

**Option A (recommended):** Download from Kaggle
- Go to: https://www.kaggle.com/datasets/eswarchandt/phishing-website-detector
- Download and save as `backend/data/dataset.csv`
- Columns needed: `url`, `label` (0 = legitimate, 1 = phishing)

**Option B:** Run the automated collector
```bash
python data_collector.py
```

---

## Step 3 — Train the model

```bash
cd backend
python train_model.py
```

This will:
- Extract URL features from every entry in the dataset
- Train both Random Forest and XGBoost
- Print accuracy, ROC-AUC, and confusion matrix for each
- Save the best model to `backend/model/phishing_model.pkl`

Expected accuracy: 95–99% on most phishing URL datasets.

---

## Step 4 — Start the backend server

```bash
cd backend
uvicorn app:app --port 5000 --reload
```

Test it:
```
http://localhost:5000/health
http://localhost:5000/docs    <- Interactive API docs (Swagger UI)
```

---

## Step 5 — Load the extension in Chrome/Edge

1. Open Chrome and go to `chrome://extensions/`
2. Enable **Developer mode** (top-right toggle)
3. Click **Load unpacked**
4. Select the `extension/` folder
5. The PhishGuard icon appears in your toolbar

**Note:** You need PNG icon files in `extension/icons/`:
- `icon16.png` (16×16 px)
- `icon48.png` (48×48 px)
- `icon128.png` (128×128 px)

You can create simple icons with any image editor, or generate them:
```bash
# With Pillow installed:
python -c "
from PIL import Image, ImageDraw
for size in [16, 48, 128]:
    img = Image.new('RGB', (size, size), '#1e293b')
    d = ImageDraw.Draw(img)
    d.ellipse([size//8, size//8, 7*size//8, 7*size//8], fill='#3b82f6')
    img.save(f'extension/icons/icon{size}.png')
print('Icons created.')
"
```

---

## Usage

1. Make sure the Python backend is running (`uvicorn app:app --port 5000`)
2. Navigate to any website in Chrome
3. The extension badge turns:
   - **Green ✓** = Safe (legitimate)
   - **Red !** = Phishing detected
   - **Yellow ?** = Suspicious
4. Click the extension icon to see details, confidence score, and which signals triggered

---

## How it works

```
User visits URL
      │
      ▼
content.js extracts HTML features (iframes, forms, links, scripts...)
      │
      ▼
background.js sends URL + page features → Python API (localhost:5000)
      │
      ▼
feature_extractor.py builds a 30-feature vector (19 URL + 11 page features)
      │
      ▼
Random Forest / XGBoost predicts: phishing | suspicious | legitimate
      │
      ▼
Badge + popup updated with verdict + confidence + explanation
```

### Features used (30 total)

**URL features (19):**
url_length, domain_length, path_length, has_ip, has_at_symbol,
has_double_slash_in_path, has_dash_in_domain, num_dots, num_subdomains,
has_https, num_digits, num_special_chars, has_suspicious_words,
num_query_params, has_port, suspicious_tld, url_entropy, num_slashes,
has_hex_encoding

**Page features (11):**
num_iframes, num_hidden_iframes, external_link_ratio, has_password_input,
num_forms, num_forms_external_action, has_right_click_disabled,
num_hidden_elements, num_external_scripts, has_favicon, num_meta_redirects
