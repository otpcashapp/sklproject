const API_URL          = 'http://localhost:8000/predict';
const API_HEALTH       = 'http://localhost:8000/health';
const API_VISUAL_CHECK = 'http://localhost:8000/visual-check';
const API_FEEDBACK     = 'http://localhost:8000/feedback';

// ── Redirect chain tracking ───────────────────────────────────────────────────
// Count how many server/client redirects occurred before the final page loaded.
const _redirectCounts = {};   // tabId → count

chrome.webNavigation.onBeforeNavigate.addListener(details => {
  if (details.frameId !== 0) return;
  // Reset on fresh navigation (not a redirect)
  if (!_redirectCounts[details.tabId]) {
    _redirectCounts[details.tabId] = 0;
  }
});

chrome.webNavigation.onCommitted.addListener(details => {
  if (details.frameId !== 0) return;
  const qualifiers = details.transitionQualifiers || [];
  if (qualifiers.includes('server_redirect') || qualifiers.includes('client_redirect')) {
    _redirectCounts[details.tabId] = (_redirectCounts[details.tabId] || 0) + 1;
  }
});

// Reset redirect count on tab close
chrome.tabs.onRemoved.addListener(tabId => {
  chrome.storage.local.remove(`tab_${tabId}`);
  delete _redirectCounts[tabId];
});

// ── Message listener (PAGE_FEATURES from content.js) ─────────────────────────
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'PAGE_FEATURES' && sender.tab) {
    const tabId    = sender.tab.id;
    const features = {
      ...message.features,
      redirect_count: _redirectCounts[tabId] || 0,
    };
    setBadgeLoading(tabId);
    analyzeUrl(message.url, features, tabId);
    sendResponse({ received: true });
  }
  return true;
});

// ── Core analysis ─────────────────────────────────────────────────────────────
async function analyzeUrl(url, pageFeatures, tabId) {
  if (!url || !url.startsWith('http')) {
    clearBadge(tabId);
    return;
  }

  try {
    const controller = new AbortController();
    const timer      = setTimeout(() => controller.abort(), 10000);

    const response = await fetch(API_URL, {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ url, page_features: pageFeatures }),
      signal:  controller.signal,
    });
    clearTimeout(timer);

    if (!response.ok) throw new Error(`API returned ${response.status}`);
    const result = await response.json();

    await chrome.storage.local.set({
      [`tab_${tabId}`]: { ...result, url, timestamp: Date.now(), error: null },
    });
    updateBadge(tabId, result.verdict);

    // Full-page warning for high-confidence phishing
    if (result.phishing_probability >= 0.90) {
      chrome.scripting.executeScript({
        target: { tabId },
        func:   injectPhishingWarning,
        args:   [result.suspicious_flags || []],
      }).catch(() => {});
    }

    // Visual similarity check when page has a password field and score is moderate+
    if (
      pageFeatures.has_password_input &&
      result.phishing_probability >= 0.30 &&
      result.verdict !== 'legitimate'
    ) {
      captureAndVisualCheck(tabId, url, result);
    }

  } catch (err) {
    console.error('[PhishGuard] API error:', err.message);
    await chrome.storage.local.set({
      [`tab_${tabId}`]: {
        verdict:   'error',
        error:     'Cannot reach PhishGuard backend. Is the Python server running?',
        url,
        timestamp: Date.now(),
      },
    });
    setBadgeError(tabId);
  }
}

// ── Visual similarity check ───────────────────────────────────────────────────
async function captureAndVisualCheck(tabId, url, existingResult) {
  try {
    const dataUrl = await chrome.tabs.captureVisibleTab(null, {
      format:  'jpeg',
      quality: 50,   // low quality is fine for perceptual hashing
    });

    const res = await fetch(API_VISUAL_CHECK, {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ url, screenshot: dataUrl }),
    });
    if (!res.ok) return;

    const visual = await res.json();
    if (visual.match) {
      // Merge visual result into stored data so popup can display it
      const stored = await chrome.storage.local.get(`tab_${tabId}`);
      const entry  = stored[`tab_${tabId}`] || existingResult;
      entry.visual_match = visual;
      entry.suspicious_flags = [
        `Visually resembles ${visual.brand}'s login page (hash distance: ${visual.distance})`,
        ...(entry.suspicious_flags || []),
      ];
      await chrome.storage.local.set({ [`tab_${tabId}`]: entry });
      // Bump badge to phishing if it was only suspicious
      if (entry.verdict === 'suspicious') {
        chrome.action.setBadgeText({ tabId, text: '!' });
        chrome.action.setBadgeBackgroundColor({ tabId, color: '#dc2626' });
      }
    }
  } catch (_) {
    // captureVisibleTab may fail on some pages — safe to ignore
  }
}

// ── Badge helpers ─────────────────────────────────────────────────────────────
function updateBadge(tabId, verdict) {
  const cfg = {
    phishing:   { text: '!', color: '#dc2626' },
    suspicious: { text: '?', color: '#d97706' },
    legitimate: { text: '✓', color: '#16a34a' },
  }[verdict] || { text: '-', color: '#6b7280' };
  chrome.action.setBadgeText({ tabId, text: cfg.text });
  chrome.action.setBadgeBackgroundColor({ tabId, color: cfg.color });
}

function setBadgeLoading(tabId) {
  chrome.action.setBadgeText({ tabId, text: '···' });
  chrome.action.setBadgeBackgroundColor({ tabId, color: '#6b7280' });
}

function setBadgeError(tabId) {
  chrome.action.setBadgeText({ tabId, text: 'ERR' });
  chrome.action.setBadgeBackgroundColor({ tabId, color: '#6b7280' });
}

function clearBadge(tabId) {
  chrome.action.setBadgeText({ tabId, text: '' });
}

// ── Full-page phishing warning overlay ───────────────────────────────────────
function injectPhishingWarning(flags) {
  if (document.getElementById('phishguard-overlay')) return;

  const overlay = document.createElement('div');
  overlay.id = 'phishguard-overlay';
  overlay.style.cssText = [
    'position:fixed', 'inset:0', 'z-index:2147483647',
    'background:rgba(180,0,0,0.97)', 'color:#fff',
    'display:flex', 'flex-direction:column',
    'align-items:center', 'justify-content:center',
    'font-family:system-ui,sans-serif', 'padding:32px',
    'box-sizing:border-box', 'text-align:center',
  ].join(';');

  const flagsHtml = flags.length
    ? `<ul style="text-align:left;margin:16px auto;max-width:480px;line-height:1.8">${
        flags.map(f => `<li>${f}</li>`).join('')
      }</ul>`
    : '';

  overlay.innerHTML = `
    <div style="font-size:64px">&#9888;</div>
    <h1 style="font-size:28px;margin:12px 0">Phishing Site Detected</h1>
    <p style="font-size:15px;max-width:480px;opacity:.9">
      PhishGuard has blocked this page because it is highly likely to be a phishing site
      designed to steal your personal information.
    </p>
    ${flagsHtml}
    <div style="margin-top:24px;display:flex;gap:16px;flex-wrap:wrap;justify-content:center">
      <button id="phishguard-back"
        style="padding:12px 28px;background:#fff;color:#b00;border:none;border-radius:6px;font-size:15px;font-weight:700;cursor:pointer">
        &#8592; Go Back to Safety
      </button>
      <button id="phishguard-dismiss"
        style="padding:12px 28px;background:transparent;color:#fff;border:2px solid rgba(255,255,255,.5);border-radius:6px;font-size:13px;cursor:pointer">
        I understand the risk, proceed anyway
      </button>
    </div>`;

  document.body.appendChild(overlay);
  document.getElementById('phishguard-back').onclick    = () => history.back();
  document.getElementById('phishguard-dismiss').onclick = () => overlay.remove();
}

// ── Fallback: URL-only analysis when content.js doesn't fire ─────────────────
chrome.webNavigation.onCompleted.addListener(details => {
  if (details.frameId !== 0) return;
  const tabId = details.tabId;
  setBadgeLoading(tabId);

  setTimeout(async () => {
    const stored = await chrome.storage.local.get(`tab_${tabId}`);
    const entry  = stored[`tab_${tabId}`];
    if (!entry || Date.now() - entry.timestamp > 4000) {
      const tabs = await chrome.tabs.query({ active: true });
      const tab  = tabs.find(t => t.id === tabId);
      if (tab && tab.url && tab.url.startsWith('http')) {
        analyzeUrl(tab.url, { redirect_count: _redirectCounts[tabId] || 0 }, tabId);
      }
    }
  }, 5000);
});
