'use strict';

const VERDICT_CONFIG = {
  phishing:   { icon: '&#10060;', text: 'PHISHING DETECTED', cls: 'phishing' },
  suspicious: { icon: '&#9888;',  text: 'SUSPICIOUS',        cls: 'suspicious' },
  legitimate: { icon: '&#10003;', text: 'SAFE',              cls: 'legitimate' },
};

// ---------------------------------------------------------------------------
// State renderers
// ---------------------------------------------------------------------------

function showLoading() {
  document.getElementById('loading').classList.remove('hidden');
  document.getElementById('result').classList.add('hidden');
  document.getElementById('error-state').classList.add('hidden');
}

function showError(msg) {
  document.getElementById('loading').classList.add('hidden');
  document.getElementById('result').classList.add('hidden');
  document.getElementById('error-state').classList.remove('hidden');
  document.getElementById('error-message').textContent = msg || 'Unknown error';
}

function showResult(data) {
  _currentData = data;
  document.getElementById('loading').classList.add('hidden');
  document.getElementById('error-state').classList.add('hidden');
  document.getElementById('result').classList.remove('hidden');
  // Reset feedback state
  document.getElementById('feedback-yes').disabled = false;
  document.getElementById('feedback-no').disabled  = false;
  document.getElementById('feedback-thanks').classList.add('hidden');

  const cfg = VERDICT_CONFIG[data.verdict] || { icon: '?', text: 'UNKNOWN', cls: 'suspicious' };

  // Verdict badge
  const badge = document.getElementById('verdict-badge');
  badge.className = 'verdict-badge ' + cfg.cls;
  document.getElementById('verdict-icon').innerHTML = cfg.icon;
  document.getElementById('verdict-text').textContent = cfg.text;

  // Confidence + risk score
  const pct = n => Math.round(n * 100) + '%';
  document.getElementById('confidence-value').textContent =
    typeof data.confidence === 'number' ? pct(data.confidence) : 'N/A';

  const riskPct = typeof data.phishing_probability === 'number'
    ? Math.round(data.phishing_probability * 100) : 0;
  document.getElementById('score-value').textContent = riskPct + '%';

  // Score bar
  const bar = document.getElementById('score-bar');
  bar.style.width = riskPct + '%';
  bar.className = 'score-bar ' + cfg.cls;

  // URL display
  const urlDisplay = document.getElementById('url-display');
  try {
    const p = new URL(data.url || '');
    urlDisplay.textContent = p.hostname + (p.pathname !== '/' ? p.pathname : '');
  } catch (_) {
    urlDisplay.textContent = data.url || '';
  }

  // ── Threat Breakdown ──
  renderThreatBreakdown(data.top_signals || [], cfg.cls);

  // ── Suspicious flags ──
  const flagsSection = document.getElementById('flags-section');
  const flagsList    = document.getElementById('flags-list');
  const flags = data.suspicious_flags || [];
  if (flags.length > 0) {
    flagsList.innerHTML = '';
    flags.forEach(f => {
      const li = document.createElement('li');
      li.textContent = f;
      flagsList.appendChild(li);
    });
    flagsSection.classList.remove('hidden');
  } else {
    flagsSection.classList.add('hidden');
  }

  // ── Score breakdown ──
  const bd = data.score_breakdown || {};
  document.getElementById('bd-ml-score').textContent    = pct(bd.ml_score ?? 0);
  document.getElementById('bd-final-score').textContent = pct(bd.final_score ?? data.phishing_probability ?? 0);

  const rulesContainer = document.getElementById('bd-hard-rules');
  rulesContainer.innerHTML = '';
  (bd.hard_rules_applied || []).forEach(rule => {
    const row = document.createElement('div');
    row.className = 'bd-row bd-rule';
    const delta = rule.after - rule.before;
    const sign  = delta >= 0 ? '+' : '';
    row.innerHTML = `
      <span class="bd-label">&#8680; ${rule.rule}</span>
      <span class="bd-val">${sign}${Math.round(delta * 100)}%</span>`;
    rulesContainer.appendChild(row);
  });

  // ── URL checks ──
  renderChecks('url-checks-list', data.url_checks || []);

  // ── Page checks ──
  const pageChecks = data.page_checks || [];
  if (pageChecks.length > 0) {
    document.getElementById('page-checks-section').classList.remove('hidden');
    document.getElementById('no-page-data').classList.add('hidden');
    renderChecks('page-checks-list', pageChecks);
  } else {
    document.getElementById('page-checks-section').classList.add('hidden');
    document.getElementById('no-page-data').classList.remove('hidden');
  }
}

// ---------------------------------------------------------------------------
// Threat Breakdown chart
// ---------------------------------------------------------------------------

function renderThreatBreakdown(signals, verdictCls) {
  const section = document.getElementById('threat-breakdown');
  const container = document.getElementById('breakdown-bars');
  container.innerHTML = '';

  if (!signals || signals.length === 0) {
    section.classList.add('hidden');
    return;
  }

  section.classList.remove('hidden');
  signals.forEach(({ label, pct }) => {
    const row = document.createElement('div');
    row.className = 'breakdown-bar-row';
    row.innerHTML = `
      <div class="breakdown-bar-label">
        <span>${label}</span>
        <span class="bd-pct">${pct}%</span>
      </div>
      <div class="breakdown-bar-track">
        <div class="breakdown-bar-fill ${verdictCls}" style="width:${pct}%"></div>
      </div>`;
    container.appendChild(row);
  });
}

// ---------------------------------------------------------------------------
// Checklist helper
// ---------------------------------------------------------------------------

function renderChecks(listId, checks) {
  const list = document.getElementById(listId);
  list.innerHTML = '';
  checks.forEach(({ label, pass }) => {
    const li = document.createElement('li');
    li.className = 'check-item ' + (pass ? 'pass' : 'fail');
    li.innerHTML = `<span class="check-icon">${pass ? '&#10003;' : '&#10007;'}</span><span>${label}</span>`;
    list.appendChild(li);
  });
}

// ---------------------------------------------------------------------------
// Feedback buttons
// ---------------------------------------------------------------------------

let _currentData = null;

async function sendFeedback(correct) {
  if (!_currentData) return;
  const btnYes = document.getElementById('feedback-yes');
  const btnNo  = document.getElementById('feedback-no');
  btnYes.disabled = true;
  btnNo.disabled  = true;

  try {
    await fetch('http://localhost:8000/feedback', {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        url:     _currentData.url     || '',
        verdict: _currentData.verdict || '',
        correct,
        comment: '',
      }),
    });
  } catch (_) {}

  document.getElementById('feedback-thanks').classList.remove('hidden');
}

document.getElementById('feedback-yes').addEventListener('click', () => sendFeedback(true));
document.getElementById('feedback-no').addEventListener('click',  () => sendFeedback(false));

// ---------------------------------------------------------------------------
// Toggle details
// ---------------------------------------------------------------------------

document.getElementById('toggle-details').addEventListener('click', () => {
  const panel = document.getElementById('details-panel');
  const btn   = document.getElementById('toggle-details');
  const open  = !panel.classList.contains('hidden');
  panel.classList.toggle('hidden', open);
  btn.innerHTML = open
    ? 'Show full analysis &#9660;'
    : 'Hide full analysis &#9650;';
});

// ---------------------------------------------------------------------------
// Load result for current tab
// ---------------------------------------------------------------------------

async function loadCurrentTabResult() {
  showLoading();
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab) { showError('No active tab found.'); return; }

  const key    = `tab_${tab.id}`;
  const stored = await chrome.storage.local.get(key);
  const data   = stored[key];

  if (!data)              { showLoading(); return; }
  if (data.verdict === 'error') showError(data.error);
  else                    showResult(data);
}

// ---------------------------------------------------------------------------
// Re-check
// ---------------------------------------------------------------------------

document.getElementById('check-again').addEventListener('click', async (e) => {
  e.preventDefault();
  showLoading();

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab) return;

  await chrome.storage.local.remove(`tab_${tab.id}`);
  try {
    await chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ['content.js'] });
  } catch (_) {
    showError('Could not re-run analysis on this page.');
    return;
  }

  let attempts = 0;
  const poll = setInterval(async () => {
    const stored = await chrome.storage.local.get(`tab_${tab.id}`);
    const data   = stored[`tab_${tab.id}`];
    if (data) {
      clearInterval(poll);
      data.verdict === 'error' ? showError(data.error) : showResult(data);
    }
    if (++attempts > 20) {
      clearInterval(poll);
      showError('Analysis timed out. Is the backend running?');
    }
  }, 500);
});

loadCurrentTabResult();
