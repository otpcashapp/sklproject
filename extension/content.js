(function () {
  'use strict';
  if (!window.location.href.startsWith('http')) return;

  function extractPageFeatures() {
    const currentDomain = window.location.hostname;

    // ── iFrames ──────────────────────────────────────────────────────────────
    const iframes          = Array.from(document.querySelectorAll('iframe'));
    const numHiddenIframes = iframes.filter(f =>
      f.style.display     === 'none' ||
      f.style.visibility  === 'hidden' ||
      f.getAttribute('width')  === '0' ||
      f.getAttribute('height') === '0'
    ).length;

    // ── Links ─────────────────────────────────────────────────────────────────
    const links = Array.from(document.querySelectorAll('a[href]'));
    let ext = 0, int_ = 0;
    links.forEach(a => {
      try {
        if (!a.href.startsWith('http')) return;
        new URL(a.href).hostname === currentDomain ? int_++ : ext++;
      } catch (_) {}
    });
    const totalLinks        = ext + int_;
    const externalLinkRatio = totalLinks > 0
      ? parseFloat((ext / totalLinks).toFixed(4)) : 0;

    // ── Forms ─────────────────────────────────────────────────────────────────
    const forms                = Array.from(document.querySelectorAll('form'));
    let numFormsExternalAction = 0;
    let hasFormTargetBlank     = 0;
    let hasAutocompleteOff     = 0;

    forms.forEach(form => {
      try {
        if (form.action && form.action.startsWith('http')) {
          if (new URL(form.action).hostname !== currentDomain)
            numFormsExternalAction++;
        }
        if (form.getAttribute('target') === '_blank')
          hasFormTargetBlank = 1;
        // Only flag autocomplete=off when a password field is present
        if (form.querySelector('input[type="password"]')) {
          if (form.getAttribute('autocomplete') === 'off' ||
              form.querySelector('input[autocomplete="off"]'))
            hasAutocompleteOff = 1;
        }
      } catch (_) {}
    });

    // ── Password input ────────────────────────────────────────────────────────
    const hasPasswordInput =
      document.querySelectorAll('input[type="password"]').length > 0 ? 1 : 0;

    // ── Right-click disabled ──────────────────────────────────────────────────
    const bodyHTML              = document.body ? document.body.innerHTML : '';
    const hasRightClickDisabled = (
      bodyHTML.includes('contextmenu') && bodyHTML.includes('return false')
    ) ? 1 : 0;

    // ── Hidden elements (capped to avoid layout thrash) ───────────────────────
    let numHiddenElements = 0;
    const allEls = document.querySelectorAll('*');
    for (let i = 0; i < Math.min(allEls.length, 500); i++) {
      const s = window.getComputedStyle(allEls[i]);
      if (s.display === 'none' || s.visibility === 'hidden') numHiddenElements++;
    }

    // ── External scripts ──────────────────────────────────────────────────────
    let numExternalScripts = 0;
    document.querySelectorAll('script[src]').forEach(s => {
      try {
        if (s.src.startsWith('http') &&
            new URL(s.src).hostname !== currentDomain)
          numExternalScripts++;
      } catch (_) {}
    });

    // ── Favicon ───────────────────────────────────────────────────────────────
    const hasFavicon =
      document.querySelector('link[rel*="icon"]') ? 1 : 0;

    // ── Meta refresh ──────────────────────────────────────────────────────────
    const numMetaRedirects =
      document.querySelectorAll('meta[http-equiv="refresh"]').length;

    // ── Invisible overlay (clickjacking detection) ────────────────────────────
    let hasInvisibleOverlay = 0;
    const W = window.innerWidth, H = window.innerHeight;
    const candidates = document.querySelectorAll('div,section,span,a');
    for (let i = 0; i < Math.min(candidates.length, 300); i++) {
      const el   = candidates[i];
      const s    = window.getComputedStyle(el);
      const rect = el.getBoundingClientRect();
      if (
        (s.position === 'fixed' || s.position === 'absolute') &&
        (parseFloat(s.opacity) < 0.05 ||
         s.visibility === 'hidden'     ||
         s.pointerEvents === 'none')   &&
        rect.width  > W * 0.7 &&
        rect.height > H * 0.7
      ) {
        hasInvisibleOverlay = 1;
        break;
      }
    }

    return {
      // String field (backend converts to title_brand_mismatch binary feature)
      page_title:                document.title || '',
      // Numeric features
      num_iframes:               iframes.length,
      num_hidden_iframes:        numHiddenIframes,
      external_link_ratio:       externalLinkRatio,
      has_password_input:        hasPasswordInput,
      num_forms:                 forms.length,
      num_forms_external_action: numFormsExternalAction,
      has_right_click_disabled:  hasRightClickDisabled,
      num_hidden_elements:       numHiddenElements,
      num_external_scripts:      numExternalScripts,
      has_favicon:               hasFavicon,
      num_meta_redirects:        numMetaRedirects,
      has_invisible_overlay:     hasInvisibleOverlay,
      has_form_target_blank:     hasFormTargetBlank,
      has_autocomplete_off:      hasAutocompleteOff,
    };
  }

  try {
    const features = extractPageFeatures();
    chrome.runtime.sendMessage({
      type: 'PAGE_FEATURES',
      url:  window.location.href,
      features,
    });
  } catch (_) {
    // Extension context invalidated during navigation — safe to ignore
  }
})();
