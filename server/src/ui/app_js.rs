//! First-party progressive-enhancement script served at `/ui/assets/app.js`.
//!
//! Security discipline:
//! - Served same-origin under `Content-Security-Policy: default-src 'none';
//!   script-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none';
//!   form-action 'self'` and `X-Content-Type-Options: nosniff`.
//! - Zero third-party dependencies, zero `eval`/`Function`, zero `innerHTML`
//!   or HTML string interpolation — all DOM updates use `textContent`,
//!   `hidden`, `disabled`, `classList`, and standard form properties.
//! - Pure progressive enhancement: every route, form, and CSRF flow works
//!   without JavaScript enabled.

pub(super) const APP_JS: &str = r#"'use strict';

(function () {
  function qs(root, sel) { return (root || document).querySelector(sel); }
  function qsa(root, sel) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }

  // 1. Page-head buttons that open a top <details> panel and focus its first field.
  qsa(document, '[data-open-panel]').forEach(function (btn) {
    btn.addEventListener('click', function (ev) {
      var id = btn.getAttribute('data-open-panel');
      var panel = id ? document.getElementById(id) : null;
      if (!panel) return;
      ev.preventDefault();
      var wasOpen = panel.open;
      panel.open = !wasOpen;
      btn.setAttribute('aria-expanded', panel.open ? 'true' : 'false');
      if (panel.open) {
        panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        var first = qs(panel, 'input:not([type="hidden"]):not([disabled]), select:not([disabled]), textarea:not([disabled])');
        if (first) first.focus();
      }
    });
  });

  // 2. Instant multi-facet search & filtering across list pages.
  qsa(document, '[data-filter-root]').forEach(function (root) {
    var items = qsa(root, '[data-filter-item]');
    if (!items.length) return;
    var queryInput = qs(root, '[data-filter-query]');
    var selects = qsa(root, '[data-filter-select]');
    var pills = qsa(root, '[data-filter-pill]');
    var toggles = qsa(root, '[data-filter-toggle]');
    var countEl = qs(root, '[data-filter-count]');
    var clearBtn = qs(root, '[data-filter-clear]');
    var emptyEl = qs(root, '[data-filter-empty]');
    var tableWrap = qs(root, '[data-filter-table]');
    var total = items.length;
    var pillState = {};

    function applyUrlParams() {
      try {
        var params = new URLSearchParams(window.location.search);
        if (queryInput && params.has('q')) {
          queryInput.value = params.get('q') || '';
        }
        ['tag', 'tier', 'source', 'client', 'outcome', 'mechanism'].forEach(function (k) {
          var v = params.get(k);
          if (!v) return;
          var matchingPill = pills.find(function (p) {
            return p.getAttribute('data-filter-pill') === k && p.getAttribute('data-filter-value') === v;
          });
          if (matchingPill) {
            pillState[k] = v;
          } else {
            var matchingSel = selects.find(function (s) {
              return s.getAttribute('data-filter-select') === k;
            });
            if (matchingSel) matchingSel.value = v;
          }
        });
      } catch (_e) { /* ignore malformed URLs */ }
    }

    function syncPillClasses() {
      pills.forEach(function (p) {
        var k = p.getAttribute('data-filter-pill');
        var v = p.getAttribute('data-filter-value') || '';
        var active = (pillState[k] || '') === v;
        p.classList.toggle('is-active', active);
        p.setAttribute('aria-pressed', active ? 'true' : 'false');
      });
    }

    function filter() {
      var q = queryInput ? queryInput.value.trim().toLowerCase() : '';
      var terms = q ? q.split(/\s+/) : [];
      var activeFilters = 0;
      if (terms.length) activeFilters++;

      var selValues = {};
      selects.forEach(function (s) {
        var k = s.getAttribute('data-filter-select');
        var v = (s.value || '').trim().toLowerCase();
        if (v) {
          selValues[k] = v;
          activeFilters++;
        }
      });

      Object.keys(pillState).forEach(function (k) {
        if (pillState[k]) activeFilters++;
      });

      var activeToggles = [];
      toggles.forEach(function (t) {
        if (t.checked) {
          activeToggles.push(t.getAttribute('data-filter-toggle'));
          activeFilters++;
        }
      });

      var shown = 0;
      items.forEach(function (row) {
        var hay = (row.getAttribute('data-search') || '').toLowerCase();
        var ok = true;
        for (var i = 0; i < terms.length; i++) {
          if (hay.indexOf(terms[i]) === -1) { ok = false; break; }
        }
        if (ok) {
          Object.keys(selValues).forEach(function (k) {
            if (!ok) return;
            var want = selValues[k];
            var raw = (row.getAttribute('data-' + k) || '').toLowerCase();
            if (k === 'tag') {
              var tags = raw ? raw.split(' ') : [];
              if (tags.indexOf(want) === -1) ok = false;
            } else if (raw !== want) {
              ok = false;
            }
          });
        }
        if (ok) {
          Object.keys(pillState).forEach(function (k) {
            if (!ok) return;
            var want = (pillState[k] || '').toLowerCase();
            if (!want) return;
            var raw = (row.getAttribute('data-' + k) || '').toLowerCase();
            if (k === 'tag') {
              var tags = raw ? raw.split(' ') : [];
              if (tags.indexOf(want) === -1) ok = false;
            } else if (raw !== want) {
              ok = false;
            }
          });
        }
        if (ok && activeToggles.length) {
          activeToggles.forEach(function (flag) {
            if (flag === 'hide-auto' && row.getAttribute('data-auto') === '1') ok = false;
          });
        }
        row.hidden = !ok;
        if (ok) shown++;
      });

      if (countEl) {
        countEl.textContent = shown === total
          ? String(total) + ' total'
          : 'Showing ' + String(shown) + ' of ' + String(total);
      }
      if (clearBtn) clearBtn.hidden = activeFilters === 0;
      if (emptyEl) emptyEl.hidden = shown > 0;
      if (tableWrap) tableWrap.hidden = shown === 0;
      syncPillClasses();
    }

    if (queryInput) queryInput.addEventListener('input', filter);
    selects.forEach(function (s) { s.addEventListener('change', filter); });
    toggles.forEach(function (t) { t.addEventListener('change', filter); });
    pills.forEach(function (p) {
      p.addEventListener('click', function () {
        var k = p.getAttribute('data-filter-pill');
        var v = p.getAttribute('data-filter-value') || '';
        pillState[k] = (pillState[k] === v) ? '' : v;
        filter();
      });
    });

    // Clicking a tag chip inside a table row toggles that tag filter directly.
    qsa(root, '[data-tag-chip]').forEach(function (chip) {
      chip.addEventListener('click', function (ev) {
        ev.preventDefault();
        var tag = chip.getAttribute('data-tag-chip') || '';
        var tagSelect = selects.find(function (s) { return s.getAttribute('data-filter-select') === 'tag'; });
        if (tagSelect) {
          tagSelect.value = (tagSelect.value === tag) ? '' : tag;
        } else {
          pillState.tag = (pillState.tag === tag) ? '' : tag;
        }
        filter();
      });
    });

    if (clearBtn) {
      clearBtn.addEventListener('click', function () {
        if (queryInput) queryInput.value = '';
        selects.forEach(function (s) { s.value = ''; });
        toggles.forEach(function (t) { t.checked = false; });
        pillState = {};
        filter();
        if (queryInput) queryInput.focus();
      });
    }

    // Keyboard shortcut: '/' focuses search, Escape clears/blurs.
    if (queryInput) {
      document.addEventListener('keydown', function (ev) {
        if (ev.key === '/' && !ev.ctrlKey && !ev.metaKey && !ev.altKey) {
          var tag = (document.activeElement && document.activeElement.tagName) || '';
          if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
          ev.preventDefault();
          queryInput.focus();
          queryInput.select();
        } else if (ev.key === 'Escape' && document.activeElement === queryInput) {
          if (queryInput.value) {
            queryInput.value = '';
            filter();
          } else {
            queryInput.blur();
          }
        }
      });
    }

    applyUrlParams();
    filter();
  });

  // 3. Conditional injection-kind fields on Add Secret, Edit Secret, and Approval storage options.
  qsa(document, '[data-injection-form]').forEach(function (form) {
    var kindSelect = qs(form, 'select[name="injection_kind"]');
    var headerWrap = qs(form, '[data-injection-header-wrap]');
    var headerLabel = qs(form, '[data-injection-header-label]');
    var headerSub = qs(form, '[data-injection-header-sub]');
    var headerInput = qs(form, 'input[name="injection_header"]');
    var scopeWrap = qs(form, '[data-injection-scope-wrap]');
    if (!kindSelect || !headerWrap) return;

    function sync() {
      var kind = kindSelect.value;
      if (kind === 'bearer') {
        headerWrap.hidden = true;
        if (scopeWrap) scopeWrap.hidden = true;
      } else if (kind === 'header') {
        headerWrap.hidden = false;
        if (headerLabel) headerLabel.textContent = 'Header name';
        if (headerSub) headerSub.textContent = 'HTTP header that carries the secret value.';
        if (headerInput) headerInput.placeholder = 'X-Api-Key';
        if (scopeWrap) scopeWrap.hidden = true;
      } else if (kind === 'basic') {
        headerWrap.hidden = false;
        if (headerLabel) headerLabel.textContent = 'Basic-auth username';
        if (headerSub) headerSub.textContent = 'Sent with the secret value as the password.';
        if (headerInput) headerInput.placeholder = 'admin';
        if (scopeWrap) scopeWrap.hidden = true;
      } else if (kind === 'aws-sigv4') {
        headerWrap.hidden = false;
        if (headerLabel) headerLabel.textContent = 'SigV4 access key ID';
        if (headerSub) headerSub.textContent = 'Public access key ID; the secret value is the secret access key.';
        if (headerInput) headerInput.placeholder = 'AKIA…';
        if (scopeWrap) scopeWrap.hidden = false;
      }
    }

    kindSelect.addEventListener('change', sync);
    sync();
  });

  // 4. Live Add-vs-Rotate detection on /ui/secrets create/rotate form.
  qsa(document, '[data-secret-save-form]').forEach(function (form) {
    var nameInput = qs(form, 'input[name="name"]');
    var statusEl = qs(form, '[data-secret-mode-status]');
    var newSettings = qs(form, '[data-new-secret-settings]');
    var submitBtn = qs(form, 'button[type="submit"]');
    if (!nameInput || !statusEl) return;

    var uiMap = {};
    var configSet = {};
    (form.getAttribute('data-ui-secrets') || '').split('\n').forEach(function (line) {
      if (!line) return;
      var idx = line.indexOf(':');
      if (idx > 0) uiMap[line.slice(idx + 1)] = line.slice(0, idx);
    });
    (form.getAttribute('data-config-secrets') || '').split('\n').forEach(function (line) {
      if (line) configSet[line] = true;
    });

    function sync() {
      var name = nameInput.value.trim();
      statusEl.className = 'mode-pill';
      if (!name) {
        statusEl.hidden = true;
        if (newSettings) newSettings.hidden = false;
        if (submitBtn) { submitBtn.disabled = false; submitBtn.textContent = 'Save'; }
        return;
      }
      statusEl.hidden = false;
      if (configSet[name]) {
        statusEl.classList.add('mode-pill-danger');
        statusEl.textContent = 'Managed by config (GitOps) — cannot be rotated from the UI';
        if (newSettings) newSettings.hidden = true;
        if (submitBtn) { submitBtn.disabled = true; submitBtn.textContent = 'Managed by config'; }
      } else if (uiMap[name]) {
        var ver = parseInt(uiMap[name], 10);
        statusEl.classList.add('mode-pill-warn');
        statusEl.textContent = 'Existing secret — saving rotates v' + ver + ' → v' + (ver + 1);
        if (newSettings) { newSettings.open = false; newSettings.hidden = true; }
        if (submitBtn) { submitBtn.disabled = false; submitBtn.textContent = 'Rotate secret'; }
      } else {
        statusEl.classList.add('mode-pill-ok');
        statusEl.textContent = 'New secret — will be created at v1';
        if (newSettings) newSettings.hidden = false;
        if (submitBtn) { submitBtn.disabled = false; submitBtn.textContent = 'Create secret'; }
      }
    }

    nameInput.addEventListener('input', sync);
    sync();
  });

  // 5. Dynamic Policy Form (Mechanism x Outcome rules, Secret/Tag mutual exclusion, live preview).
  qsa(document, '[data-policy-form]').forEach(function (form) {
    var clientSel = qs(form, 'select[name="client_name"]');
    var secretSel = qs(form, 'select[name="secret_name"]');
    var tagSel = qs(form, 'select[name="secret_tag"]');
    var mechSel = qs(form, 'select[name="mechanism"]');
    var outcomeSel = qs(form, 'select[name="outcome"]');
    var originsArea = qs(form, 'textarea[name="origins"]');
    var originsWrap = qs(form, '[data-policy-origins-wrap]');
    var originsReqBadge = qs(form, '[data-origins-required-badge]');
    var httpScopeWraps = qsa(form, '[data-policy-http-scope]');
    var previewEl = qs(form, '[data-policy-preview]');
    var ttlInput = qs(form, 'input[name="max_ttl_seconds"]');
    if (!mechSel || !outcomeSel) return;

    if (secretSel && tagSel) {
      secretSel.addEventListener('change', function () {
        if (secretSel.value) tagSel.value = '';
        sync();
      });
      tagSel.addEventListener('change', function () {
        if (tagSel.value) secretSel.value = '';
        sync();
      });
    }

    function sync() {
      var mech = mechSel.value;
      var outcome = outcomeSel.value;
      var isBrokered = mech === 'brokered';
      var usesOrigins = mech === 'brokered' || mech === 'autofill';
      var originsRequired = isBrokered && (outcome === 'auto-approve' || outcome === 'notify-only');

      if (originsWrap) {
        var hasOriginsText = originsArea && originsArea.value.trim().length > 0;
        originsWrap.hidden = !usesOrigins && !hasOriginsText;
      }
      if (originsArea) originsArea.required = originsRequired;
      if (originsReqBadge) originsReqBadge.hidden = !originsRequired;

      httpScopeWraps.forEach(function (w) {
        var inp = qs(w, 'input, textarea');
        var hasVal = inp && inp.value.trim().length > 0;
        w.hidden = !isBrokered && !hasVal;
      });

      if (previewEl) {
        var client = (clientSel && clientSel.value) ? clientSel.value : 'any client';
        var target = (secretSel && secretSel.value)
          ? secretSel.value
          : (tagSel && tagSel.value ? ('tag:' + tagSel.value) : 'any secret');
        var parts = [outcome, 'for', client, '→', target, '(' + mech + ')'];
        if (originsArea && originsArea.value.trim()) {
          var firstOrigin = originsArea.value.trim().split(/\r?\n/)[0];
          parts.push('on ' + firstOrigin);
        }
        if (ttlInput && ttlInput.value.trim()) {
          parts.push('· TTL ≤ ' + ttlInput.value.trim() + 's');
        }
        previewEl.textContent = parts.join(' ');
      }
    }

    [clientSel, mechSel, outcomeSel, originsArea, ttlInput].forEach(function (el) {
      if (el) el.addEventListener(el.tagName === 'SELECT' ? 'change' : 'input', sync);
    });
    sync();
  });

  // 6. Smart Unstored Secret Approval UX (filterable substitute picker, mutual exclusion, auto-open storage options).
  qsa(document, '[data-unstored-fieldset]').forEach(function (fs) {
    var subSelect = qs(fs, 'select[name="substitute_secret"]');
    var subFilter = qs(fs, '[data-select-filter]');
    var subNotice = qs(fs, '[data-substitute-notice]');
    var manualBlock = qs(fs, '[data-manual-secret-block]');
    var valueInput = qs(fs, 'input[name="secret_value"]');
    var storeCb = qs(fs, 'input[name="store_secret"]');
    var storageDetails = qs(fs, '[data-storage-options]');

    if (subFilter && subSelect) {
      subFilter.addEventListener('input', function () {
        var q = subFilter.value.trim().toLowerCase();
        qsa(subSelect, 'option').forEach(function (opt) {
          if (!opt.value) { opt.hidden = false; return; }
          opt.hidden = q.length > 0 && opt.textContent.toLowerCase().indexOf(q) === -1;
        });
        qsa(subSelect, 'optgroup').forEach(function (grp) {
          var anyVisible = qsa(grp, 'option').some(function (o) { return !o.hidden; });
          grp.hidden = !anyVisible;
        });
      });
    }

    function syncModes() {
      var hasSub = subSelect && subSelect.value !== '';
      if (manualBlock) {
        manualBlock.classList.toggle('mode-dimmed', !!hasSub);
      }
      if (valueInput) valueInput.disabled = !!hasSub;
      if (storeCb) storeCb.disabled = !!hasSub;
      if (subNotice) {
        if (hasSub) {
          var chosen = subSelect.options[subSelect.selectedIndex];
          subNotice.hidden = false;
          subNotice.textContent = 'Will release stored secret: ' + (chosen ? chosen.textContent.trim() : subSelect.value);
        } else {
          subNotice.hidden = true;
        }
      }
    }

    if (subSelect) {
      subSelect.addEventListener('change', function () {
        if (subSelect.value && valueInput) valueInput.value = '';
        if (subSelect.value && storeCb) storeCb.checked = false;
        syncModes();
      });
    }

    if (valueInput) {
      valueInput.addEventListener('input', function () {
        if (valueInput.value && subSelect && subSelect.value) {
          subSelect.value = '';
          syncModes();
        }
      });
    }

    if (storeCb && storageDetails) {
      storeCb.addEventListener('change', function () {
        if (storeCb.checked) storageDetails.open = true;
      });
    }

    syncModes();
  });

  // 7. TTL quick-pick presets inside Narrow the grant.
  qsa(document, '[data-ttl-preset]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var form = btn.closest('form');
      var input = form ? qs(form, 'input[name="ttl_seconds"]') : null;
      if (!input) return;
      var val = btn.getAttribute('data-ttl-preset') || '';
      input.value = val;
      qsa(form, '[data-ttl-preset]').forEach(function (b) {
        b.classList.toggle('is-active', b === btn);
      });
    });
  });
  qsa(document, 'input[name="ttl_seconds"]').forEach(function (input) {
    input.addEventListener('input', function () {
      var form = input.closest('form');
      if (!form) return;
      var cur = input.value.trim();
      qsa(form, '[data-ttl-preset]').forEach(function (b) {
        b.classList.toggle('is-active', (b.getAttribute('data-ttl-preset') || '') === cur);
      });
    });
  });

  // 8. Two-click inline safety confirmation on destructive row actions.
  qsa(document, '[data-confirm-click]').forEach(function (btn) {
    var armed = false;
    var timer = null;
    var originalText = btn.textContent;
    btn.addEventListener('click', function (ev) {
      if (armed) return;
      ev.preventDefault();
      armed = true;
      btn.textContent = btn.getAttribute('data-confirm-click') || 'Confirm?';
      btn.classList.add('is-armed');
      timer = window.setTimeout(function () {
        armed = false;
        btn.textContent = originalText;
        btn.classList.remove('is-armed');
      }, 4000);
    });
    btn.addEventListener('blur', function () {
      if (!armed) return;
      window.clearTimeout(timer);
      armed = false;
      btn.textContent = originalText;
      btn.classList.remove('is-armed');
    });
  });

  // 9. Live relative expiry countdowns on Active Grants and Pending Requests.
  var countdownEls = qsa(document, '[data-expires-epoch]');
  if (countdownEls.length) {
    function formatDur(secs) {
      if (secs <= 0) return 'expired';
      var d = Math.floor(secs / 86400);
      var h = Math.floor((secs % 86400) / 3600);
      var m = Math.floor((secs % 3600) / 60);
      var s = secs % 60;
      var parts = [];
      if (d) parts.push(d + 'd');
      if (h) parts.push(h + 'h');
      if (m) parts.push(m + 'm');
      if (s || !parts.length) parts.push(s + 's');
      return 'in ' + parts.slice(0, 2).join(' ');
    }
    function tick() {
      var nowSec = Math.floor(Date.now() / 1000);
      countdownEls.forEach(function (el) {
        var exp = parseInt(el.getAttribute('data-expires-epoch'), 10);
        if (!isNaN(exp)) {
          var rem = exp - nowSec;
          el.textContent = formatDur(rem);
          el.classList.toggle('muted', rem <= 0);
        }
      });
    }
    window.setInterval(tick, 1000);
  }

  // 10. Focus the rotate password input when landing on or jumping to #rotate.
  function focusRotate() {
    if (window.location.hash !== '#rotate') return;
    var rot = document.getElementById('rotate');
    var pw = rot ? qs(rot, 'input[name="secret_value"]') : null;
    if (pw) pw.focus();
  }
  if (window.location.hash === '#rotate') {
    focusRotate();
    window.addEventListener('load', function () { window.setTimeout(focusRotate, 0); });
  }
  window.addEventListener('hashchange', focusRotate);
})();
"#;
