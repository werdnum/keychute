//! Stylesheet for every UI page.
//!
//! Inlined deliberately: the CSP is `default-src 'none'; script-src 'self';
//! style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'`, so
//! there are no external stylesheets, no web fonts, and no `data:` URLs.
//! Every visual affordance works cleanly without JavaScript; `app.js`
//! progressively enhances search/filtering, dynamic form fields, and live
//! countdowns.

pub(super) const STYLE: &str = r#"
*, *::before, *::after { box-sizing: border-box; }
[hidden] { display: none !important; }

:root {
  color-scheme: light dark;

  /* Surfaces & canvas (warm alabaster stone) */
  --bg: #f6f6f3;
  --bg-wash: rgba(12, 107, 122, 0.055);
  --bg-subtle: #eeeeea;
  --bg-hover: #f9f9f6;
  --surface: #ffffff;
  --surface-2: #f3f3ef;
  --surface-glass: rgba(255, 255, 255, 0.86);

  /* Borders */
  --border: rgba(17, 21, 28, 0.09);
  --border-subtle: rgba(17, 21, 28, 0.055);
  --border-strong: rgba(17, 21, 28, 0.17);

  /* Typography */
  --text: #11151c;
  --text-secondary: #374151;
  --text-muted: #5b6574;

  /* Brand & interactive accent (deep oceanic slate-teal — zero purple) */
  --accent: #0c6b7a;
  --accent-hover: #095460;
  --accent-soft: #e6f4f6;
  --accent-border: rgba(12, 107, 122, 0.28);
  --on-accent: #ffffff;
  --focus-ring: rgba(12, 107, 122, 0.22);

  /* Semantic trust & risk tokens */
  --ok: #136b42;
  --ok-solid: #157d4d;
  --ok-solid-hover: #10673f;
  --ok-bg: #ebf7f1;
  --ok-surface: #f5fbf8;
  --ok-border: #b4e1c8;

  --warn: #924f08;
  --warn-bg: #fef6e7;
  --warn-surface: #fffcf5;
  --warn-border: #ebd09b;

  --danger: #b42323;
  --danger-solid: #c22b2b;
  --danger-solid-hover: #a32121;
  --danger-bg: #fef0f0;
  --danger-border: #f0b8b8;

  /* Elevation & geometry */
  --radius: 14px;
  --radius-md: 10px;
  --radius-sm: 8px;
  --shadow-xs: 0 1px 2px rgba(17, 21, 28, 0.04);
  --shadow: 0 1px 2px rgba(17, 21, 28, 0.04), 0 4px 16px -2px rgba(17, 21, 28, 0.05);
  --shadow-hover: 0 2px 6px rgba(17, 21, 28, 0.06), 0 12px 26px -6px rgba(17, 21, 28, 0.09);
  --shadow-inset: inset 0 1px 0 rgba(255, 255, 255, 0.85);

  --sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, system-ui, sans-serif;
  --mono: ui-monospace, "SF Mono", SFMono-Regular, "JetBrains Mono", Menlo, Consolas, monospace;
}

@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0b0e13;
    --bg-wash: rgba(56, 189, 248, 0.065);
    --bg-subtle: #111620;
    --bg-hover: #1a2130;
    --surface: #131822;
    --surface-2: #19202d;
    --surface-glass: rgba(19, 24, 34, 0.84);

    --border: rgba(226, 232, 240, 0.09);
    --border-subtle: rgba(226, 232, 240, 0.055);
    --border-strong: rgba(226, 232, 240, 0.17);

    --text: #edf1f7;
    --text-secondary: #c0c9d6;
    --text-muted: #8693a6;

    --accent: #38bdf8;
    --accent-hover: #67cffc;
    --accent-soft: rgba(56, 189, 248, 0.13);
    --accent-border: rgba(56, 189, 248, 0.34);
    --on-accent: #07141d;
    --focus-ring: rgba(56, 189, 248, 0.25);

    --ok: #4ade97;
    --ok-solid: #1a8352;
    --ok-solid-hover: #1f975f;
    --ok-bg: rgba(34, 197, 118, 0.11);
    --ok-surface: rgba(34, 197, 118, 0.055);
    --ok-border: rgba(74, 222, 151, 0.26);

    --warn: #f0b857;
    --warn-bg: rgba(245, 178, 66, 0.11);
    --warn-surface: rgba(245, 178, 66, 0.05);
    --warn-border: rgba(240, 184, 87, 0.28);

    --danger: #f48686;
    --danger-solid: #c53434;
    --danger-solid-hover: #da4040;
    --danger-bg: rgba(244, 102, 102, 0.12);
    --danger-border: rgba(244, 134, 134, 0.28);

    --shadow-xs: 0 1px 2px rgba(0, 0, 0, 0.35);
    --shadow: 0 1px 2px rgba(0, 0, 0, 0.4), 0 8px 24px -6px rgba(0, 0, 0, 0.48);
    --shadow-hover: 0 4px 12px rgba(0, 0, 0, 0.45), 0 16px 32px -8px rgba(0, 0, 0, 0.58);
    --shadow-inset: inset 0 1px 0 rgba(255, 255, 255, 0.045);
  }
}

html {
  -webkit-text-size-adjust: 100%;
  -webkit-font-smoothing: antialiased;
  -moz-osx-font-smoothing: grayscale;
  text-rendering: optimizeLegibility;
}

body {
  margin: 0;
  min-height: 100vh;
  background-color: var(--bg);
  background-image: radial-gradient(ellipse 75% 420px at 50% -140px, var(--bg-wash), transparent);
  background-repeat: no-repeat;
  color: var(--text);
  font-family: var(--sans);
  font-size: 0.9375rem;
  line-height: 1.55;
  overflow-wrap: break-word;
}

.icon {
  flex: 0 0 auto;
  display: inline-block;
  vertical-align: -0.15em;
}

/* ---- header / nav ---- */

.topbar {
  position: sticky;
  top: 0;
  z-index: 20;
  background: var(--surface-glass);
  -webkit-backdrop-filter: blur(12px) saturate(1.25);
  backdrop-filter: blur(12px) saturate(1.25);
  border-bottom: 1px solid var(--border);
}

.topbar-inner {
  max-width: 72rem;
  margin: 0 auto;
  padding: 0.6rem 1.25rem;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem 1.25rem;
}

.brand {
  display: inline-flex;
  align-items: center;
  gap: 0.55rem;
  font-weight: 700;
  font-size: 1rem;
  letter-spacing: -0.02em;
  color: var(--text);
  text-decoration: none;
  flex: 0 0 auto;
  padding: 0.1rem 0;
}

.brand:hover { color: var(--text); }

.brand-mark {
  width: 1.95rem;
  height: 1.95rem;
  border-radius: 9px;
  background: linear-gradient(155deg, var(--accent), var(--accent-hover));
  color: var(--on-accent);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.16), inset 0 1px 0 rgba(255, 255, 255, 0.22);
}

nav.sections {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.2rem;
  margin-left: auto;
}

nav.sections a {
  display: inline-flex;
  align-items: center;
  gap: 0.4rem;
  padding: 0.4rem 0.76rem;
  border-radius: 9px;
  border: 1px solid transparent;
  color: var(--text-muted);
  text-decoration: none;
  font-size: 0.875rem;
  font-weight: 550;
  min-height: 2.2rem;
  line-height: 1.2;
  white-space: nowrap;
}

nav.sections a .icon { opacity: 0.78; }

nav.sections a:hover, nav.sections a:focus-visible {
  background: var(--surface-2);
  color: var(--text);
}

nav.sections a:hover .icon, nav.sections a[aria-current="page"] .icon { opacity: 1; }

nav.sections a[aria-current="page"] {
  background: var(--accent-soft);
  border-color: var(--accent-border);
  color: var(--accent);
  font-weight: 650;
}

/* On narrow phones, keep the topbar compact: all 5 sections fit on one row
   without clipping, and non-sticky so it doesn't eat viewport height. */
@media (max-width: 640px) {
  .topbar { position: static; }
  .topbar-inner { padding: 0.48rem 0.75rem; gap: 0.35rem 0.5rem; }
  .brand { font-size: 0.94rem; }
  .brand-mark { width: 1.65rem; height: 1.65rem; border-radius: 7px; }
  nav.sections {
    margin-left: 0;
    width: 100%;
    flex-wrap: nowrap;
    justify-content: space-between;
    overflow-x: auto;
    -webkit-overflow-scrolling: touch;
    scrollbar-width: none;
    gap: 0.12rem;
  }
  nav.sections::-webkit-scrollbar { display: none; }
  nav.sections a {
    padding: 0.32rem 0.42rem;
    font-size: 0.78rem;
    min-height: 1.95rem;
    gap: 0;
    flex: 1 0 auto;
    justify-content: center;
  }
  nav.sections a .icon { display: none; }
}

#rotate, #add-secret, #new-policy { scroll-margin-top: 5rem; }

/* ---- page frame & headers ---- */

main {
  max-width: 72rem;
  margin: 0 auto;
  padding: 1.75rem 1.25rem 4.5rem;
}

@media (max-width: 640px) {
  main { padding: 1.1rem 0.85rem 3.5rem; }
}

h1 {
  font-size: clamp(1.38rem, 1.15rem + 0.9vw, 1.8rem);
  font-weight: 720;
  line-height: 1.2;
  letter-spacing: -0.028em;
  margin: 0 0 0.3rem;
}

h2 {
  font-size: 1.03rem;
  font-weight: 660;
  letter-spacing: -0.015em;
  margin: 0 0 0.7rem;
}

h3 {
  font-size: 0.72rem;
  font-weight: 680;
  text-transform: uppercase;
  letter-spacing: 0.068em;
  color: var(--text-muted);
  margin: 1.05rem 0 0.38rem;
}

p { margin: 0 0 0.7rem; }
.lede { color: var(--text-muted); max-width: 64ch; font-size: 0.92rem; }
.muted { color: var(--text-muted); }
.mono { font-family: var(--mono); font-size: 0.88em; }
.client-name { white-space: nowrap; }

.code-chip {
  display: inline-block;
  font-family: var(--mono);
  font-size: 0.83em;
  padding: 0.13rem 0.46rem;
  border-radius: 6px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--text);
  line-height: 1.45;
  max-width: 100%;
  word-break: break-word;
}

a.chip-link {
  text-decoration: none;
  color: var(--text);
}
a.chip-link:hover {
  border-color: var(--accent-border);
  background: var(--accent-soft);
  color: var(--accent);
}

.tag-chip {
  display: inline-flex;
  align-items: center;
  font-family: var(--mono);
  font-size: 0.76rem;
  padding: 0.08rem 0.42rem;
  border-radius: 5px;
  border: 1px solid var(--border);
  background: var(--bg-subtle);
  color: var(--text-muted);
  text-decoration: none;
  cursor: pointer;
}
.tag-chip:hover {
  border-color: var(--accent-border);
  background: var(--accent-soft);
  color: var(--accent);
}

.tag-list {
  display: inline-flex;
  flex-wrap: wrap;
  gap: 0.28rem;
  margin-top: 0.28rem;
}

.code-well {
  font-family: var(--mono);
  font-size: 0.85rem;
  line-height: 1.5;
  padding: 0.65rem 0.85rem;
  border-radius: var(--radius-sm);
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--text);
  margin: 0 0 0.65rem;
  overflow-wrap: anywhere;
}

a { color: var(--accent); text-underline-offset: 3px; }
a:hover { color: var(--accent-hover); }

:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
  border-radius: 5px;
}

.page-head { margin-bottom: 1.25rem; }
.page-head > :last-child { margin-bottom: 0; }

.page-head-row {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  justify-content: space-between;
  gap: 0.75rem 1.25rem;
  margin-bottom: 1.25rem;
}
.page-head-row .page-head { margin-bottom: 0; flex: 1 1 16rem; min-width: 0; }
.page-head-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem;
  flex: 0 0 auto;
}

.section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
  margin: 0.25rem 0 0.75rem;
}
.section-head h2 { margin: 0; }

.crumb {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
  font-size: 0.82rem;
  font-weight: 560;
  color: var(--text-muted);
  text-decoration: none;
  margin-bottom: 0.45rem;
}
.crumb:hover { color: var(--accent); }

/* ---- filter & search toolbar ---- */

.filter-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.55rem;
  padding: 0.65rem 0.85rem;
  margin: 0 0 1rem;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  box-shadow: var(--shadow-xs);
}

.search-wrap {
  position: relative;
  flex: 1 1 14rem;
  min-width: 0;
  display: flex;
  align-items: center;
}

.search-wrap .icon {
  position: absolute;
  left: 0.7rem;
  color: var(--text-muted);
  pointer-events: none;
}

.search-wrap input[type="search"],
.search-wrap input[type="text"] {
  margin-top: 0;
  min-height: 2.2rem;
  padding: 0.36rem 2.1rem 0.36rem 2.15rem;
  font-size: 0.875rem;
  background: var(--bg-hover);
  border-color: var(--border);
  box-shadow: none;
}

.search-wrap input:focus { background: var(--surface); }

.kbd-hint {
  position: absolute;
  right: 0.55rem;
  padding: 0.05rem 0.36rem;
  border-radius: 4px;
  border: 1px solid var(--border-strong);
  background: var(--surface);
  color: var(--text-muted);
  font-family: var(--mono);
  font-size: 0.7rem;
  line-height: 1.3;
  pointer-events: none;
}

@media (max-width: 640px) {
  .kbd-hint { display: none; }
  .search-wrap input[type="search"],
  .search-wrap input[type="text"] { font-size: 1rem; padding-right: 0.75rem; }
}

.filter-select {
  margin-top: 0;
  width: auto;
  min-width: 8.5rem;
}

.filter-select select {
  min-height: 2.2rem;
  padding: 0.34rem 2rem 0.34rem 0.68rem;
  font-size: 0.84rem;
  background: var(--bg-hover);
  border-color: var(--border);
  box-shadow: none;
}

.filter-pills {
  display: inline-flex;
  flex-wrap: wrap;
  gap: 0.25rem;
}

button.filter-pill {
  min-height: 2rem;
  padding: 0.22rem 0.65rem;
  font-size: 0.8rem;
  font-weight: 560;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--bg-hover);
  color: var(--text-muted);
  box-shadow: none;
}

button.filter-pill:hover {
  border-color: var(--accent-border);
  color: var(--text);
}

button.filter-pill.is-active {
  background: var(--accent-soft);
  border-color: var(--accent-border);
  color: var(--accent);
  font-weight: 650;
}

.filter-toggle {
  display: inline-flex;
  align-items: center;
  gap: 0.42rem;
  margin: 0;
  font-size: 0.82rem;
  font-weight: 540;
  color: var(--text-muted);
  cursor: pointer;
  white-space: nowrap;
}

.filter-toggle input[type="checkbox"] {
  width: 1rem;
  height: 1rem;
  margin: 0;
  accent-color: var(--accent);
}

.filter-meta {
  display: inline-flex;
  align-items: center;
  gap: 0.5rem;
  margin-left: auto;
  font-size: 0.8rem;
  color: var(--text-muted);
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}

/* ---- desktop 2-column decision & edit layouts ---- */

.approval-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 1.25rem;
  align-items: start;
}

@media (min-width: 1024px) {
  .approval-grid {
    grid-template-columns: minmax(0, 1fr) 23.5rem;
  }
  .approval-side {
    position: sticky;
    top: 4.5rem;
  }
}

.approval-main > :last-child,
.approval-side > :last-child { margin-bottom: 0; }

.edit-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 1.25rem;
  align-items: start;
}

@media (min-width: 960px) {
  .edit-grid {
    grid-template-columns: minmax(0, 1.4fr) minmax(19rem, 0.85fr);
  }
  .edit-side {
    position: sticky;
    top: 4.5rem;
  }
}

/* ---- cards & callouts ---- */

.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  box-shadow: var(--shadow), var(--shadow-inset);
  padding: 1.25rem;
  margin: 0 0 1.25rem;
}

.card > :last-child { margin-bottom: 0; }

@media (max-width: 640px) {
  .card { padding: 1rem; }
}

.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.6rem;
  margin-bottom: 0.8rem;
}
.card-head h2 { margin: 0; }

.callout {
  display: flex;
  align-items: flex-start;
  gap: 0.75rem;
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  background: var(--surface);
  padding: 0.9rem 1.1rem;
  margin: 0 0 1.15rem;
  box-shadow: var(--shadow-xs);
}

.callout-icon {
  flex: 0 0 auto;
  width: 1.95rem;
  height: 1.95rem;
  border-radius: 8px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: var(--surface-2);
  color: var(--text-muted);
  margin-top: 0.04rem;
}

.callout-body { flex: 1 1 auto; min-width: 0; }
.callout-body > :last-child { margin-bottom: 0; }
.callout > :last-child { margin-bottom: 0; }

.callout-attention {
  border-color: var(--warn-border);
  background: var(--warn-bg);
  color: var(--warn);
}
.callout-attention .callout-icon {
  background: rgba(146, 79, 8, 0.12);
  color: var(--warn);
}
.callout-attention a { color: inherit; }

.callout-calm {
  border-color: var(--ok-border);
  background: var(--ok-bg);
  color: var(--ok);
}
.callout-calm .callout-icon {
  background: rgba(19, 107, 66, 0.12);
  color: var(--ok);
}

.callout-danger {
  border-color: var(--danger-border);
  background: var(--danger-bg);
  color: var(--danger);
}
.callout-danger .callout-icon {
  background: rgba(180, 35, 35, 0.12);
  color: var(--danger);
}

.status-banner {
  align-items: center;
  padding: 0.9rem 1.15rem;
  border-radius: var(--radius);
}

.status-banner .callout-body {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.55rem 1rem;
}

.status-banner p { margin: 0; font-size: 0.94rem; }

.status-cta {
  background: var(--surface);
  border-color: var(--warn-border);
  color: var(--warn);
  font-weight: 650;
  box-shadow: var(--shadow-xs);
}
.status-cta:hover {
  border-color: var(--warn);
  color: var(--warn);
  background: var(--warn-surface);
}

/* ---- trust boundary blocks (grant vs untrusted client context) ---- */

.grant-block, .context-block {
  border-radius: var(--radius);
  margin: 0 0 1.15rem;
  overflow: hidden;
}

.grant-block {
  background: var(--surface);
  border: 1px solid var(--ok-border);
  box-shadow: var(--shadow), var(--shadow-inset);
}

.context-block {
  background: var(--warn-surface);
  border: 1px dashed var(--warn-border);
}

.block-head {
  display: flex;
  align-items: flex-start;
  gap: 0.7rem;
  padding: 0.85rem 1.25rem;
  border-bottom: 1px solid var(--border);
}

.grant-block .block-head {
  background: var(--ok-surface);
  border-bottom-color: var(--ok-border);
}

.context-block .block-head {
  background: var(--warn-bg);
  border-bottom: 1px dashed var(--warn-border);
}

.block-head-icon {
  flex: 0 0 auto;
  width: 2rem;
  height: 2rem;
  border-radius: 9px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  margin-top: 0.05rem;
}

.grant-block .block-head-icon {
  background: var(--ok-bg);
  border: 1px solid var(--ok-border);
  color: var(--ok);
}

.context-block .block-head-icon {
  background: var(--surface);
  border: 1px solid var(--warn-border);
  color: var(--warn);
}

.block-head-text { flex: 1 1 auto; min-width: 0; }
.block-head-text h2 { margin: 0.05rem 0 0; font-size: 1.02rem; }
.block-head-text p { margin: 0.2rem 0 0; font-size: 0.84rem; }

.block-body {
  padding: 1.05rem 1.25rem 1.15rem;
}

.block-body > :first-child { margin-top: 0; }
.block-body > :last-child { margin-bottom: 0; }

@media (max-width: 640px) {
  .block-head { padding: 0.75rem 0.95rem; }
  .block-body { padding: 0.85rem 0.95rem 0.95rem; }
}

.block-label {
  display: inline-flex;
  align-items: center;
  gap: 0.4rem;
  font-size: 0.71rem;
  text-transform: uppercase;
  letter-spacing: 0.075em;
  font-weight: 720;
  color: var(--text-muted);
}

.grant-block .block-label { color: var(--ok); }
.context-block .block-label { color: var(--warn); }

.reason-box {
  background: var(--surface);
  border: 1px solid var(--border);
  border-left: 3px solid var(--warn-border);
  border-radius: var(--radius-sm);
  padding: 0.72rem 0.95rem;
  margin: 0 0 0.8rem;
  font-size: 0.96rem;
  line-height: 1.5;
  color: var(--text);
}

.caveat {
  color: var(--warn);
  font-weight: 600;
  font-size: 0.86rem;
}

.caveat-note {
  display: flex;
  align-items: flex-start;
  gap: 0.5rem;
  padding: 0.6rem 0.8rem;
  border-radius: var(--radius-sm);
  background: var(--warn-bg);
  border: 1px solid var(--warn-border);
  color: var(--warn);
  font-size: 0.84rem;
  font-weight: 550;
  line-height: 1.45;
  margin: 0 0 0.8rem;
}

.caveat-note .icon { margin-top: 0.1rem; }
.callout-danger .caveat, .callout-attention .caveat { color: inherit; }

/* ---- stat grid (overview) ---- */

.stats {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(13.5rem, 100%), 1fr));
  gap: 0.85rem;
  margin: 0 0 1.5rem;
  padding: 0;
  list-style: none;
}

@media (max-width: 640px) {
  .stats {
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 0.65rem;
  }
}

.stat {
  display: flex;
  flex-direction: column;
  gap: 0.75rem;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  box-shadow: var(--shadow), var(--shadow-inset);
  padding: 1.05rem 1.15rem;
  text-decoration: none;
  color: inherit;
  height: 100%;
}

@media (max-width: 640px) {
  .stat { padding: 0.85rem 0.9rem; gap: 0.55rem; }
}

.stat:hover, .stat:focus-visible {
  border-color: var(--accent-border);
  box-shadow: var(--shadow-hover), var(--shadow-inset);
  color: inherit;
}

.stat-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem;
}

.stat-icon {
  width: 2.05rem;
  height: 2.05rem;
  border-radius: 9px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--accent);
}

.stat-alert .stat-icon {
  background: var(--warn-bg);
  border-color: var(--warn-border);
  color: var(--warn);
}

.stat-arrow {
  color: var(--text-muted);
  opacity: 0.55;
}

.stat:hover .stat-arrow {
  color: var(--accent);
  opacity: 1;
}

.stat-meta {
  display: flex;
  flex-direction: column;
  gap: 0.12rem;
}

.stat-name {
  font-weight: 600;
  font-size: 0.83rem;
  color: var(--text-muted);
}

.stat-value {
  font-size: clamp(1.15rem, 1.05rem + 0.6vw, 1.42rem);
  font-weight: 720;
  letter-spacing: -0.025em;
  line-height: 1.2;
  font-variant-numeric: tabular-nums;
  color: var(--text);
}

.stat-alert {
  border-color: var(--warn-border);
  background: var(--warn-surface);
}
.stat-alert .stat-value { color: var(--warn); }

.operator-foot {
  display: flex;
  align-items: center;
  gap: 0.45rem;
  padding-top: 1.1rem;
  margin-top: 0.5rem;
  border-top: 1px solid var(--border-subtle);
  font-size: 0.84rem;
  color: var(--text-muted);
}

/* ---- badges & status pills ---- */

.badge {
  display: inline-flex;
  align-items: center;
  gap: 0.34rem;
  padding: 0.16rem 0.56rem;
  border-radius: 999px;
  border: 1px solid var(--border-strong);
  background: var(--surface-2);
  color: var(--text-secondary);
  font-size: 0.75rem;
  font-weight: 630;
  line-height: 1.4;
  white-space: nowrap;
  vertical-align: middle;
}

.badge::before {
  content: "";
  width: 0.38rem;
  height: 0.38rem;
  border-radius: 999px;
  background: currentColor;
  opacity: 0.82;
  flex: 0 0 auto;
}

.badge-ok { background: var(--ok-bg); border-color: var(--ok-border); color: var(--ok); }
.badge-warn { background: var(--warn-bg); border-color: var(--warn-border); color: var(--warn); }
.badge-danger { background: var(--danger-bg); border-color: var(--danger-border); color: var(--danger); }
.badge-accent { background: var(--accent-soft); border-color: var(--accent-border); color: var(--accent); }
.badge.muted { color: var(--text-muted); border-color: var(--border); }
.badge.muted::before { opacity: 0.45; }

.mode-pill {
  display: inline-flex;
  align-items: center;
  gap: 0.4rem;
  padding: 0.32rem 0.68rem;
  border-radius: var(--radius-sm);
  font-size: 0.82rem;
  font-weight: 600;
  margin: 0 0 0.85rem;
  border: 1px solid var(--border);
  background: var(--surface-2);
  color: var(--text-secondary);
}
.mode-pill-ok { background: var(--ok-bg); border-color: var(--ok-border); color: var(--ok); }
.mode-pill-warn { background: var(--warn-bg); border-color: var(--warn-border); color: var(--warn); }
.mode-pill-danger { background: var(--danger-bg); border-color: var(--danger-border); color: var(--danger); }

.rule-preview {
  padding: 0.58rem 0.85rem;
  margin: 0.25rem 0 0.85rem;
  border-radius: var(--radius-sm);
  background: var(--bg-subtle);
  border: 1px solid var(--border);
  font-family: var(--mono);
  font-size: 0.8rem;
  color: var(--text-secondary);
  line-height: 1.45;
}

.mode-dimmed { opacity: 0.48; }

.tab-count {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 1.25rem;
  height: 1.2rem;
  padding: 0 0.35rem;
  margin-left: 0.38rem;
  border-radius: 999px;
  font-size: 0.72rem;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  background: var(--warn-bg);
  border: 1px solid var(--warn-border);
  color: var(--warn);
}

/* ---- tables ---- */

.table-wrap {
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--surface);
  box-shadow: var(--shadow), var(--shadow-inset);
  overflow-x: auto;
  margin: 0 0 1.25rem;
}

table { border-collapse: collapse; width: 100%; }

th, td {
  padding: 0.76rem 0.8rem;
  text-align: left;
  vertical-align: middle;
  border-bottom: 1px solid var(--border-subtle);
}

th:first-child, td:first-child { padding-left: 1.05rem; }
th:last-child, td:last-child { padding-right: 1.05rem; }

thead th {
  background: var(--surface-2);
  border-bottom: 1px solid var(--border);
  font-size: 0.71rem;
  font-weight: 680;
  text-transform: uppercase;
  letter-spacing: 0.065em;
  color: var(--text-muted);
  white-space: nowrap;
  padding-top: 0.65rem;
  padding-bottom: 0.65rem;
}

tbody tr:last-child td { border-bottom: 0; }
tbody tr:hover td { background: var(--bg-hover); }
td.numeric, th.numeric { font-variant-numeric: tabular-nums; }
th.actions, td.actions { text-align: right; white-space: nowrap; }
td .row-actions { display: inline-flex; flex-wrap: nowrap; gap: 0.35rem; justify-content: flex-end; }
table.stack td[data-label="Client"],
table.stack td[data-label="Secret"] .code-chip { white-space: nowrap; }
table.stack td[data-label="Conditions"],
table.stack td[data-label="Scope"] { min-width: 0; overflow-wrap: anywhere; }

/* Key/value tables inside grant and detail cards. */
.kv { width: 100%; }
.kv th, .kv td {
  padding: 0.58rem 0;
  vertical-align: top;
  border-bottom: 1px solid var(--border-subtle);
}
.kv th:first-child, .kv td:first-child { padding-left: 0; }
.kv th:last-child, .kv td:last-child { padding-right: 0; }
.kv tr:first-child th, .kv tr:first-child td { padding-top: 0.05rem; }
.kv tr:last-child th, .kv tr:last-child td { border-bottom: 0; padding-bottom: 0.05rem; }
.kv th {
  width: 10.5rem;
  padding-right: 1.1rem;
  background: transparent;
  font-weight: 580;
  color: var(--text-muted);
  font-size: 0.86rem;
}
.kv tbody tr:hover td, .kv tbody tr:hover th { background: transparent; }

@media (max-width: 720px) {
  .kv th, .kv td { display: block; width: auto; border-bottom: 0; padding: 0.1rem 0; }
  .kv th {
    padding-top: 0.5rem;
    font-size: 0.7rem;
    font-weight: 680;
    text-transform: uppercase;
    letter-spacing: 0.065em;
  }
  .kv tr { display: block; border-bottom: 1px solid var(--border-subtle); padding-bottom: 0.48rem; }
  .kv tr:first-child th { padding-top: 0; }
  .kv tr:last-child { border-bottom: 0; padding-bottom: 0; }
  .kv { border-collapse: separate; }
}

/* Wide record tables restyle into compact stacked cards on narrow screens. */
@media (max-width: 820px) {
  .stack-wrap { border: 0; background: transparent; box-shadow: none; overflow: visible; }
  .stack thead { position: absolute; width: 1px; height: 1px; padding: 0; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; border: 0; }
  .stack, .stack tbody, .stack tr, .stack td { display: block; }
  .stack tr {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow), var(--shadow-inset);
    margin-bottom: 0.75rem;
    padding: 0.15rem 0;
  }
  .stack tbody tr:hover td { background: transparent; }
  .stack td {
    border-bottom: 1px solid var(--border-subtle);
    display: flex;
    flex-wrap: wrap;
    gap: 0.25rem 0.85rem;
    align-items: baseline;
    justify-content: space-between;
    padding: 0.45rem 0.85rem;
    text-align: right;
  }
  .stack td::before {
    content: attr(data-label);
    flex: 0 0 auto;
    font-size: 0.7rem;
    text-transform: uppercase;
    letter-spacing: 0.065em;
    font-weight: 680;
    color: var(--text-muted);
    text-align: left;
  }
  .stack td:last-child { border-bottom: 0; }
  .stack td.actions { justify-content: flex-start; text-align: left; padding: 0.55rem 0.85rem; }
  .stack td.actions::before { content: none; }
  .stack td .row-actions { flex-wrap: wrap; justify-content: flex-start; }
  .stack td.actions .btn.small,
  .stack td.actions button.small { min-height: 2.4rem; padding: 0.35rem 0.85rem; }
  table.stack td[data-label="Client"],
  table.stack td[data-label="Secret"] .code-chip { white-space: normal; }
  .stack td > * { min-width: 0; }
}

/* ---- forms ---- */

form { margin: 0; }
form.inline { display: inline-block; }

fieldset {
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  background: var(--bg-hover);
  padding: 0.95rem 1.05rem 1.05rem;
  margin: 0 0 1rem;
  min-width: 0;
}

legend {
  padding: 0.14rem 0.52rem;
  border-radius: 6px;
  background: var(--surface);
  border: 1px solid var(--border);
  font-size: 0.79rem;
  font-weight: 650;
  color: var(--text-secondary);
}

label {
  display: block;
  margin: 0 0 0.88rem;
  font-size: 0.86rem;
  font-weight: 600;
  color: var(--text);
}

label > .muted { font-weight: 450; }

.field-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(13rem, 100%), 1fr));
  gap: 0 0.95rem;
  align-items: end;
}

.field-grid-2 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(17rem, 100%), 1fr));
  gap: 0 1rem;
  align-items: end;
}

.span-2 { grid-column: 1 / -1; }

input[type="text"], input[type="number"], input[type="password"],
input[type="datetime-local"], input[type="search"], select, textarea {
  display: block;
  width: 100%;
  margin-top: 0.32rem;
  padding: 0.52rem 0.75rem;
  min-height: 2.55rem;
  font: inherit;
  font-weight: 450;
  font-size: 0.9375rem;
  color: var(--text);
  background: var(--surface);
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-sm);
  box-shadow: var(--shadow-xs);
}

@media (max-width: 640px) {
  /* Keeps iOS Safari from auto-zooming on input focus. */
  input[type="text"], input[type="number"], input[type="password"],
  input[type="datetime-local"], input[type="search"], select, textarea {
    font-size: 1rem;
  }
}

input::placeholder, textarea::placeholder { color: var(--text-muted); opacity: 0.75; }

input[type="text"]:hover, input[type="number"]:hover, input[type="password"]:hover,
input[type="datetime-local"]:hover, input[type="search"]:hover, select:hover, textarea:hover {
  border-color: var(--text-muted);
}

textarea {
  min-height: 4.8rem;
  resize: vertical;
  font-family: var(--mono);
  font-size: 0.87rem;
  line-height: 1.5;
}

input:focus, select:focus, textarea:focus {
  outline: 2px solid transparent;
  border-color: var(--accent);
  box-shadow: 0 0 0 3px var(--focus-ring);
}

.sub-filter {
  margin-top: 0.32rem;
  margin-bottom: 0.4rem;
}

/* Custom pure-CSS select chevron (no data: URLs needed). */
.select-wrap {
  position: relative;
  display: block;
  margin-top: 0.32rem;
}
.select-wrap select {
  margin-top: 0;
  appearance: none;
  -webkit-appearance: none;
  padding-right: 2.2rem;
  cursor: pointer;
}
.select-wrap::after {
  content: "";
  position: absolute;
  right: 0.8rem;
  top: 50%;
  width: 0.44rem;
  height: 0.44rem;
  border-right: 1.75px solid var(--text-muted);
  border-bottom: 1.75px solid var(--text-muted);
  transform: translateY(-65%) rotate(45deg);
  pointer-events: none;
}

/* Custom pure-CSS checkbox (no data: URLs needed). */
label.check {
  display: flex;
  align-items: flex-start;
  gap: 0.62rem;
  font-weight: 500;
  line-height: 1.45;
  cursor: pointer;
}

label.check input[type="checkbox"] {
  appearance: none;
  -webkit-appearance: none;
  position: relative;
  width: 1.15rem;
  height: 1.15rem;
  margin: 0.14rem 0 0;
  flex: 0 0 auto;
  border-radius: 5px;
  border: 1.5px solid var(--border-strong);
  background: var(--surface);
  box-shadow: var(--shadow-xs);
  cursor: pointer;
}

label.check input[type="checkbox"]:hover { border-color: var(--accent); }

label.check input[type="checkbox"]:checked {
  background: var(--accent);
  border-color: var(--accent);
}

label.check input[type="checkbox"]:checked::after {
  content: "";
  position: absolute;
  left: 0.33rem;
  top: 0.12rem;
  width: 0.3rem;
  height: 0.58rem;
  border-right: 2px solid var(--on-accent);
  border-bottom: 2px solid var(--on-accent);
  transform: rotate(42deg);
}

/* ---- TTL presets ---- */

.ttl-presets {
  display: flex;
  flex-wrap: wrap;
  gap: 0.3rem;
  margin: 0 0 0.7rem;
}

button.preset-btn {
  min-height: 1.85rem;
  padding: 0.18rem 0.58rem;
  font-size: 0.78rem;
  font-weight: 580;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  color: var(--text-secondary);
  box-shadow: none;
}

button.preset-btn:hover, button.preset-btn.is-active {
  background: var(--accent-soft);
  border-color: var(--accent-border);
  color: var(--accent);
}

/* ---- buttons ---- */

.actions-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 0.55rem;
  align-items: center;
  margin-top: 0.7rem;
}

button, .btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 0.4rem;
  min-height: 2.55rem;
  padding: 0.48rem 1rem;
  font: inherit;
  font-size: 0.89rem;
  font-weight: 600;
  letter-spacing: -0.005em;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border-strong);
  background: var(--surface);
  color: var(--text);
  cursor: pointer;
  text-decoration: none;
  box-shadow: var(--shadow-xs);
}

button:disabled { opacity: 0.55; cursor: not-allowed; }

button:hover:not(:disabled), .btn:hover {
  border-color: var(--accent-border);
  background: var(--bg-hover);
  color: var(--accent);
}

button:active:not(:disabled), .btn:active { transform: translateY(0.5px); }

button.primary, .btn.primary {
  background: var(--accent);
  border-color: var(--accent);
  color: var(--on-accent);
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.14), inset 0 1px 0 rgba(255, 255, 255, 0.16);
}
button.primary:hover:not(:disabled), .btn.primary:hover {
  background: var(--accent-hover);
  border-color: var(--accent-hover);
  color: var(--on-accent);
}

button.approve {
  background: var(--ok-solid);
  border-color: var(--ok-solid);
  color: #ffffff;
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.16), inset 0 1px 0 rgba(255, 255, 255, 0.18);
}
button.approve:hover:not(:disabled) {
  background: var(--ok-solid-hover);
  border-color: var(--ok-solid-hover);
  color: #ffffff;
}

button.danger {
  color: var(--danger);
  border-color: var(--danger-border);
  background: var(--danger-bg);
}
button.danger:hover:not(:disabled),
button.danger.is-armed {
  border-color: var(--danger-solid);
  background: var(--danger-solid);
  color: #ffffff;
}

button.danger-solid {
  background: var(--danger-solid);
  border-color: var(--danger-solid);
  color: #ffffff;
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.16), inset 0 1px 0 rgba(255, 255, 255, 0.14);
}
button.danger-solid:hover:not(:disabled) {
  background: var(--danger-solid-hover);
  border-color: var(--danger-solid-hover);
  color: #ffffff;
}

/* A row's Delete is rarely used and leads to confirmation, so it
   should not shout as loud as the action the page exists for. */
button.danger.quiet {
  background: transparent;
  border-color: var(--border);
  box-shadow: none;
  color: var(--text-muted);
}
button.danger.quiet:hover:not(:disabled) {
  background: var(--danger-bg);
  border-color: var(--danger-border);
  color: var(--danger);
}
button.danger.quiet.is-armed {
  background: var(--danger-solid);
  border-color: var(--danger-solid);
  color: #ffffff;
}

button.small, .btn.small {
  min-height: 2rem;
  padding: 0.26rem 0.68rem;
  font-size: 0.82rem;
  border-radius: 7px;
}

.btn-link {
  display: inline-flex;
  align-items: center;
  gap: 0.36rem;
  min-height: 2.1rem;
  font-size: 0.87rem;
  font-weight: 600;
  text-decoration: none;
  color: var(--accent);
}
.btn-link:hover { text-decoration: underline; color: var(--accent-hover); }

.foot-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.4rem 1.25rem;
  margin-top: 0.35rem;
}

/* ---- disclosure (<details> / <summary>) ---- */

details { margin: 0 0 0.9rem; }
details > :last-child { margin-bottom: 0; }

summary {
  list-style: none;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 0.45rem;
  font-weight: 620;
  color: var(--accent);
  min-height: 2.1rem;
  padding: 0.22rem 0;
  user-select: none;
}

summary::-webkit-details-marker { display: none; }

details.more > summary {
  color: var(--text-muted);
  font-size: 0.85rem;
  font-weight: 580;
  padding: 0.25rem 0.52rem;
  margin-left: -0.52rem;
  border-radius: 7px;
}

details.more > summary::before {
  content: "";
  width: 0.4rem;
  height: 0.4rem;
  border-right: 1.75px solid currentColor;
  border-bottom: 1.75px solid currentColor;
  transform: rotate(-45deg);
  margin-right: 0.1rem;
  flex: 0 0 auto;
}

details.more[open] > summary::before {
  transform: rotate(45deg) translateY(-1px);
}

details.more > summary:hover {
  color: var(--text);
  background: var(--surface-2);
}

details[open] > summary { margin-bottom: 0.5rem; }

details.panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  box-shadow: var(--shadow), var(--shadow-inset);
  margin: 0 0 1.15rem;
  overflow: hidden;
}

details.panel > summary {
  display: flex;
  align-items: center;
  justify-content: space-between;
  width: 100%;
  font-size: 0.98rem;
  font-weight: 660;
  color: var(--text);
  padding: 0.88rem 1.25rem;
  margin-bottom: 0;
}

details.panel > summary:hover { background: var(--bg-hover); }

details.panel > summary::after {
  content: "";
  width: 0.48rem;
  height: 0.48rem;
  border-right: 1.85px solid var(--text-muted);
  border-bottom: 1.85px solid var(--text-muted);
  transform: translateY(-2px) rotate(45deg);
  flex: 0 0 auto;
}

details.panel[open] > summary { border-bottom: 1px solid var(--border-subtle); }

details.panel[open] > summary::after {
  transform: translateY(2px) rotate(-135deg);
}

details.panel > :not(summary) {
  margin-left: 1.25rem;
  margin-right: 1.25rem;
}

details.panel > summary + * { margin-top: 1.05rem; }
details.panel[open] { padding-bottom: 1.2rem; }

@media (max-width: 640px) {
  details.panel > summary { padding: 0.8rem 1rem; }
  details.panel > :not(summary) { margin-left: 1rem; margin-right: 1rem; }
}

.kv details, fieldset > details:last-child { margin: 0.25rem 0 0; }

.sub {
  display: block;
  font-size: 0.81rem;
  color: var(--text-muted);
  font-weight: 430;
  margin-top: 0.14rem;
  line-height: 1.42;
}

.badges { display: inline-flex; flex-wrap: wrap; gap: 0.3rem; }
.reason { font-size: 0.97rem; }

/* ---- misc ---- */

pre {
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 0.8rem 0.95rem;
  margin: 0 0 0.7rem;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
  font-family: var(--mono);
  font-size: 0.82rem;
  line-height: 1.52;
  color: var(--text-secondary);
}

.empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 0.6rem;
  text-align: center;
  padding: 2.5rem 1.25rem;
  color: var(--text-muted);
  background: var(--surface);
  border: 1px dashed var(--border-strong);
  border-radius: var(--radius);
  margin: 0 0 1.25rem;
}

.empty-icon {
  width: 2.5rem;
  height: 2.5rem;
  border-radius: 999px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--text-muted);
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.empty p { margin: 0; font-size: 0.92rem; }

.list-plain { list-style: none; margin: 0; padding: 0; }
.list-plain li + li { margin-top: 0.25rem; }

.bullet-list {
  margin: 0.4rem 0 0;
  padding-left: 1.2rem;
}
.bullet-list li + li { margin-top: 0.28rem; }

.danger-zone {
  border-color: var(--danger-border);
}
.danger-zone h2 { color: var(--danger); }

/* ---- segmented filter tabs & pagination ---- */

nav.tabs {
  display: inline-flex;
  flex-wrap: wrap;
  gap: 0.18rem;
  padding: 0.22rem;
  border-radius: 11px;
  background: var(--bg-subtle);
  border: 1px solid var(--border);
  margin: 0 0 1.05rem;
  max-width: 100%;
}

nav.tabs a {
  display: inline-flex;
  align-items: center;
  padding: 0.34rem 0.78rem;
  border-radius: 8px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--text-muted);
  text-decoration: none;
  font-size: 0.84rem;
  font-weight: 560;
  min-height: 2rem;
  line-height: 1.2;
}

nav.tabs a:hover, nav.tabs a:focus-visible {
  color: var(--text);
  background: rgba(128, 128, 128, 0.08);
}

nav.tabs a[aria-current="page"] {
  background: var(--surface);
  border-color: var(--border);
  color: var(--text);
  font-weight: 650;
  box-shadow: var(--shadow-xs);
}

@media (max-width: 640px) {
  nav.tabs {
    display: flex;
    flex-wrap: nowrap;
    overflow-x: auto;
    -webkit-overflow-scrolling: touch;
    scrollbar-width: none;
    width: 100%;
    gap: 0.08rem;
    padding: 0.16rem;
  }
  nav.tabs::-webkit-scrollbar { display: none; }
  nav.tabs a {
    flex: 1 1 auto;
    justify-content: center;
    padding: 0.3rem 0.28rem;
    font-size: 0.72rem;
    min-height: 1.9rem;
    white-space: nowrap;
    gap: 0.22rem;
  }
  .tab-count {
    min-width: 1.05rem;
    height: 1.05rem;
    font-size: 0.65rem;
    padding: 0 0.24rem;
  }
}

.pager {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.6rem;
  margin: 0 0 1.25rem;
  font-size: 0.86rem;
}

.pager-links { display: flex; gap: 0.5rem; }

/* ---- error card ---- */

.error-shell {
  max-width: 38rem;
  margin: 1.25rem auto 0;
}

@media (prefers-reduced-motion: no-preference) {
  a, button, .btn, .stat, .stat-arrow, input, select, textarea,
  details.more > summary::before, details.panel > summary::after {
    transition: background-color 0.14s ease, border-color 0.14s ease, color 0.14s ease,
      box-shadow 0.16s ease, transform 0.14s ease, opacity 0.14s ease;
  }
  .stat:hover { transform: translateY(-1px); }
  .stat:hover .stat-arrow { transform: translateX(2px); }
}

@media (min-width: 960px) { .mobile-only { display: none; } }
"#;
