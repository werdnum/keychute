//! Approval UI: server-rendered pages (maud), CSRF, human authn.
//!
//! Invariants (DESIGN §6, IMPLEMENTATION "Human/UI routes"):
//! - Every response carries `Cache-Control: no-store`, `X-Frame-Options:
//!   DENY`, and a deny-all CSP (inline styles only) — applied by a router
//!   layer so no handler can forget.
//! - Client-supplied context renders as maud TEXT nodes only (auto-escaped);
//!   `PreEscaped` is never used for anything client-derived.
//! - The approval page separates the SERVER-PARSED grant ("what you are
//!   approving") from the client-asserted context, clearly labelled.
//! - Every POST requires the per-form CSRF token AND browser-metadata checks
//!   (addendum #9).

pub mod csrf;
mod policy_store;

use base64::Engine as _;

use crate::audit;
use crate::authn::human::{authenticate_human, Operator};
use crate::crypto::{AadContext, SecretBytes, EPHEMERAL_KEK_ID};
use crate::db;
use crate::db::requests::{AccessRequestRow, GrantParams, PassthroughPayload};
use crate::db::ui_ext::StoreSecretParams;
use crate::policy;
use crate::state::AppState;
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use chrono::{DateTime, Duration, Utc};
use keychute_types::{Constraints, Mechanism, Origin, RequestContext, Tier};
use maud::{html, Markup, DOCTYPE};
use secrecy::SecretBox;
use serde::Deserialize;
use uuid::Uuid;
use zeroize::Zeroize;

// CSRF route labels (single-purpose tokens).
const R_APPROVE: &str = "/ui/requests/approve";
const R_DENY: &str = "/ui/requests/deny";
const R_REVOKE: &str = "/ui/grants/revoke";
const R_POLICY_CREATE: &str = "/ui/policies/create";
const R_POLICY_DELETE: &str = "/ui/policies/delete";
const R_POLICY_UPDATE: &str = "/ui/policies/update";
const R_SECRET_SAVE: &str = "/ui/secrets/save";
const R_SECRET_UPDATE: &str = "/ui/secrets/update";
const R_SECRET_ROTATE: &str = "/ui/secrets/rotate";
const R_SECRET_REVEAL: &str = "/ui/secrets/reveal";
const R_SECRET_VET: &str = "/ui/secrets/vet";
const R_SECRET_DELETE: &str = "/ui/secrets/delete";
const R_SECRET_DELETE_CONFIRM: &str = "/ui/secrets/delete-confirm";

pub fn router(state: AppState) -> Router {
    Router::new()
        // Landing page: what a browser gets when the operator types the
        // hostname and nothing else. `/ui` and `/ui/` are the paths people
        // guess from the section links, so send both here rather than 404.
        .route("/", get(overview_page))
        .route("/ui", get(ui_root))
        .route("/ui/", get(ui_root))
        .route("/ui/requests", get(requests_page))
        .route("/ui/requests/{id}", get(request_detail_page))
        .route("/ui/requests/{id}/approve", post(approve))
        .route("/ui/requests/{id}/deny", post(deny))
        .route("/ui/grants", get(grants_page))
        .route("/ui/grants/{id}/revoke", post(revoke))
        .route("/ui/policies", get(policies_page))
        .route("/ui/policies", post(create_policy))
        .route("/ui/policies/{id}", post(update_policy))
        .route("/ui/policies/{id}/edit", get(edit_policy_page))
        .route("/ui/policies/{id}/delete", post(delete_policy))
        .route("/ui/secrets", get(secrets_page))
        .route("/ui/secrets", post(save_secret))
        .route("/ui/secrets/{id}", post(update_secret))
        .route("/ui/secrets/{id}/edit", get(edit_secret_page))
        .route("/ui/secrets/{id}/rotate", post(rotate_secret))
        .route("/ui/secrets/{id}/review", post(review_secret))
        .route("/ui/secrets/{id}/reviewed", post(mark_reviewed))
        .route("/ui/secrets/{id}/delete", post(delete_secret_page))
        .route("/ui/secrets/{id}/deleted", post(delete_secret))
        .layer(axum::middleware::from_fn(security_headers))
        .with_state(state)
}

/// Applied to EVERY ui response, including errors.
async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; \
             form-action 'self'",
        ),
    );
    resp
}

// ---------------------------------------------------------------------------
// Errors

#[derive(Debug)]
struct UiError {
    status: StatusCode,
    msg: String,
}

impl UiError {
    fn new(status: StatusCode, msg: impl Into<String>) -> UiError {
        UiError {
            status,
            msg: msg.into(),
        }
    }
    fn bad_request(msg: impl Into<String>) -> UiError {
        UiError::new(StatusCode::BAD_REQUEST, msg)
    }
}

impl From<anyhow::Error> for UiError {
    fn from(err: anyhow::Error) -> UiError {
        tracing::error!(error = %err, "ui internal error");
        UiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

impl IntoResponse for UiError {
    fn into_response(self) -> Response {
        let page = layout(
            "Error",
            html! {
                (page_head("Something went wrong", html! { "The action was not carried out." }))
                div .callout .callout-danger {
                    p { (self.msg) }
                }
                p { a .btn-link href="/ui/requests" { "← Back to pending requests" } }
            },
        );
        (self.status, Html(page.into_string())).into_response()
    }
}

type UiResult<T> = Result<T, UiError>;

async fn operator(state: &AppState, headers: &HeaderMap) -> UiResult<Operator> {
    authenticate_human(state, headers).await.map_err(|status| {
        let msg = if status == StatusCode::FORBIDDEN {
            "not authorized to operate Keychute"
        } else {
            "authentication required"
        };
        UiError::new(status, msg)
    })
}

/// Both halves of the POST guard (addendum #9).
fn check_post(
    state: &AppState,
    headers: &HeaderMap,
    route: &str,
    action_id: &str,
    subject: &str,
    form_state: &str,
    token: &str,
) -> UiResult<()> {
    if !csrf::browser_metadata_ok(
        &state.config.external_url,
        state.config.tls.is_some(),
        headers,
    ) {
        return Err(UiError::new(
            StatusCode::FORBIDDEN,
            "cross-origin request rejected",
        ));
    }
    if !csrf::verify_token(
        &state.keyset,
        route,
        action_id,
        subject,
        form_state,
        token,
        Utc::now(),
    ) {
        return Err(UiError::new(
            StatusCode::FORBIDDEN,
            "invalid or expired form token; reload the page and retry",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Layout & shared rendering

/// Stylesheet for every UI page.
///
/// Inlined deliberately: the CSP is `default-src 'none'; style-src
/// 'unsafe-inline'`, so there is no stylesheet to fetch and no script at all.
/// Everything responsive here is therefore pure CSS — nav wraps rather than
/// collapsing behind a JS toggle, and wide tables restyle into stacked cards
/// via `data-label` rather than being scrolled by a script.
const STYLE: &str = r#"
*, *::before, *::after { box-sizing: border-box; }

:root {
  color-scheme: light dark;
  --bg: #f5f6f8;
  --bg-accent: #eef1f6;
  --surface: #ffffff;
  --surface-2: #f3f5f8;
  --border: #dde1e7;
  --border-strong: #c3cad3;
  --text: #14181f;
  --text-muted: #59626f;
  --accent: #3a54c9;
  --accent-hover: #2f45a8;
  --accent-soft: #eaeeff;
  --on-accent: #ffffff;
  --ok: #17784a;
  --ok-bg: #eaf7f0;
  --ok-border: #a9ddc2;
  --warn: #8f5108;
  --warn-bg: #fdf4e6;
  --warn-border: #ecc98f;
  --danger: #b32626;
  --danger-bg: #fdeded;
  --danger-border: #eeb3b3;
  --radius: 14px;
  --radius-sm: 9px;
  --shadow: 0 1px 2px rgba(16, 24, 40, .05), 0 4px 14px rgba(16, 24, 40, .05);
  --mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
}

@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0e1116;
    --bg-accent: #141922;
    --surface: #171c25;
    --surface-2: #1e2530;
    --border: #2a323f;
    --border-strong: #3a4553;
    --text: #e7ebf1;
    --text-muted: #9aa5b4;
    --accent: #8ea4ff;
    --accent-hover: #a8b9ff;
    --accent-soft: #1d2540;
    --on-accent: #0e1116;
    --ok: #5fd39b;
    --ok-bg: #12261d;
    --ok-border: #2c5c44;
    --warn: #e8b464;
    --warn-bg: #2a2114;
    --warn-border: #5e4926;
    --danger: #f08a8a;
    --danger-bg: #2c1719;
    --danger-border: #5e2f32;
    --shadow: 0 1px 2px rgba(0, 0, 0, .4), 0 4px 16px rgba(0, 0, 0, .3);
  }
}

html { -webkit-text-size-adjust: 100%; }

body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  font-size: 16px;
  line-height: 1.55;
  overflow-wrap: break-word;
}

/* ---- header / nav ---- */

.topbar {
  position: sticky;
  top: 0;
  z-index: 20;
  background: var(--surface);
  border-bottom: 1px solid var(--border);
}

.topbar-inner {
  max-width: 72rem;
  margin: 0 auto;
  padding: 0.6rem 1rem;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem 1rem;
}

.brand {
  display: inline-flex;
  align-items: center;
  gap: 0.55rem;
  font-weight: 700;
  font-size: 1.05rem;
  letter-spacing: -0.01em;
  color: var(--text);
  text-decoration: none;
  flex: 0 0 auto;
}

.brand-mark {
  width: 1.85rem;
  height: 1.85rem;
  border-radius: 8px;
  background: linear-gradient(140deg, var(--accent), #7b5cf0);
  color: #fff;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 0.95rem;
  font-weight: 800;
}

nav.sections {
  display: flex;
  flex-wrap: wrap;
  gap: 0.25rem;
  margin-left: auto;
}

nav.sections a {
  display: inline-block;
  padding: 0.5rem 0.75rem;
  border-radius: 999px;
  color: var(--text-muted);
  text-decoration: none;
  font-size: 0.95rem;
  font-weight: 500;
  min-height: 2.5rem;
  line-height: 1.5rem;
}

nav.sections a:hover, nav.sections a:focus-visible {
  background: var(--surface-2);
  color: var(--text);
}

nav.sections a[aria-current="page"] {
  background: var(--accent-soft);
  color: var(--accent);
  font-weight: 650;
}

/* On a phone the nav wraps to a second row. Two rows of sticky chrome would
   eat ~17% of the viewport on every page, so below this width the header
   scrolls away with the content instead. */
@media (max-width: 560px) {
  .topbar { position: static; }
  .topbar-inner { padding: 0.5rem 0.9rem; gap: 0.35rem 0.5rem; }
  nav.sections { margin-left: 0; width: 100%; }
  nav.sections a { padding: 0.4rem 0.6rem; font-size: 0.9rem; min-height: 2.25rem; }
}

/* ---- page frame ---- */

main {
  max-width: 72rem;
  margin: 0 auto;
  padding: 1.5rem 1rem 4rem;
}

h1 {
  font-size: clamp(1.45rem, 1.15rem + 1.4vw, 2rem);
  line-height: 1.2;
  letter-spacing: -0.02em;
  margin: 0 0 0.35rem;
}

h2 {
  font-size: 1.15rem;
  letter-spacing: -0.01em;
  margin: 0 0 0.75rem;
}

h3 {
  font-size: 0.85rem;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-muted);
  margin: 1rem 0 0.35rem;
}

p { margin: 0 0 0.75rem; }
.lede { color: var(--text-muted); max-width: 60ch; }
.muted { color: var(--text-muted); }
.mono { font-family: var(--mono); font-size: 0.92em; }

a { color: var(--accent); text-underline-offset: 2px; }

:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
  border-radius: 4px;
}

.page-head { margin-bottom: 1.25rem; }

/* ---- cards & callouts ---- */

.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  box-shadow: var(--shadow);
  padding: 1.1rem;
  margin: 0 0 1.25rem;
}

.card > :last-child { margin-bottom: 0; }

.callout {
  border: 1px solid var(--border);
  border-left: 4px solid var(--border-strong);
  border-radius: var(--radius-sm);
  background: var(--surface);
  padding: 0.85rem 1rem;
  margin: 0 0 1.25rem;
}

.callout > :last-child { margin-bottom: 0; }
.callout-attention { border-color: var(--warn-border); border-left-color: var(--warn); background: var(--warn-bg); color: var(--warn); }
.callout-attention a { color: inherit; }
.callout-calm { border-color: var(--ok-border); border-left-color: var(--ok); background: var(--ok-bg); color: var(--ok); }
.callout-danger { border-color: var(--danger-border); border-left-color: var(--danger); background: var(--danger-bg); color: var(--danger); }

.grant-block {
  border: 1px solid var(--ok-border);
  border-top: 4px solid var(--ok);
  background: var(--surface);
  border-radius: var(--radius);
  box-shadow: var(--shadow);
  padding: 1.1rem;
  margin: 0 0 1.25rem;
}

.context-block {
  border: 1px dashed var(--warn-border);
  border-top: 4px solid var(--warn);
  background: var(--surface);
  border-radius: var(--radius);
  padding: 1.1rem;
  margin: 0 0 1.25rem;
}

.grant-block > :last-child, .context-block > :last-child { margin-bottom: 0; }

.caveat { color: var(--warn); font-weight: 600; }
.callout-danger .caveat, .callout-attention .caveat { color: inherit; }

.block-label {
  display: block;
  font-size: 0.75rem;
  text-transform: uppercase;
  letter-spacing: 0.07em;
  font-weight: 700;
  color: var(--text-muted);
  margin-bottom: 0.2rem;
}

/* ---- stat grid (overview) ---- */

.stats {
  display: grid;
  /* min(…, 100%) so the track can shrink below its ideal width instead of
     overflowing on a narrow phone or at a large text size. */
  grid-template-columns: repeat(auto-fit, minmax(min(15rem, 100%), 1fr));
  gap: 0.85rem;
  margin: 0 0 1.5rem;
  padding: 0;
  list-style: none;
}

.stat {
  display: flex;
  flex-direction: column;
  gap: 0.15rem;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  box-shadow: var(--shadow);
  padding: 1rem;
  text-decoration: none;
  color: inherit;
}

.stat:hover, .stat:focus-visible { border-color: var(--accent); }
.stat-name { font-weight: 650; font-size: 0.95rem; color: var(--accent); }
.stat-value { font-size: 1.4rem; font-weight: 700; letter-spacing: -0.02em; line-height: 1.2; }
.stat-alert .stat-value { color: var(--warn); }

/* ---- badges ---- */

.badge {
  display: inline-block;
  padding: 0.15rem 0.55rem;
  border-radius: 999px;
  border: 1px solid var(--border-strong);
  background: var(--surface-2);
  color: var(--text-muted);
  font-size: 0.78rem;
  font-weight: 650;
  line-height: 1.45;
  white-space: nowrap;
}

.badge-ok { background: var(--ok-bg); border-color: var(--ok-border); color: var(--ok); }
.badge-warn { background: var(--warn-bg); border-color: var(--warn-border); color: var(--warn); }
.badge-danger { background: var(--danger-bg); border-color: var(--danger-border); color: var(--danger); }
.badge-accent { background: var(--accent-soft); border-color: var(--accent); color: var(--accent); }

/* ---- tables ---- */

.table-wrap {
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--surface);
  box-shadow: var(--shadow);
  overflow-x: auto;
  margin: 0 0 1.25rem;
}

table { border-collapse: collapse; width: 100%; }

th, td {
  padding: 0.65rem 0.9rem;
  text-align: left;
  vertical-align: top;
  border-bottom: 1px solid var(--border);
}

thead th {
  background: var(--surface-2);
  font-size: 0.75rem;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-muted);
  white-space: nowrap;
}

tbody tr:last-child td { border-bottom: 0; }
tbody tr:hover td { background: var(--bg-accent); }
td.numeric, th.numeric { font-variant-numeric: tabular-nums; }
td .row-actions { display: flex; flex-wrap: wrap; gap: 0.4rem; }

/* Key/value tables inside the grant block. */
.kv { width: 100%; }
.kv th {
  width: 13rem;
  background: transparent;
  font-weight: 600;
  color: var(--text-muted);
  font-size: 0.9rem;
}
.kv tr:last-child th, .kv tr:last-child td { border-bottom: 0; }

@media (max-width: 720px) {
  .kv th, .kv td { display: block; width: auto; border-bottom: 0; padding: 0.15rem 0; }
  .kv th { padding-top: 0.6rem; font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.06em; }
  .kv tr { display: block; border-bottom: 1px solid var(--border); padding-bottom: 0.55rem; }
  .kv tr:last-child { border-bottom: 0; }
  .kv { border-collapse: separate; }
}

/* Wide record tables restyle into one card per row on narrow screens. */
@media (max-width: 800px) {
  .stack-wrap { border: 0; background: transparent; box-shadow: none; overflow: visible; }
  .stack thead { position: absolute; width: 1px; height: 1px; padding: 0; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; border: 0; }
  .stack, .stack tbody, .stack tr, .stack td { display: block; }
  .stack tr {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
    margin-bottom: 0.85rem;
    padding: 0.25rem 0.15rem;
  }
  .stack tbody tr:hover td { background: transparent; }
  .stack td {
    border-bottom: 1px solid var(--border);
    display: flex;
    flex-wrap: wrap;
    gap: 0.35rem 1rem;
    align-items: baseline;
    justify-content: space-between;
    padding: 0.5rem 0.85rem;
  }
  .stack td::before {
    content: attr(data-label);
    flex: 0 0 auto;
    font-size: 0.75rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    font-weight: 700;
    color: var(--text-muted);
  }
  .stack td:last-child { border-bottom: 0; }
  .stack td.actions { justify-content: flex-start; }
  .stack td.actions::before { content: none; }
  .stack td > * { min-width: 0; }
}

/* ---- forms ---- */

form { margin: 0; }
form.inline { display: inline-block; }

fieldset {
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 0.9rem 1rem 1rem;
  margin: 0 0 1rem;
  min-width: 0;
}

legend {
  padding: 0 0.4rem;
  font-size: 0.85rem;
  font-weight: 650;
  color: var(--text-muted);
}

label {
  display: block;
  margin: 0 0 0.85rem;
  font-size: 0.92rem;
  font-weight: 550;
}

label > .muted { font-weight: 400; }

.field-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(16rem, 100%), 1fr));
  gap: 0 1rem;
}

input[type="text"], input[type="number"], input[type="password"],
input[type="datetime-local"], select, textarea {
  display: block;
  width: 100%;
  margin-top: 0.3rem;
  padding: 0.6rem 0.7rem;
  min-height: 2.75rem;
  font: inherit;
  font-size: 1rem; /* keeps iOS from zooming on focus */
  color: var(--text);
  background: var(--surface);
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-sm);
}

textarea { min-height: 5.5rem; resize: vertical; font-family: var(--mono); font-size: 0.95rem; }

input:focus, select:focus, textarea:focus {
  outline: 2px solid var(--accent);
  outline-offset: 1px;
  border-color: var(--accent);
}

label.check {
  display: flex;
  align-items: flex-start;
  gap: 0.6rem;
  font-weight: 400;
  line-height: 1.45;
}

label.check input[type="checkbox"] {
  width: 1.15rem;
  height: 1.15rem;
  margin: 0.2rem 0 0;
  flex: 0 0 auto;
  accent-color: var(--accent);
}

.actions-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 0.6rem;
  align-items: center;
  margin-top: 0.5rem;
}

button, .btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 0.4rem;
  min-height: 2.75rem;
  padding: 0.55rem 1.1rem;
  font: inherit;
  font-weight: 600;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border-strong);
  background: var(--surface);
  color: var(--text);
  cursor: pointer;
  text-decoration: none;
}

button:hover, .btn:hover { border-color: var(--accent); color: var(--accent); }

button.primary {
  background: var(--accent);
  border-color: var(--accent);
  color: var(--on-accent);
}
button.primary:hover { background: var(--accent-hover); border-color: var(--accent-hover); color: var(--on-accent); }

button.danger { color: var(--danger); border-color: var(--danger-border); background: var(--danger-bg); }
button.danger:hover { border-color: var(--danger); color: var(--danger); }

/* A row's Delete is rarely used and leads to a confirmation step, so it
   should not shout as loud as the action the page exists for. */
button.danger.quiet { background: transparent; border-color: var(--border); }

button.small, .btn.small { min-height: 2.25rem; padding: 0.3rem 0.8rem; font-size: 0.88rem; }

.btn-link {
  display: inline-flex;
  align-items: center;
  min-height: 2.25rem;
  font-weight: 600;
  text-decoration: none;
}
.btn-link:hover { text-decoration: underline; }

/* ---- disclosure ----
   Rarely used controls and long explanations live behind <details>, which
   needs no script: the CSP allows none. */

details { margin: 0 0 1rem; }
details > :last-child { margin-bottom: 0; }

summary {
  cursor: pointer;
  font-weight: 600;
  color: var(--accent);
  min-height: 2.25rem;
  padding: 0.35rem 0;
}

details[open] > summary { margin-bottom: 0.5rem; }
details.more > summary { color: var(--text-muted); font-size: 0.92rem; font-weight: 550; }
details.more > summary:hover { color: var(--text); }

details.panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  box-shadow: var(--shadow);
  padding: 0 1.1rem;
  margin: 0 0 1.25rem;
}
details.panel > summary { font-size: 1.05rem; padding: 0.8rem 0; }
details.panel[open] { padding-bottom: 1.1rem; }

.kv details, fieldset > details:last-child { margin: 0.2rem 0 0; }

.sub { display: block; font-size: 0.87rem; color: var(--text-muted); font-weight: 400; }
.badges { display: flex; flex-wrap: wrap; gap: 0.3rem; }
.reason { font-size: 1.05rem; }

/* ---- misc ---- */

pre {
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 0.7rem 0.8rem;
  margin: 0 0 0.75rem;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
  font-family: var(--mono);
  font-size: 0.88rem;
}

.empty {
  text-align: center;
  padding: 2.25rem 1rem;
  color: var(--text-muted);
  background: var(--surface);
  border: 1px dashed var(--border-strong);
  border-radius: var(--radius);
  margin: 0 0 1.25rem;
}

.empty p { margin: 0; }

.list-plain { list-style: none; margin: 0; padding: 0; }
.list-plain li + li { margin-top: 0.15rem; }

/* ---- filter tabs & pagination ---- */

nav.tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 0.35rem;
  margin: 0 0 1.1rem;
}

nav.tabs a {
  display: inline-flex;
  align-items: center;
  padding: 0.35rem 0.85rem;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--text-muted);
  text-decoration: none;
  font-size: 0.9rem;
  font-weight: 550;
  min-height: 2.25rem;
}

nav.tabs a:hover, nav.tabs a:focus-visible {
  border-color: var(--accent);
  color: var(--text);
}

nav.tabs a[aria-current="page"] {
  background: var(--accent-soft);
  border-color: var(--accent);
  color: var(--accent);
  font-weight: 650;
}

.pager {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.6rem;
  margin: 0 0 1.25rem;
}

.pager-links {
  display: flex;
  gap: 0.5rem;
}

@media (prefers-reduced-motion: no-preference) {
  a, button, .btn, .stat { transition: background-color .12s ease, border-color .12s ease, color .12s ease; }
}
"#;

fn layout(title: &str, body: Markup) -> Markup {
    layout_at(title, None, body)
}

/// `current` is the nav href to mark as the active section (`aria-current`).
fn layout_at(title: &str, current: Option<&str>, body: Markup) -> Markup {
    const SECTIONS: [(&str, &str); 5] = [
        ("/", "Overview"),
        ("/ui/requests", "Requests"),
        ("/ui/grants", "Grants"),
        ("/ui/policies", "Policies"),
        ("/ui/secrets", "Secrets"),
    ];
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                meta name="color-scheme" content="light dark";
                title { (title) " — Keychute" }
                style { (maud::PreEscaped(STYLE)) }
            }
            body {
                header .topbar {
                    div .topbar-inner {
                        a .brand href="/" {
                            span .brand-mark aria-hidden="true" { "K" }
                            span { "Keychute" }
                        }
                        nav .sections aria-label="Sections" {
                            @for (href, label) in SECTIONS {
                                a href=(href) aria-current=[
                                    (current == Some(href)).then_some("page")
                                ] { (label) }
                            }
                        }
                    }
                }
                main { (body) }
            }
        }
    }
}

fn html_page_at(title: &str, current: &str, body: Markup) -> Html<String> {
    Html(layout_at(title, Some(current), body).into_string())
}

fn tier_badge_class(tier: Tier) -> &'static str {
    match tier {
        Tier::Brokered => "badge badge-ok",
        Tier::TrustedClient => "badge",
        Tier::CooperatingClient => "badge badge-warn",
        Tier::Direct => "badge badge-danger",
    }
}

/// Short badge for a tier: the long [`Tier::human_label`] belongs in the
/// grant block, not in a table cell that has to fit on a phone.
fn tier_badge(tier: Tier) -> Markup {
    html! { span class=(tier_badge_class(tier)) title=(tier.human_label()) { (tier.as_str()) } }
}

/// Badge for a mechanism string as stored (may be an unknown legacy value).
/// A mechanism fixes its tier, so the badge carries the tier's colour and
/// label rather than spending a second table column on it.
fn mechanism_badge(mechanism: &str) -> Markup {
    match Mechanism::from_str_opt(mechanism).map(|m| m.tier()) {
        Some(tier) => html! {
            span class=(tier_badge_class(tier)) title=(tier.human_label()) { (mechanism) }
        },
        None => html! { span .badge .mono { (mechanism) } },
    }
}

/// Compact duration for display, e.g. `45s`, `10m`, `1h 30m`, `2d 4h`.
fn duration_label(secs: u64) -> String {
    let (d, h, m, s) = (
        secs / 86_400,
        secs % 86_400 / 3600,
        secs % 3600 / 60,
        secs % 60,
    );
    let units = [(d, "d"), (h, "h"), (m, "m"), (s, "s")];
    let Some(first) = units.iter().position(|(n, _)| *n > 0) else {
        return "0s".to_owned();
    };
    // Exact, never rounded: these label limits the server enforces, and
    // showing a stricter one than the real limit would mislead.
    units[first..]
        .iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, unit)| format!("{n}{unit}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// "in 23m" / "5m ago", with the absolute time for a hover.
fn relative_time(at: DateTime<Utc>, now: DateTime<Utc>) -> Markup {
    let secs = (at - now).num_seconds();
    let label = if secs >= 0 {
        format!("in {}", duration_label(secs.unsigned_abs()))
    } else {
        format!("{} ago", duration_label(secs.unsigned_abs()))
    };
    html! { span title=(at.format("%Y-%m-%d %H:%M:%S UTC")) { (label) } }
}

fn policy_outcome_badge(outcome: &str) -> Markup {
    let class = match outcome {
        "auto-approve" => "badge badge-warn",
        "deny" => "badge badge-danger",
        "notify-only" => "badge",
        _ => "badge badge-ok",
    };
    html! { span class=(class) { (outcome) } }
}

fn request_state_badge(state: &str) -> Markup {
    let class = match state {
        "approved" => "badge badge-ok",
        "denied" => "badge badge-danger",
        _ => "badge badge-warn",
    };
    html! { span class=(class) { (state) } }
}

/// Page title plus optional one-line explanation, shared by every section.
fn page_head(title: &str, lede: Markup) -> Markup {
    html! {
        div .page-head {
            h1 { (title) }
            p .lede { (lede) }
        }
    }
}

fn empty_state(msg: &str) -> Markup {
    html! { div .empty { p { (msg) } } }
}

fn age_label(created_at: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let secs = (now - created_at).num_seconds().max(0);
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    }
}

/// Compact relative time for a past instant ("just now", "45s ago", "12m ago",
/// "3h 15m ago", "5d 2h ago"). Unlike `duration_label` (which labels
/// server-enforced limits and must stay exact to the second), a past timestamp
/// only needs two units to scan cleanly — the exact UTC instant is shown
/// alongside it.
fn past_relative_label(at: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let secs = (now - at).num_seconds();
    if secs <= 0 {
        return "just now".to_owned();
    }
    if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        let m = secs / 60;
        let s = secs % 60;
        if s == 0 {
            format!("{m}m ago")
        } else {
            format!("{m}m {s}s ago")
        }
    } else if secs < 86_400 {
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        if m == 0 {
            format!("{h}h ago")
        } else {
            format!("{h}h {m}m ago")
        }
    } else {
        let d = secs / 86_400;
        let h = (secs % 86_400) / 3600;
        if h == 0 {
            format!("{d}d ago")
        } else {
            format!("{d}d {h}h ago")
        }
    }
}

fn tier_from_str(s: &str) -> Option<Tier> {
    match s {
        "brokered" => Some(Tier::Brokered),
        "trusted-client" => Some(Tier::TrustedClient),
        "cooperating-client" => Some(Tier::CooperatingClient),
        "direct" => Some(Tier::Direct),
        _ => None,
    }
}

fn parse_constraints(row: &AccessRequestRow) -> UiResult<Constraints> {
    serde_json::from_value(row.constraints.clone())
        .map_err(|e| anyhow::anyhow!("bad constraints jsonb on request {}: {e}", row.id).into())
}

fn parse_mechanism(s: &str) -> UiResult<Mechanism> {
    Mechanism::from_str_opt(s)
        .ok_or_else(|| anyhow::anyhow!("unknown mechanism {s:?} on stored row").into())
}

/// SERVER-PARSED grant summary: the authoritative "what you are approving"
/// block (DESIGN §6). Everything here is server vocabulary derived from the
/// stored, validated constraints — never the client's narration.
fn grant_block(mechanism: Mechanism, constraints: &Constraints, secret_line: Markup) -> Markup {
    let tier = mechanism.tier();
    // Origins, methods and paths are what a brokered grant is scoped by, so
    // there an empty list is itself worth seeing. Other mechanisms only carry
    // the ones they use, and a column of "(none)" rows is noise.
    let show_scope = |empty: bool| !empty || mechanism == Mechanism::Brokered;
    html! {
        section .grant-block {
            span .block-label { "What the server will enforce" }
            h2 { "What you are approving" }
            table .kv {
                tr { th { "Secret" } td { (secret_line) } }
                tr { th { "Mechanism" }
                    td { (mechanism_badge(mechanism.as_str())) " " span .muted { (tier.human_label()) } }
                }
                @if show_scope(constraints.origins.is_empty()) {
                    tr { th { "Origins" }
                        td {
                            @if constraints.origins.is_empty() { span .muted { "(none)" } }
                            @else {
                                ul .list-plain {
                                    @for o in &constraints.origins { li .mono { (o.to_display()) } }
                                }
                            }
                        }
                    }
                }
                @if show_scope(constraints.methods.is_empty()) {
                    tr { th { "Methods" }
                        td {
                            @if constraints.methods.is_empty() { span .muted { "(none)" } }
                            @else { span .mono { (constraints.methods.join(", ")) } }
                        }
                    }
                }
                @if show_scope(constraints.path_prefixes.is_empty()) {
                    tr { th { "Path prefixes" }
                        td {
                            @if constraints.path_prefixes.is_empty() { span .muted { "(none)" } }
                            @else {
                                ul .list-plain {
                                    @for p in &constraints.path_prefixes { li .mono { (p) } }
                                }
                                // Stored canonical (`api/requests.rs` canonicalizes
                                // every submitted prefix), and the proxy matches the
                                // canonicalized request path against these. Say so:
                                // a client is free to display `/users/%7Ealice`
                                // while the path actually sent is `/users/~alice`,
                                // and the line below is the one that decides.
                                details .more {
                                    summary { "How paths are matched" }
                                    p .muted {
                                        "Canonical form: percent-escapes are decoded once. "
                                        "The request is matched and forwarded using these "
                                        "paths, whatever spelling the client shows below."
                                    }
                                }
                            }
                        }
                    }
                }
                tr { th { "Lasts" }
                    td {
                        span title={ (constraints.ttl_seconds) " seconds" } {
                            (duration_label(constraints.ttl_seconds))
                        }
                        " · "
                        @match constraints.max_uses {
                            Some(n) => { "at most " (n) @if n == 1 { " use" } @else { " uses" } }
                            None => {
                                @if mechanism.is_releasing() { "1 use (releasing default)" }
                                @else { "unlimited uses within TTL" }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The `target` a client may put in its structured context, if it is a string.
///
/// `keychute curl` writes `"target": "GET https://host/path?query"` here so the
/// operator sees the query string, which no constraint covers. It is still
/// client narration, so it is lifted out and labelled as a claim rather than
/// left to read as fact among the other keys. It stays in the JSON below too:
/// this promotes it, it does not launder it.
fn claimed_target(structured: Option<&serde_json::Value>) -> Option<&str> {
    structured?.get("target")?.as_str()
}

/// The claimed SSH session summary attached by `keychute ssh` under
/// `structured.ssh.target`, if it is a string. Client-asserted only —
/// promoted for readability on `cli-read` requests, never treated as a
/// server-enforced constraint.
fn claimed_ssh_target(structured: Option<&serde_json::Value>) -> Option<&str> {
    structured?.get("ssh")?.get("target")?.as_str()
}

/// Client-asserted context block. ALL values here are untrusted client input
/// and render as text nodes only — maud escapes them.
fn context_block(context: Option<&RequestContext>, mechanism: Mechanism) -> Markup {
    html! {
        section .context-block {
            span .block-label { "What the client claims" }
            p .muted {
                "Unchecked: an agent under prompt injection can write anything here, "
                "and none of it changes what the server enforces."
            }
            @if mechanism == Mechanism::CliRead {
                p .caveat {
                    "Tier-2 caveat: this is tagged as coming from the keychute CLI, "
                    "but the reason above is the agent's own words — and the agent can "
                    "read the released secret from stdout."
                }
            }
            @match context {
                Some(ctx) => {
                    h3 { "Reason" }
                    @if ctx.reason.is_empty() { p .muted { "(no reason given)" } }
                    @else { p .reason { (ctx.reason) } }
                    // Brokered only. The caveat below describes what a BROKERED
                    // grant constrains — an origin, a method, a canonical path,
                    // and a query string forwarded as written. No other
                    // mechanism has any of that, and `target` is a key any
                    // client can put in its own context: on a cli-read or
                    // autofill request this block would have told the operator
                    // the server enforces protections that do not exist there,
                    // on the strength of a string the client chose. The value
                    // still renders below with the rest of the structured
                    // context, as one more thing the client claims.
                    @if let Some(target) = claimed_target(ctx.structured.as_ref())
                        .filter(|_| mechanism == Mechanism::Brokered) {
                        h3 { "Target claimed by the client" }
                        p .mono { (target) }
                        p .caveat {
                            "A claim, not a constraint: only the origin, method and path "
                            "above are enforced. A query string is forwarded as written."
                        }
                    }
                    @if let Some(ssh_target) = claimed_ssh_target(ctx.structured.as_ref())
                        .filter(|_| mechanism == Mechanism::CliRead) {
                        h3 { "SSH session claimed by the client" }
                        p .mono { (ssh_target) }
                        p .caveat {
                            "A claim, not a constraint: tier-2 cli-read releases the SSH key once to "
                            "the client container, where keychute ssh loads it into an ephemeral local "
                            "ssh-agent without writing it to stdout or disk."
                        }
                    }
                    @if let Some(structured) = &ctx.structured {
                        details .more {
                            summary { "Structured context" }
                            pre {
                                (serde_json::to_string_pretty(structured)
                                    .unwrap_or_else(|_| "(unrenderable)".to_owned()))
                            }
                        }
                    }
                }
                None => { p .muted { "(no context available)" } }
            }
        }
    }
}

/// Decrypt the stored request context, if any. Ephemeral-KEK rows are opened
/// with the process key; anything undecryptable renders as absent.
fn decrypt_context(state: &AppState, row: &AccessRequestRow) -> Option<RequestContext> {
    let (ct, nonce, dek, kek_id) = (
        row.context_ciphertext.as_deref()?,
        row.context_nonce.as_deref()?,
        row.context_wrapped_dek.as_deref()?,
        row.context_kek_id.as_deref()?,
    );
    let aad = AadContext::RequestContext { request_id: row.id };
    let opened = if kek_id == EPHEMERAL_KEK_ID {
        state.ephemeral_kek.open(ct, nonce, dek, aad)
    } else {
        state.keyset.open(ct, nonce, dek, kek_id, aad)
    };
    match opened {
        Ok(plain) => {
            use secrecy::ExposeSecret;
            serde_json::from_slice(plain.expose_secret()).ok()
        }
        Err(err) => {
            tracing::warn!(request_id = %row.id, error = %err, "request context undecryptable");
            None
        }
    }
}

// ---------------------------------------------------------------------------
// GET / — landing page

/// `/ui` and `/ui/` are not pages of their own: they are what an operator
/// types after seeing a `/ui/...` link. Send them to the overview.
async fn ui_root() -> Redirect {
    Redirect::to("/")
}

/// The page a browser lands on at the bare hostname. It answers "is anything
/// waiting for me?" first — that is the only time-critical thing Keychute
/// asks of a human — and then signposts the rest of the UI.
///
/// Authenticated like every other UI page: the counts describe which secrets
/// exist and who is currently holding a grant, so they are not public.
async fn overview_page(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> UiResult<Html<String>> {
    let op = operator(&state, &headers).await?;
    // Counted in SQL, never listed: the rows behind the first two counts carry
    // encrypted client context and passthrough payloads, and a page that only
    // shows a number has no business loading either. The pending count's
    // expiry predicate is the database clock, matching what /ui/requests
    // filters on and what the approve transition enforces.
    let pending = db::count_pending(&state.db).await?;
    let grants =
        db::ui_ext::count_active_grants(&state.db, state.config.limits.replay_window_seconds)
            .await?;
    let policies = db::count_policies(&state.db).await?;
    let secrets = db::count_secrets(&state.db).await?;

    Ok(html_page_at(
        "Overview",
        "/",
        html! {
            div .page-head { h1 { "Overview" } }

            @if pending > 0 {
                div .callout .callout-attention {
                    p {
                        b {
                            (pending)
                            @if pending == 1 { " request is" } @else { " requests are" }
                            " waiting for your decision."
                        }
                        " "
                        a href="/ui/requests" { "Review now" }
                    }
                }
            } @else {
                div .callout .callout-calm {
                    p { "Nothing is waiting for your decision." }
                }
            }

            // Each tile is the section link itself: on a phone the whole card
            // is the tap target, not a word inside a table cell.
            ul .stats {
                li {
                    a .stat .stat-alert[pending > 0] href="/ui/requests" {
                        span .stat-name { "Requests" }
                        span .stat-value { (pending) " pending" }
                    }
                }
                li {
                    a .stat href="/ui/grants" {
                        span .stat-name { "Grants" }
                        span .stat-value { (grants) " active" }
                    }
                }
                li {
                    a .stat href="/ui/policies" {
                        span .stat-name { "Policies" }
                        span .stat-value { (policies) }
                    }
                }
                li {
                    a .stat href="/ui/secrets" {
                        span .stat-name { "Secrets" }
                        span .stat-value { (secrets) " stored" }
                    }
                }
            }
            p .muted { "Signed in as " span .mono { (op.subject) } "." }
        },
    ))
}

// ---------------------------------------------------------------------------
// GET /ui/requests

const PAST_REQUESTS_PAGE_SIZE: i64 = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestsView {
    Pending,
    Past(db::ui_ext::PastRequestFilter),
}

impl RequestsView {
    fn parse(raw: Option<&str>) -> UiResult<Self> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("pending") => Ok(Self::Pending),
            Some("past") => Ok(Self::Past(db::ui_ext::PastRequestFilter::All)),
            Some("approved") => Ok(Self::Past(db::ui_ext::PastRequestFilter::Approved)),
            Some("denied") => Ok(Self::Past(db::ui_ext::PastRequestFilter::Denied)),
            Some("expired") => Ok(Self::Past(db::ui_ext::PastRequestFilter::Expired)),
            Some(_) => Err(UiError::bad_request("unknown request state filter")),
        }
    }

    fn query_param(self) -> Option<&'static str> {
        match self {
            Self::Pending => None,
            Self::Past(db::ui_ext::PastRequestFilter::All) => Some("past"),
            Self::Past(db::ui_ext::PastRequestFilter::Approved) => Some("approved"),
            Self::Past(db::ui_ext::PastRequestFilter::Denied) => Some("denied"),
            Self::Past(db::ui_ext::PastRequestFilter::Expired) => Some("expired"),
        }
    }

    fn href(self, page: u32) -> String {
        match self.query_param() {
            None => "/ui/requests".to_owned(),
            Some(state) if page <= 1 => format!("/ui/requests?state={state}"),
            Some(state) => format!("/ui/requests?state={state}&page={page}"),
        }
    }
}

#[derive(Deserialize, Default)]
struct RequestsQuery {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    page: Option<String>,
}

fn parse_page(raw: Option<&str>) -> UiResult<u32> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(1),
        Some(s) => s
            .parse::<u32>()
            .ok()
            .filter(|&n| n >= 1)
            .ok_or_else(|| UiError::bad_request("invalid page number")),
    }
}

fn requests_tabs(active: RequestsView) -> Markup {
    const TABS: [(RequestsView, &str); 5] = [
        (RequestsView::Pending, "Pending"),
        (
            RequestsView::Past(db::ui_ext::PastRequestFilter::All),
            "All past",
        ),
        (
            RequestsView::Past(db::ui_ext::PastRequestFilter::Approved),
            "Approved",
        ),
        (
            RequestsView::Past(db::ui_ext::PastRequestFilter::Denied),
            "Denied",
        ),
        (
            RequestsView::Past(db::ui_ext::PastRequestFilter::Expired),
            "Expired",
        ),
    ];
    html! {
        nav .tabs aria-label="Request state" {
            @for (view, label) in TABS {
                a href=(view.href(1)) aria-current=[(active == view).then_some("page")] {
                    (label)
                }
            }
        }
    }
}

async fn requests_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<RequestsQuery>,
) -> UiResult<Html<String>> {
    operator(&state, &headers).await?;
    let view = RequestsView::parse(query.state.as_deref())?;
    let page = parse_page(query.page.as_deref())?;
    // Database clock: the approve/deny transitions enforce `expires_at` with
    // SQL now(), so filtering here on a skewed process clock would either
    // hide a still-approvable request ("No pending requests") or offer a form
    // whose submission is guaranteed to 409.
    let now = db::db_now(&state.db).await?;
    match view {
        RequestsView::Pending => {
            let rows: Vec<AccessRequestRow> = db::list_pending(&state.db)
                .await?
                .into_iter()
                .filter(|r| r.expires_at > now)
                .collect();
            Ok(html_page_at(
                "Pending requests",
                "/ui/requests",
                html! {
                    div .page-head { h1 { "Pending requests" } }
                    (requests_tabs(view))
                    @if rows.is_empty() { (empty_state("No pending requests.")) }
                    @else {
                        div .table-wrap .stack-wrap {
                            table .stack {
                                thead {
                                    tr {
                                        th { "Client" } th { "Secret" } th { "Mechanism" }
                                        th .numeric { "Age" } th { span .muted { "Action" } }
                                    }
                                }
                                tbody {
                                    @for r in &rows {
                                        tr {
                                            td data-label="Client" { b { (r.client_name) } }
                                            td data-label="Secret" { span .mono { (r.secret_name) } }
                                            td data-label="Mechanism" { (mechanism_badge(&r.mechanism)) }
                                            td .numeric data-label="Age" { (age_label(r.created_at, now)) }
                                            td .actions data-label="" {
                                                a .btn .small href={ "/ui/requests/" (r.id) } { "Review" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
            ))
        }
        RequestsView::Past(filter) => {
            let offset = i64::from(page - 1) * PAST_REQUESTS_PAGE_SIZE;
            let mut rows = db::ui_ext::list_past_requests(
                &state.db,
                filter,
                PAST_REQUESTS_PAGE_SIZE + 1,
                offset,
            )
            .await?;
            let has_next = rows.len() as i64 > PAST_REQUESTS_PAGE_SIZE;
            rows.truncate(PAST_REQUESTS_PAGE_SIZE as usize);
            let has_prev = page > 1;
            let (title, empty_msg) = match filter {
                db::ui_ext::PastRequestFilter::All => ("Past requests", "No past requests yet."),
                db::ui_ext::PastRequestFilter::Approved => {
                    ("Approved requests", "No approved requests yet.")
                }
                db::ui_ext::PastRequestFilter::Denied => {
                    ("Denied requests", "No denied requests yet.")
                }
                db::ui_ext::PastRequestFilter::Expired => {
                    ("Expired requests", "No expired requests yet.")
                }
            };
            Ok(html_page_at(
                title,
                "/ui/requests",
                html! {
                    (page_head(title, html! {
                        "Resolved and expired requests, newest first. Open any request to "
                        "inspect its constraints and retained context."
                    }))
                    (requests_tabs(view))
                    @if rows.is_empty() {
                        @if page > 1 {
                            (empty_state("No more past requests on this page."))
                        } @else {
                            (empty_state(empty_msg))
                        }
                    } @else {
                        div .table-wrap .stack-wrap {
                            table .stack {
                                thead {
                                    tr {
                                        th { "Client" } th { "Secret" } th { "Mechanism" }
                                        th { "Outcome" } th { "Resolved" }
                                        th { span .muted { "Action" } }
                                    }
                                }
                                tbody {
                                    @for r in &rows {
                                        @let released = r.released_secret_name
                                            .as_deref()
                                            .unwrap_or(&r.secret_name);
                                        tr {
                                            td data-label="Client" { b { (r.client_name) } }
                                            td data-label="Secret" {
                                                span .mono { (released) }
                                                @if released != r.secret_name {
                                                    span .sub {
                                                        "requested " span .mono { (r.secret_name) }
                                                    }
                                                }
                                            }
                                            td data-label="Mechanism" { (mechanism_badge(&r.mechanism)) }
                                            td data-label="Outcome" {
                                                (request_state_badge(&r.state))
                                                @if let Some(by) = &r.resolved_by {
                                                    span .sub {
                                                        "by " (by)
                                                        @if r.notify_only { " · notify-only" }
                                                    }
                                                }
                                                @if let Some(reason) = r.deny_reason.as_deref()
                                                    .filter(|s| !s.is_empty() && *s != "denied by operator")
                                                {
                                                    span .sub { (reason) }
                                                }
                                            }
                                            td data-label="Resolved" {
                                                span title=(r.resolved_at.format("%Y-%m-%d %H:%M:%S UTC")) {
                                                    (past_relative_label(r.resolved_at, now))
                                                }
                                                span .sub { (r.resolved_at.format("%Y-%m-%d %H:%M UTC")) }
                                            }
                                            td .actions data-label="" {
                                                a .btn .small href={ "/ui/requests/" (r.id) } { "View" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    @if has_prev || has_next {
                        nav .pager aria-label="Pagination" {
                            span .muted { "Page " (page) }
                            div .pager-links {
                                @if has_prev {
                                    a .btn .small href=(view.href(page - 1)) { "← Newer" }
                                }
                                @if has_next {
                                    a .btn .small href=(view.href(page + 1)) { "Older →" }
                                }
                            }
                        }
                    }
                },
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// GET /ui/requests/{id}

/// Hidden field carrying the render-time answer to "is this secret stored?".
/// The approve handler refuses (409) when reality no longer matches it, so a
/// stale form can never silently change which credential is released.
const F_SECRET_PRESENT: &str = "secret_present";

/// The picker offered when the requested name is not stored: "release one of
/// the secrets you already have instead". Only rendered on that form, and the
/// approve handler refuses it on the stored-secret form.
const F_SUBSTITUTE: &str = "substitute_secret";

/// 409 body when the stored secret the operator picked in [`F_SUBSTITUTE`]
/// changed between render and submit.
const SUBSTITUTE_STATE_CHANGED: &str =
    "The stored secret you picked changed while you were reviewing: it was \
     removed, disabled, or rotated since the page loaded, so approving would \
     have released a version nobody reviewed. Nothing was approved. Pick again.";

/// Wording shared by the GET banner and the 409 body.
const SECRET_STATE_CHANGED: &str =
    "This secret changed while you were reviewing: it was stored, removed, or \
     rotated since the page loaded, so the form no longer meant what it said. \
     Nothing was approved. Check the details below and decide again.";

async fn request_detail_page(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> UiResult<Html<String>> {
    let op = operator(&state, &headers).await?;
    let row = db::get_request(&state.db, id)
        .await?
        .ok_or_else(|| UiError::new(StatusCode::NOT_FOUND, "no such request"))?;
    // Database clock: this decides approval-form vs read-only resolved page
    // on `expires_at`, which the approve transition enforces with SQL now().
    let now = db::db_now(&state.db).await?;
    render_request_detail(&state, &op, &row, now, None).await
}

/// Render the approval page for `row`. `notice` renders as a banner above the
/// forms; the approve handler passes it when re-rendering after a 409 so the
/// operator re-decides against the page's new state.
async fn render_request_detail(
    state: &AppState,
    op: &Operator,
    row: &AccessRequestRow,
    now: DateTime<Utc>,
    notice: Option<&str>,
) -> UiResult<Html<String>> {
    let id = row.id;
    if row.state != "pending" || row.expires_at <= now {
        let label = if row.state == "pending" {
            "expired"
        } else {
            row.state.as_str()
        };
        // Read-only detail, no approval/denial controls. This is what the
        // notify-only FYI push links to ("View request" on an
        // already-approved row): the operator must be able to inspect what
        // was released — mechanism, normalized constraints, retained context
        // — not just the bare state.
        let mechanism = parse_mechanism(&row.mechanism)?;
        let constraints = parse_constraints(row)?;
        // What was RELEASED, which is not always what was asked for: an
        // approval may substitute a stored secret for a name the client got
        // wrong, and only the grant records which one. The request row keeps
        // the requested name forever, so read the released name off the grant
        // and say so — this page exists to show what actually happened.
        let released = db::get_grant_for_request(&state.db, row.id)
            .await?
            .map(|g| g.secret_name)
            .unwrap_or_else(|| row.secret_name.clone());
        let substituted = released != row.secret_name;
        let secret = db::get_secret_by_name(&state.db, &released).await?;
        let context = decrypt_context(state, row);
        let secret_line = html! {
            @match &secret {
                Some(s) => {
                    span .mono { (s.name) } " "
                    span .muted {
                        "(stored, version " (s.current_version)
                        ", max tier: "
                        (Tier::from_int(s.max_tier).map(|t| t.as_str()).unwrap_or("?"))
                        ")"
                    }
                }
                None => { span .mono { (released) } }
            }
            @if substituted {
                " "
                span .caveat {
                    "(released in place of " (row.secret_name) ", which is not stored)"
                }
            }
        };
        return Ok(html_page_at(
            "Request resolved",
            "/ui/requests",
            html! {
                div .page-head {
                    h1 { "Request from " (row.client_name) }
                    p .lede {
                        (request_state_badge(label))
                        " — this request can no longer be acted on."
                    }
                }
                div .card {
                    table .kv {
                        tr {
                            th { "Created" }
                            td {
                                (past_relative_label(row.created_at, now))
                                " "
                                span .muted { "(" (row.created_at.format("%Y-%m-%d %H:%M:%S UTC")) ")" }
                            }
                        }
                        @if let Some(by) = &row.resolved_by {
                            tr { th { "Resolved by" } td { (by) } }
                        }
                        @if let Some(at) = row.resolved_at {
                            tr { th { "Resolved at" } td { (at.format("%Y-%m-%d %H:%M:%S UTC")) } }
                        } @else if label == "expired" {
                            tr { th { "Expired at" } td { (row.expires_at.format("%Y-%m-%d %H:%M:%S UTC")) } }
                        }
                        @if let Some(reason) = &row.deny_reason {
                            tr { th { "Deny reason" } td { (reason) } }
                        }
                    }
                }
                (grant_block(mechanism, &constraints, secret_line))
                (context_block(context.as_ref(), mechanism))
                p {
                    a .btn-link href=(new_policy_href(&row.client_name, &released, mechanism, &constraints)) {
                        "Create a policy for requests like this"
                    }
                }
                p { a .btn-link href="/ui/requests?state=past" { "← Back to past requests" } }
            },
        ));
    }
    if policy_cap_elapsed(row.policy_not_after, now) {
        return Ok(html_page_at(
            "Request no longer approvable",
            "/ui/requests",
            html! {
                div .page-head {
                    h1 { "Request no longer approvable" }
                    p .lede .mono { (row.id) }
                }
                div .callout .callout-danger {
                    p {
                        "The standing policy this request matched has "
                        b { "expired" }
                        ", so any grant issued now would already be past its cap. "
                        "This request can no longer be approved and must be re-submitted \
                         by the client."
                    }
                }
                p { a .btn-link href="/ui/requests" { "← Back to pending requests" } }
            },
        ));
    }
    let mechanism = parse_mechanism(&row.mechanism)?;
    let constraints = parse_constraints(row)?;
    let secret = db::get_secret_by_name(&state.db, &row.secret_name).await?;
    let context = decrypt_context(state, row);

    let secret_line = match &secret {
        Some(s) => html! {
            span .mono { (s.name) } " "
            span .muted {
                "(stored, version " (s.current_version)
                ", max tier: "
                (Tier::from_int(s.max_tier).map(|t| t.as_str()).unwrap_or("?"))
                ")"
            }
            // Who put these bytes here matters to the decision: a deposited,
            // unreviewed value was chosen by the client, not by you.
            @if !s.operator_vetted {
                " "
                span .caveat { "(deposited by a client — not yet reviewed by you)" }
            }
        },
        None => html! {
            span .mono { (row.secret_name) } " "
            span .caveat { "(NOT stored in Keychute — value required below)" }
        },
    };

    // Nothing is stored under the requested name: the operator may have the
    // credential under a name the client guessed wrong, so offer their stored
    // secrets as an alternative to typing the value in again.
    let substitutes = match &secret {
        Some(_) => Vec::new(),
        None => substitute_candidates(state, mechanism).await?,
    };

    // The marker is folded into the approve token's MAC, so the token is only
    // valid for the state this page was rendered against and the hidden field
    // cannot be swapped independently of it.
    let secret_present = secret_state_marker(secret.as_ref());
    let secret_present = secret_present.as_str();
    // CSRF tokens are minted on the PROCESS clock because `check_post` ->
    // `verify_token` measures their TTL against `Utc::now()`. `now` here is
    // the database clock (it gates request expiry, which SQL enforces), and
    // issuing against one clock while verifying against the other would let
    // even a second of skew reject a freshly submitted form — or, with real
    // NTP drift, every form forever.
    let csrf_now = Utc::now();
    let approve_token = csrf::issue_token(
        &state.keyset,
        R_APPROVE,
        &id.to_string(),
        &op.subject,
        secret_present,
        csrf_now,
    );
    let deny_token = csrf::issue_token(
        &state.keyset,
        R_DENY,
        &id.to_string(),
        &op.subject,
        "",
        csrf_now,
    );
    let default_tier = mechanism.tier();

    Ok(html_page_at(
        "Approve request",
        "/ui/requests",
        html! {
            div .page-head {
                h1 { "Access request from " (row.client_name) }
                p .lede {
                    "Created " (age_label(row.created_at, now)) " ago · expires at "
                    (row.expires_at.format("%Y-%m-%d %H:%M:%S UTC"))
                }
            }
            @if let Some(text) = notice {
                div .callout .callout-danger {
                    p .caveat { (text) }
                }
            }
            (grant_block(mechanism, &constraints, secret_line))
            (context_block(context.as_ref(), mechanism))

            div .card {
                h2 { "Your decision" }
                form method="post" action={ "/ui/requests/" (id) "/approve" } {
                    input type="hidden" name="csrf_token" value=(approve_token);
                    input type="hidden" name=(F_SECRET_PRESENT) value=(secret_present);
                    @if secret.is_none() {
                        fieldset {
                            legend { "This secret isn't stored yet" }
                            @if substitutes.is_empty() {
                                p .muted {
                                    "No stored secret can serve this tier, so enter the "
                                    "value to release."
                                }
                            } @else {
                                label {
                                    "Release a stored secret instead"
                                    span .sub {
                                        "If the client guessed the name wrong. The grant is "
                                        "issued against the secret you pick, and the value "
                                        "field is ignored."
                                    }
                                    select name=(F_SUBSTITUTE) {
                                        option value="" selected {
                                            "— none: enter the value below —"
                                        }
                                        @for s in &substitutes {
                                            option value=(substitute_option_value(s)) {
                                                (s.name)
                                                " (version " (s.current_version)
                                                ", max tier: "
                                                (Tier::from_int(s.max_tier)
                                                    .map(|t| t.as_str()).unwrap_or("?"))
                                                // Substituting is a human decision, so an
                                                // unreviewed deposit is a legitimate choice
                                                // here — but the operator should know they
                                                // are handing over bytes a CLIENT chose.
                                                @if !s.operator_vetted {
                                                    ", deposited by a client, unreviewed"
                                                }
                                                ")"
                                            }
                                        }
                                    }
                                }
                            }
                            label {
                                @if substitutes.is_empty() { "Secret value" } @else { "Or enter the secret value" }
                                input type="password" name="secret_value" autocomplete="off"
                                    autocapitalize="off" autocorrect="off" spellcheck="false";
                            }
                            label .check {
                                input type="checkbox" name="store_secret" value="on";
                                span {
                                    "Store this secret in Keychute"
                                    span .sub { "Otherwise it is released once, to this grant only." }
                                }
                            }
                            details .more {
                                summary { "Storage options" }
                                p .muted {
                                    "Max tier when stored: " b { (default_tier.as_str()) }
                                    ", the tier you are approving. Widen it later from the "
                                    "secrets page if you mean to."
                                }
                                input type="hidden" name="store_max_tier" value=(default_tier.as_str());
                                div .field-grid {
                                    label {
                                        "Injection kind"
                                        select name="injection_kind" {
                                            option value="bearer" selected { "bearer (Authorization: Bearer …)" }
                                            option value="header" { "header (named header)" }
                                            option value="basic" { "basic-password (Authorization: Basic)" }
                                        }
                                    }
                                    label {
                                        "Header name / basic-auth username"
                                        span .sub { "Only for header and basic-password." }
                                        input type="text" name="injection_header"
                                            autocapitalize="off" autocorrect="off" spellcheck="false";
                                    }
                                }
                                label {
                                    "Description"
                                    input type="text" name="store_description";
                                }
                            }
                        }
                    }
                    details .more {
                        summary { "Narrow the grant" }
                        p .muted { "Either value can only shrink what was requested." }
                        div .field-grid {
                            label {
                                "TTL seconds (≤ " (constraints.ttl_seconds) ")"
                                input type="number" name="ttl_seconds" min="1" inputmode="numeric"
                                    max=(constraints.ttl_seconds) placeholder=(constraints.ttl_seconds);
                            }
                            label {
                                "Max uses"
                                input type="number" name="max_uses" min="1" inputmode="numeric";
                            }
                        }
                    }
                    div .actions-bar {
                        button .primary type="submit" { "Approve" }
                        // Submits the deny form below: forms cannot nest, and
                        // this keeps both decisions on one row.
                        button .danger type="submit" form="deny-form" { "Deny" }
                        a .btn-link href="/ui/requests" { "Decide later" }
                    }
                }
                form #deny-form method="post" action={ "/ui/requests/" (id) "/deny" } {
                    input type="hidden" name="csrf_token" value=(deny_token);
                }
            }
            // A GET to a pre-filled form: it decides nothing about this
            // request, which stays pending until approved or denied above.
            p {
                a .btn-link href=(new_policy_href(&row.client_name, &row.secret_name, mechanism, &constraints)) {
                    "Create a policy for requests like this"
                }
            }
        },
    ))
}

// ---------------------------------------------------------------------------
// POST /ui/requests/{id}/approve

/// The one place a HUMAN-supplied production credential enters the process
/// (`secret_value`, for a not-yet-stored secret). `take_secret_value` zeroizes
/// it on the success path, but approval has many fallible checks before that
/// point — a mistyped TTL or a stale-form 409 would otherwise drop the typed
/// credential into the allocator's free list. `Drop` closes every early
/// return at once (matching the zeroize-on-drop discipline in `crypto`).
#[derive(Deserialize)]
struct ApproveForm {
    csrf_token: String,
    /// [`F_SECRET_PRESENT`]: "1"/"0" as rendered. Required.
    #[serde(default)]
    secret_present: Option<String>,
    #[serde(default)]
    ttl_seconds: Option<String>,
    #[serde(default)]
    max_uses: Option<String>,
    #[serde(default)]
    secret_value: Option<String>,
    /// [`F_SUBSTITUTE`]: `"<version>:<name>"` of a stored secret to release
    /// instead of the (absent) requested one. Empty/absent = no substitution.
    #[serde(default)]
    substitute_secret: Option<String>,
    #[serde(default)]
    store_secret: Option<String>,
    #[serde(default)]
    store_max_tier: Option<String>,
    #[serde(default)]
    injection_kind: Option<String>,
    #[serde(default)]
    injection_header: Option<String>,
    #[serde(default)]
    store_description: Option<String>,
}

fn non_empty(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

fn parse_narrow_u64(input: Option<&str>, requested: u64, what: &str) -> UiResult<u64> {
    match input {
        None => Ok(requested),
        Some(raw) => {
            let v: u64 = raw
                .parse()
                .map_err(|_| UiError::bad_request(format!("invalid {what}")))?;
            if v == 0 {
                return Err(UiError::bad_request(format!("{what} must be positive")));
            }
            if v > requested {
                return Err(UiError::bad_request(format!(
                    "{what} may only narrow the request (requested {requested})"
                )));
            }
            Ok(v)
        }
    }
}

/// Refusals for UI edits to rows the config file owns (migration 0009).
const MANAGED_SECRET: &str = "this secret is provisioned from Keychute's config (GitOps): \
     change or remove it there. An edit here would be reverted on the next restart.";
const MANAGED_POLICY: &str = "this policy is provisioned from Keychute's config (GitOps): \
     change or remove it there. An edit here would be reverted on the next restart.";

/// Operator-facing wrapper around [`crate::injection::validate_injection`]
/// (shared with the client deposit endpoint): same rules, UI error shape.
#[allow(clippy::type_complexity)]
fn validate_injection(
    kind: &str,
    header: Option<&str>,
    scope: Option<&str>,
) -> UiResult<(String, Option<String>, Option<String>)> {
    crate::injection::validate_injection(kind, header, scope).map_err(UiError::bad_request)
}

/// Parse the approval form's render-time marker: `Some(true)` = the page was
/// rendered against a stored secret, `Some(false)` = against an absent one,
/// `None` = no usable marker (malformed form).
fn parse_secret_present(rendered: Option<&str>) -> Option<bool> {
    match rendered {
        Some("0") => Some(false),
        Some(s) => s.strip_prefix("1:")?.parse::<i32>().ok().map(|_| true),
        None => None,
    }
}

/// Canonical spelling of the render-time secret-state marker, used both for
/// the hidden field and as the CSRF token's form-state binding so the two can
/// never disagree: `"0"` when no secret is stored under the requested name,
/// `"1:<current_version>"` when one is.
///
/// The VERSION is part of the marker because the approval page displays it
/// while the release path resolves the current version at read time. Without
/// it, an operator who reviewed version 3 could approve moments after a
/// rotation and the client would receive version 4 — a credential nobody
/// reviewed on that page. Including it turns that race into the same 409
/// re-render as a secret appearing or disappearing.
///
/// The grant deliberately still resolves the current version at read time
/// rather than pinning the reviewed one: pinning would keep releasing a
/// retired credential after a rotation, which is the worse failure.
/// Option value for one entry in the substitute picker: `"<version>:<name>"`.
///
/// The version is carried for the same reason [`secret_state_marker`] carries
/// it — the operator picks a secret whose current version the page showed them,
/// and a rotation between render and submit would otherwise release a
/// credential nobody reviewed. Splitting at the FIRST colon keeps names
/// containing colons round-trippable (the version never does).
fn substitute_option_value(secret: &db::SecretRow) -> String {
    format!("{}:{}", secret.current_version, secret.name)
}

/// Inverse of [`substitute_option_value`]: `(version, name)`.
fn parse_substitute_option(raw: &str) -> Option<(i32, &str)> {
    let (version, name) = raw.split_once(':')?;
    let version: i32 = version.parse().ok()?;
    (!name.is_empty()).then_some((version, name))
}

/// Stored secrets that could serve `mechanism`, for the substitute picker.
///
/// Filtered exactly as the approve handler re-checks them (enabled, and the
/// secret's own max tier covers the tier being approved) so the list never
/// offers a choice that submission would reject. The handler re-checks anyway:
/// this list is render-time convenience, not the gate.
async fn substitute_candidates(
    state: &AppState,
    mechanism: Mechanism,
) -> UiResult<Vec<db::SecretRow>> {
    let tier = mechanism.tier().as_int();
    Ok(db::list_secrets(&state.db)
        .await?
        .into_iter()
        .filter(|s| s.enabled && tier <= s.max_tier)
        .collect())
}

fn secret_state_marker(secret: Option<&db::SecretRow>) -> String {
    match secret {
        Some(s) => format!("1:{}", s.current_version),
        None => "0".to_owned(),
    }
}

impl Drop for ApproveForm {
    fn drop(&mut self) {
        if let Some(v) = &mut self.secret_value {
            v.zeroize();
        }
    }
}

fn take_secret_value(form: &mut ApproveForm) -> Option<SecretBytes> {
    let mut raw = form.secret_value.take()?;
    if raw.is_empty() {
        return None;
    }
    let boxed: Box<[u8]> = raw.as_bytes().into();
    raw.zeroize();
    Some(SecretBox::new(boxed))
}

/// True when the request matched a standing policy whose `not_after` has
/// already passed, i.e. `min(now + ttl, policy_not_after)` could only produce a
/// grant that is already expired. Requests with no policy cap are never
/// elapsed.
fn policy_cap_elapsed(policy_not_after: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    matches!(policy_not_after, Some(cap) if cap <= now)
}

/// Re-run the policy engine for a SUBSTITUTED secret: the pending request's
/// client, mechanism and normalized constraints, but the secret the operator
/// picked in its place.
///
/// The request's stored decision (and its `policy_not_after` cap) was computed
/// against a name no stored secret carried, so no rule scoped to the chosen
/// secret — by name or by tag — was ever consulted. Substitution must not be a
/// way around one.
async fn evaluate_substitution(
    state: &AppState,
    row: &AccessRequestRow,
    chosen: &db::SecretRow,
    mechanism: Mechanism,
    constraints: &Constraints,
    now: DateTime<Utc>,
) -> UiResult<policy::Evaluation> {
    let client = db::get_client_by_name(&state.db, &row.client_name)
        .await?
        .ok_or_else(|| UiError::bad_request("the requesting client no longer exists"))?;
    let tags = db::get_tags_for_secret(&state.db, chosen.id).await?;
    let policies = db::list_policies(&state.db).await?;
    let requested = policy::RequestedGrant {
        secret_name: chosen.name.clone(),
        mechanism,
        constraints: constraints.clone(),
    };
    // Fails closed exactly as the create path does: a rule that applies to this
    // secret but cannot be parsed could be the deny that forbids releasing it.
    let (pclient, psecret, prows) = crate::api::requests::policy_inputs(
        &client,
        Some(chosen),
        &tags,
        &requested,
        &policies,
        now,
    )
    .map_err(|_| {
        UiError::bad_request(
            "the policy table holds a rule that applies to that secret and cannot be \
             read; fix it before releasing this secret",
        )
    })?;
    Ok(policy::evaluate(
        &pclient,
        psecret.as_ref(),
        &tags,
        &requested,
        &prows,
        now,
    ))
}

async fn approve(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Form(mut form): Form<ApproveForm>,
) -> UiResult<Response> {
    let op = operator(&state, &headers).await?;
    // The marker is part of the token's MAC input, so it is read before the
    // guard runs — the CSRF check stays the outermost gate, and a submission
    // that drops, edits, or swaps the marker simply fails it (403).
    let submitted_marker = non_empty(&form.secret_present).unwrap_or("");
    check_post(
        &state,
        &headers,
        R_APPROVE,
        &id.to_string(),
        &op.subject,
        submitted_marker,
        &form.csrf_token,
    )?;
    // Past the guard the marker is provably one this server rendered, but
    // parse rather than assume: never accept an unrecognised value (the
    // comparison against current state below is the actual gate).
    parse_secret_present(non_empty(&form.secret_present)).ok_or_else(|| {
        UiError::bad_request("malformed approval form; reload the page and retry")
    })?;
    let row = db::get_request(&state.db, id)
        .await?
        .ok_or_else(|| UiError::new(StatusCode::NOT_FOUND, "no such request"))?;
    // Database clock: the grant deadline computed below is enforced by SQL
    // `now()` predicates, so its base must be the clock that enforces it.
    let now = db::db_now(&state.db).await?;
    if row.state != "pending" || row.expires_at <= now {
        return Err(UiError::new(
            StatusCode::CONFLICT,
            "request is no longer pending",
        ));
    }
    // DESIGN §5: a grant may not outlive the standing policy row it matched.
    // If that cap has already elapsed, approving could only mint a grant that
    // is born expired — refuse instead of handing the client an "approved"
    // state whose grant id can only ever return `grant-expired`.
    if policy_cap_elapsed(row.policy_not_after, now) {
        return Err(UiError::new(
            StatusCode::CONFLICT,
            "the standing policy this request matched has expired: the request is \
             no longer approvable and must be re-submitted",
        ));
    }
    let mechanism = parse_mechanism(&row.mechanism)?;
    let constraints = parse_constraints(&row)?;

    // Narrowing (server-side validated: may only shrink the request).
    let ttl = parse_narrow_u64(
        non_empty(&form.ttl_seconds),
        constraints.ttl_seconds,
        "ttl_seconds",
    )?;
    let requested_uses: Option<u64> = if mechanism.is_releasing() {
        // Releasing tiers are single-use in v1 regardless of the request.
        Some(1)
    } else {
        constraints.max_uses.map(u64::from)
    };
    let max_uses: Option<u64> = match (non_empty(&form.max_uses), requested_uses) {
        (None, base) => base,
        (Some(raw), base) => {
            let v = parse_narrow_u64(Some(raw), base.unwrap_or(u64::MAX), "max_uses")?;
            Some(v)
        }
    };

    let secret = db::get_secret_by_name(&state.db, &row.secret_name).await?;

    // The approval page renders two materially different forms: for an absent
    // secret it asks for the value and promises "released once, to this grant
    // only" unless "store" is ticked; for a stored one it asks for nothing and
    // releases what is stored. If that flipped between render and submit, the
    // submitted form no longer means what the operator was shown — approving
    // either way would release a credential they did not choose. Refuse and
    // re-render so they decide against the new state (same 409 shape as the
    // "resolved concurrently" case below).
    // The marker is authenticated (it is part of the token's MAC input), so a
    // mismatch here can only mean the world moved, never a doctored field.
    // Whole-marker comparison: catches the secret appearing or disappearing
    // AND a rotation that changed its current version since the page was
    // rendered (see `secret_state_marker`).
    if submitted_marker != secret_state_marker(secret.as_ref()) {
        let page =
            render_request_detail(&state, &op, &row, now, Some(SECRET_STATE_CHANGED)).await?;
        return Ok((StatusCode::CONFLICT, page).into_response());
    }

    let secret_value = take_secret_value(&mut form);
    let substitute = non_empty(&form.substitute_secret).map(str::to_owned);
    if secret.is_some() && (secret_value.is_some() || substitute.is_some()) {
        // The stored-secret form has neither a value field nor the substitute
        // picker: either one here means the submission does not match the page
        // it claims to come from.
        return Err(UiError::bad_request(
            "malformed approval form; reload the page and retry",
        ));
    }
    let store_requested = non_empty(&form.store_secret).is_some();

    let grant_id = Uuid::new_v4();
    let mut store: Option<StoreSecretParams> = None;
    let mut passthrough: Option<PassthroughPayload> = None;
    // The secret the grant is actually issued against. Equal to the requested
    // name except on the substitution path below, where the operator chose a
    // stored secret to answer a request that named something else.
    let mut released_name = row.secret_name.clone();
    // ...and WHICH stored row that name meant when the operator decided. Names
    // are reusable since deletion exists, so the approval transaction verifies
    // this id, not just the name (see `db::GrantParams::secret_id`). Stays
    // `None` on the passthrough path, whose payload is not a stored row.
    let mut released_secret_id: Option<Uuid> = None;
    // Extra grant cap from the policy row that governs the SUBSTITUTED secret
    // (the request's own `policy_not_after` was computed against the name the
    // client asked for, which by definition matched no stored secret).
    let mut substitute_cap: Option<DateTime<Utc>> = None;

    match (secret, substitute) {
        (None, Some(raw)) => {
            // Release a stored secret under a different name than the client
            // asked for. Nothing new enters the process here: the value is
            // already stored, already reviewed, and already governed by its own
            // max tier and policy rows — all of which are re-checked below
            // against the LIVE row, not the rendered one.
            if secret_value.is_some() || store_requested {
                return Err(UiError::bad_request(
                    "choose either a stored secret or a new value to store, not both",
                ));
            }
            let (picked_version, picked_name) = parse_substitute_option(&raw).ok_or_else(|| {
                UiError::bad_request("malformed approval form; reload the page and retry")
            })?;
            let chosen = db::get_secret_by_name(&state.db, picked_name).await?;
            // Gone, disabled, or rotated since the page rendered: the operator
            // picked a row that no longer says what it said. Same 409 re-render
            // as a change to the requested name's own state.
            let stale = match &chosen {
                None => true,
                Some(s) => !s.enabled || s.current_version != picked_version,
            };
            if stale {
                let page =
                    render_request_detail(&state, &op, &row, now, Some(SUBSTITUTE_STATE_CHANGED))
                        .await?;
                return Ok((StatusCode::CONFLICT, page).into_response());
            }
            let chosen = chosen.expect("checked above");
            if mechanism.tier().as_int() > chosen.max_tier {
                return Err(UiError::bad_request(
                    "that secret's max tier is below the tier being approved",
                ));
            }
            // Standing policy is evaluated per SECRET, and this one was never
            // evaluated for this request — the request named a secret that does
            // not exist, so a `deny` row scoped to the chosen secret (by name or
            // tag) never applied. Re-evaluate now: an operator substituting a
            // name must not be able to hand over a credential the policy table
            // refuses this client, and any cap on the winning row applies to the
            // grant minted from it.
            // Evaluated against the grant as it will actually be issued, not as
            // it was requested: narrowing makes the request a subset of MORE
            // rows, and a tighter row that only now matches is exactly the one
            // whose `not_after` should cap this grant. Using the un-narrowed
            // constraints would let a broad uncapped row keep winning and drop
            // that cap.
            let effective = Constraints {
                ttl_seconds: ttl,
                max_uses: max_uses.map(|u| u.min(u64::from(u32::MAX)) as u32),
                ..constraints.clone()
            };
            let evaluation =
                evaluate_substitution(&state, &row, &chosen, mechanism, &effective, now).await?;
            if let policy::Decision::Deny { reason } = evaluation.decision {
                return Err(UiError::bad_request(format!(
                    "standing policy refuses that secret for {}: {reason}",
                    row.client_name
                )));
            }
            if matches!(evaluation.policy_not_after, Some(cap) if cap <= now) {
                return Err(UiError::bad_request(
                    "the standing policy governing that secret has expired: any grant \
                     issued now would already be past its cap",
                ));
            }
            substitute_cap = evaluation.policy_not_after;
            released_secret_id = Some(chosen.id);
            released_name = chosen.name;
        }
        (Some(s), _) => {
            if !s.enabled {
                return Err(UiError::bad_request("secret is disabled"));
            }
            if mechanism.tier().as_int() > s.max_tier {
                return Err(UiError::bad_request(
                    "requested mechanism exceeds the secret's max tier",
                ));
            }
            released_secret_id = Some(s.id);
        }
        (None, None) => {
            let value = secret_value.ok_or_else(|| {
                UiError::bad_request(
                    "this secret is not stored: pick a stored secret to release instead, \
                     or enter the value",
                )
            })?;
            if store_requested {
                let max_tier = match non_empty(&form.store_max_tier) {
                    None => mechanism.tier(),
                    Some(raw) => tier_from_str(raw)
                        .ok_or_else(|| UiError::bad_request("invalid max_tier"))?,
                };
                // Exactly the approved mechanism's tier. Below it, the secret
                // could not serve the very request being approved; above it,
                // approving a cli-read would mint a stored secret releasable
                // at `direct` forever after — widening future access beyond
                // the access actually approved. Widening is a deliberate act
                // and belongs on the secrets page, not as a side effect of an
                // approval.
                if max_tier != mechanism.tier() {
                    return Err(UiError::bad_request(
                        "stored max_tier must equal the requested mechanism's tier: \
                         an approval cannot store a secret at a broader tier than the \
                         access it grants",
                    ));
                }
                let kind = non_empty(&form.injection_kind).unwrap_or("bearer");
                let (injection_kind, injection_header, injection_username) =
                    validate_injection(kind, non_empty(&form.injection_header), None)?;
                let secret_id = Uuid::new_v4();
                // Created by the approval transaction itself, so there is no
                // earlier incarnation for it to verify against.
                released_secret_id = Some(secret_id);
                let keyset = &state.keyset;
                store = Some(StoreSecretParams {
                    secret_id,
                    name: row.secret_name.clone(),
                    description: non_empty(&form.store_description).unwrap_or("").to_owned(),
                    max_tier: max_tier.as_int(),
                    injection_kind,
                    injection_header,
                    injection_username,
                    // Sealed by the approval transaction under the KEK shared
                    // lock (addendum #19), never before it.
                    seal: Box::new(move || {
                        keyset.seal(
                            &value,
                            AadContext::SecretVersion {
                                secret_id,
                                version: 1,
                            },
                        )
                    }),
                });
            } else {
                if mechanism == Mechanism::Brokered {
                    return Err(UiError::bad_request(
                        "brokered grants need a stored secret (injection template): \
                         check \"store this secret in Keychute\"",
                    ));
                }
                // Sealed outside the transaction deliberately: the
                // process-local ephemeral KEK is not part of the keyset and can
                // never be retired, so addendum #19's ordering does not apply.
                // It is also the ONLY KEK a passthrough can be sealed under —
                // `PassthroughPayload::seal` is the type's sole constructor.
                passthrough = Some(
                    PassthroughPayload::seal(&state.ephemeral_kek, grant_id, &value)
                        .map_err(|e| anyhow::anyhow!("sealing passthrough: {e}"))?,
                );
            }
        }
    }

    // DESIGN §5: "A grant issued under a standing policy row also expires no
    // later than that row does." The request carries the matched policy's
    // expiry, so a human approval is capped at it just like the auto-approve
    // path's min(TTL, policy_not_after).
    let mut not_after = now + Duration::seconds(ttl as i64);
    if let Some(cap) = row.policy_not_after {
        not_after = not_after.min(cap);
    }
    // Same rule for the row that governs a substituted secret: the grant may
    // outlive neither policy row.
    if let Some(cap) = substitute_cap {
        not_after = not_after.min(cap);
    }

    let grant = GrantParams {
        client_name: row.client_name.clone(),
        secret_name: released_name,
        secret_id: released_secret_id,
        mechanism: row.mechanism.clone(),
        constraints: row.constraints.clone(),
        not_after,
        max_uses: max_uses.map(|u| u.min(i32::MAX as u64) as i32),
        passthrough,
    };
    let approved =
        db::ui_ext::approve_request(&state.db, id, &op.subject, grant_id, &grant, store).await?;
    match approved {
        db::ui_ext::ApproveOutcome::Approved(_) => {}
        db::ui_ext::ApproveOutcome::NotApprovable => {
            return Err(UiError::new(
                StatusCode::CONFLICT,
                "request was resolved or expired concurrently",
            ));
        }
        db::ui_ext::ApproveOutcome::SecretNameTaken => {
            // A client deposit (or another operator) stored that name between
            // this page rendering and the approve. Nothing was approved and
            // nothing was overwritten: re-render so the operator decides
            // against the secret that now exists.
            return Err(UiError::new(
                StatusCode::CONFLICT,
                "a secret with that name was stored while you were reviewing. \
                 Nothing was approved — reload the request and decide against \
                 the secret that is now stored.",
            ));
        }
        db::ui_ext::ApproveOutcome::SecretGone => {
            // Another operator's deletion committed while this approval was in
            // flight. The grant would have been born unusable (`payload-lost`
            // on first read), so nothing was approved.
            return Err(UiError::new(
                StatusCode::CONFLICT,
                "that secret was deleted while you were reviewing. Nothing was \
                 approved — reload the request and decide again.",
            ));
        }
    }
    state.resolve_notify.notify_waiters();
    Ok(Redirect::to("/ui/requests").into_response())
}

// ---------------------------------------------------------------------------
// POST /ui/requests/{id}/deny

#[derive(Deserialize)]
struct CsrfOnlyForm {
    csrf_token: String,
}

async fn deny(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> UiResult<Response> {
    let op = operator(&state, &headers).await?;
    check_post(
        &state,
        &headers,
        R_DENY,
        &id.to_string(),
        &op.subject,
        "",
        &form.csrf_token,
    )?;
    let denied = db::resolve_deny(&state.db, id, &op.subject, "denied by operator").await?;
    if !denied {
        return Err(UiError::new(
            StatusCode::CONFLICT,
            "request is no longer pending",
        ));
    }
    state.resolve_notify.notify_waiters();
    Ok(Redirect::to("/ui/requests").into_response())
}

// ---------------------------------------------------------------------------
// Grants

async fn grants_page(State(state): State<AppState>, headers: HeaderMap) -> UiResult<Html<String>> {
    let op = operator(&state, &headers).await?;
    let now = Utc::now();
    // Database clock for the expiry label: grant liveness is decided by SQL
    // now(), and `now` above is the process clock the CSRF tokens need.
    let db_now = db::db_now(&state.db).await?;
    let grants =
        db::ui_ext::list_active_grants(&state.db, state.config.limits.replay_window_seconds)
            .await?;
    Ok(html_page_at(
        "Active grants",
        "/ui/grants",
        html! {
            (page_head("Active grants", html! {
                "Revoking a grant cuts the client off immediately."
            }))
            @if grants.is_empty() { (empty_state("No active grants.")) }
            @else {
                div .table-wrap .stack-wrap {
                    table .stack {
                        thead {
                            tr {
                                th { "Client" } th { "Secret" } th { "Mechanism" }
                                th { "Expires" } th .numeric { "Uses" } th { span .muted { "Action" } }
                            }
                        }
                        tbody {
                            @for g in &grants {
                                tr {
                                    td data-label="Client" { b { (g.client_name) } }
                                    td data-label="Secret" { span .mono { (g.secret_name) } }
                                    td data-label="Mechanism" { (mechanism_badge(&g.mechanism)) }
                                    td data-label="Expires" { (relative_time(g.not_after, db_now)) }
                                    td .numeric data-label="Uses" {
                                        (g.use_count)
                                        @if let Some(m) = g.max_uses { " / " (m) }
                                        @else { span .muted { " / unlimited" } }
                                    }
                                    td .actions data-label="" {
                                        form method="post" action={ "/ui/grants/" (g.id) "/revoke" } .inline {
                                            input type="hidden" name="csrf_token"
                                                value=(csrf::issue_token(&state.keyset, R_REVOKE, &g.id.to_string(), &op.subject, "", now));
                                            button .danger .small type="submit" { "Revoke" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
    ))
}

async fn revoke(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> UiResult<Response> {
    let op = operator(&state, &headers).await?;
    check_post(
        &state,
        &headers,
        R_REVOKE,
        &id.to_string(),
        &op.subject,
        "",
        &form.csrf_token,
    )?;
    // No matching live grant means nothing was revoked and nothing audited
    // (already revoked, or gone): say so rather than redirecting as if it
    // worked, same as the approve/deny handlers.
    if !db::revoke_grant(&state.db, id, &op.subject).await? {
        return Err(UiError::new(
            StatusCode::CONFLICT,
            "grant is no longer active",
        ));
    }
    Ok(Redirect::to("/ui/grants").into_response())
}

// ---------------------------------------------------------------------------
// Policies

/// Everything a policy row narrows or caps, as short phrases for one table
/// cell. Empty when the row matches on client, secret and mechanism alone.
fn policy_conditions(p: &db::PolicyRow) -> Vec<String> {
    let mut out = Vec::new();
    match serde_json::from_value::<Vec<Origin>>(p.origins.clone()) {
        Ok(origins) if origins.is_empty() => {}
        Ok(origins) => out.push(
            origins
                .iter()
                .map(origin_field)
                .collect::<Vec<_>>()
                .join(", "),
        ),
        Err(_) => out.push("(unreadable origins)".to_owned()),
    }
    if !p.methods.is_empty() {
        out.push(p.methods.join(", "));
    }
    if !p.path_prefixes.is_empty() {
        out.push(p.path_prefixes.join(", "));
    }
    if let Some(ttl) = p.max_ttl_seconds {
        out.push(format!(
            "ttl ≤ {}",
            duration_label(ttl.max(0).unsigned_abs())
        ));
    }
    if let Some(u) = p.max_uses {
        out.push(format!("uses ≤ {u}"));
    }
    if let Some(t) = p.not_after {
        out.push(format!("until {}", t.format("%Y-%m-%d %H:%M UTC")));
    }
    if p.priority != 0 {
        out.push(format!("priority {}", p.priority));
    }
    out
}

/// An origin as the policy form's Origins field spells it: `host[:port]`,
/// which is what [`Origin::parse`] reads back.
fn origin_field(o: &Origin) -> String {
    match o.port {
        Some(port) => format!("{}:{port}", o.host),
        None => o.host.clone(),
    }
}

/// A canonical (already percent-decoded) path prefix as the policy form
/// spells it, such that [`parse_policy_form`] reads back exactly the same
/// prefix. The parser decodes once more, so a literal `%` goes back in escaped
/// (`/100%` would otherwise fail to parse, `/%41` would become `/A`); and it
/// trims each line, so whitespace is escaped too (`/ ` would otherwise save as
/// `/`, which matches every path).
fn path_field(canonical: &str) -> String {
    let mut out = String::with_capacity(canonical.len());
    for c in canonical.chars() {
        if c == '%' || c.is_whitespace() {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Values for the "New policy" form, from the query string. The request page
/// links here with a request's client, secret, mechanism and scope so the
/// operator can turn a decision into a standing rule without retyping it.
/// Nothing here is trusted: it only pre-fills fields the operator still
/// reviews and submits, and `create_policy` validates the submission.
#[derive(Deserialize, Default)]
struct PolicyPrefill {
    #[serde(default)]
    client: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    mechanism: Option<String>,
    /// One `host[:port]` per line.
    #[serde(default)]
    origins: Option<String>,
    #[serde(default)]
    methods: Option<String>,
    /// One prefix per line.
    #[serde(default)]
    paths: Option<String>,
    #[serde(default)]
    max_ttl: Option<String>,
    #[serde(default)]
    max_uses: Option<String>,
}

impl PolicyPrefill {
    fn is_empty(&self) -> bool {
        [
            &self.client,
            &self.secret,
            &self.mechanism,
            &self.origins,
            &self.methods,
            &self.paths,
            &self.max_ttl,
            &self.max_uses,
        ]
        .iter()
        .all(|v| non_empty(v).is_none())
    }
}

/// Link to the policy form pre-filled from a request: the rule that would
/// have matched exactly this request.
fn new_policy_href(
    client: &str,
    secret: &str,
    mechanism: Mechanism,
    constraints: &Constraints,
) -> String {
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    q.append_pair("client", client);
    q.append_pair("secret", secret);
    q.append_pair("mechanism", mechanism.as_str());
    let lines = |v: Vec<String>| v.join("\n");
    if !constraints.origins.is_empty() {
        q.append_pair(
            "origins",
            &lines(constraints.origins.iter().map(origin_field).collect()),
        );
    }
    if !constraints.methods.is_empty() {
        q.append_pair("methods", &constraints.methods.join(", "));
    }
    if !constraints.path_prefixes.is_empty() {
        q.append_pair(
            "paths",
            &lines(
                constraints
                    .path_prefixes
                    .iter()
                    .map(|p| path_field(p))
                    .collect(),
            ),
        );
    }
    // Pre-fill the request's TTL as a starting grant cap, but leave `max_uses`
    // blank: releasing tiers always enforce 1 use server-side, and capping a
    // brokered auto-approve rule to 1 use does not limit total calls (a client
    // can just mint another grant) — it only breaks multi-use `--max-uses`
    // requests. Operators who want a per-grant use cap (e.g. for notify-only)
    // can still set it explicitly on the form.
    q.append_pair("max_ttl", &constraints.ttl_seconds.to_string());
    format!("/ui/policies?{}#new-policy", q.finish())
}

/// A picker over the values a policy field can usefully name.
/// `selected` is kept even when it is not among `options` (a pre-filled name
/// for a client since removed from config, or a secret not stored yet), so a
/// pre-fill is never silently widened to "any"; `absent_note` says why it is
/// not a known value.
fn policy_picker(
    name: &str,
    blank_label: &str,
    options: &[(String, String)],
    selected: Option<&str>,
    absent_note: &str,
) -> Markup {
    let absent = selected.filter(|v| !options.iter().any(|(o, _)| o == v));
    html! {
        select name=(name) {
            option value="" selected[selected.is_none()] { (blank_label) }
            @for (value, label) in options {
                option value=(value) selected[selected == Some(value.as_str())] { (label) }
            }
            @if let Some(v) = absent {
                option value=(v) selected { (v) " (" (absent_note) ")" }
            }
        }
    }
}

/// What the policy form's pickers can offer.
struct PolicyPickers {
    clients: Vec<(String, String)>,
    secrets: Vec<(String, String)>,
    tags: Vec<(String, String)>,
}

async fn policy_pickers(state: &AppState) -> UiResult<PolicyPickers> {
    // Clients come from config, so the set is closed; a disabled client is one
    // config no longer names, and a rule for it can never match.
    let clients = db::list_clients(&state.db)
        .await?
        .into_iter()
        .filter(|c| c.enabled)
        .map(|c| (c.name.clone(), c.name))
        .collect();
    let secrets = db::list_secrets(&state.db)
        .await?
        .into_iter()
        .map(|s| {
            let label = if s.operator_vetted {
                s.name.clone()
            } else {
                format!("{} (not reviewed)", s.name)
            };
            (s.name, label)
        })
        .collect();
    let tags = db::list_secret_tags(&state.db)
        .await?
        .into_iter()
        .map(|t| (t.clone(), t))
        .collect();
    Ok(PolicyPickers {
        clients,
        secrets,
        tags,
    })
}

/// The values the policy form renders with: from a request pre-fill (new
/// policy) or from an existing row (edit).
#[derive(Default)]
struct PolicyFormValues {
    client: Option<String>,
    secret: Option<String>,
    tag: Option<String>,
    mechanism: Option<Mechanism>,
    /// `None` renders the first option, `require-approval`: a pre-fill from a
    /// request never picks an outcome for the operator.
    outcome: Option<String>,
    priority: String,
    origins: String,
    methods: String,
    paths: String,
    max_ttl: String,
    max_uses: String,
    not_after: String,
}

impl PolicyFormValues {
    fn from_prefill(p: &PolicyPrefill) -> Self {
        let s = |v: &Option<String>| non_empty(v).unwrap_or("").to_owned();
        Self {
            client: non_empty(&p.client).map(str::to_owned),
            secret: non_empty(&p.secret).map(str::to_owned),
            tag: None,
            mechanism: non_empty(&p.mechanism).and_then(Mechanism::from_str_opt),
            outcome: None,
            priority: "0".to_owned(),
            origins: s(&p.origins),
            methods: s(&p.methods),
            paths: s(&p.paths),
            max_ttl: s(&p.max_ttl),
            max_uses: s(&p.max_uses),
            not_after: String::new(),
        }
    }

    /// The row as the form spells it, so submitting it unchanged writes the
    /// same rule back.
    fn from_row(p: &db::PolicyRow) -> Self {
        let origins = serde_json::from_value::<Vec<Origin>>(p.origins.clone())
            .map(|o| o.iter().map(origin_field).collect::<Vec<_>>().join("\n"))
            .unwrap_or_default();
        Self {
            client: p.client_name.clone(),
            secret: p.secret_name.clone(),
            tag: p.secret_tag.clone(),
            mechanism: Mechanism::from_str_opt(&p.mechanism),
            outcome: Some(p.outcome.clone()),
            priority: p.priority.to_string(),
            origins,
            methods: p.methods.join(", "),
            paths: p
                .path_prefixes
                .iter()
                .map(|p| path_field(p))
                .collect::<Vec<_>>()
                .join("\n"),
            max_ttl: p.max_ttl_seconds.map(|v| v.to_string()).unwrap_or_default(),
            max_uses: p.max_uses.map(|v| v.to_string()).unwrap_or_default(),
            not_after: p.not_after.map(datetime_local_value).unwrap_or_default(),
        }
    }

    /// Whether anything lives under "More conditions", which then renders
    /// open so nothing the rule carries is hidden from the operator.
    fn has_more_conditions(&self) -> bool {
        self.tag.is_some()
            || (!self.priority.is_empty() && self.priority != "0")
            || [
                &self.methods,
                &self.paths,
                &self.max_ttl,
                &self.max_uses,
                &self.not_after,
            ]
            .iter()
            .any(|v| !v.is_empty())
    }
}

/// A UTC instant as an `<input type="datetime-local">` value, keeping seconds
/// only when there are any (the parser accepts both spellings).
fn datetime_local_value(t: DateTime<Utc>) -> String {
    use chrono::Timelike as _;
    if t.second() == 0 {
        t.format("%Y-%m-%dT%H:%M").to_string()
    } else {
        t.format("%Y-%m-%dT%H:%M:%S").to_string()
    }
}

const POLICY_OUTCOMES: [&str; 4] = ["require-approval", "notify-only", "auto-approve", "deny"];

/// The policy form, shared by "New policy" and the edit page. `create_policy`
/// and `update_policy` both read it through [`parse_policy_form`].
fn policy_form(
    action: &str,
    csrf_token: &str,
    submit_label: &str,
    v: &PolicyFormValues,
    pickers: &PolicyPickers,
    cancel_href: Option<&str>,
) -> Markup {
    html! {
        form method="post" action=(action) {
            input type="hidden" name="csrf_token" value=(csrf_token);
            div .field-grid {
                label {
                    "Client"
                    (policy_picker("client_name", "— any client —", &pickers.clients, v.client.as_deref(), "not a configured client"))
                }
                label {
                    "Secret"
                    (policy_picker("secret_name", "— any secret —", &pickers.secrets, v.secret.as_deref(), "not stored yet"))
                }
                label {
                    "Mechanism"
                    select name="mechanism" {
                        @for m in [Mechanism::Brokered, Mechanism::Autofill, Mechanism::CliRead, Mechanism::DirectRead] {
                            option value=(m.as_str()) selected[v.mechanism == Some(m)] { (m.as_str()) }
                        }
                    }
                }
                label {
                    "Outcome"
                    select name="outcome" {
                        @for o in POLICY_OUTCOMES {
                            option value=(o) selected[v.outcome.as_deref() == Some(o)] { (o) }
                        }
                    }
                }
            }
            // Visible, not under "More conditions": the handler refuses a
            // brokered auto-approve or notify-only rule without one.
            label {
                "Origins " span .muted { "(host[:port], one per line)" }
                span .sub {
                    "Required for a brokered auto-approve or notify-only policy."
                }
                textarea name="origins" rows="2"
                    autocapitalize="off" autocorrect="off" spellcheck="false" {
                    (v.origins)
                }
            }
            details .more open[v.has_more_conditions()] {
                summary { "More conditions" }
                div .field-grid {
                    label {
                        "Secret tag " span .muted { "(instead of a name)" }
                        @if pickers.tags.is_empty() {
                            span .sub { "No stored secret carries a tag." }
                        }
                        (policy_picker("secret_tag", "— none —", &pickers.tags, v.tag.as_deref(), "no secret carries it"))
                    }
                    label {
                        "Priority"
                        input type="number" name="priority" value=(v.priority) inputmode="numeric";
                    }
                }
                label {
                    "Methods " span .muted { "(comma/space separated, blank = unconstrained)" }
                    input type="text" name="methods" value=(v.methods)
                        autocapitalize="characters" autocorrect="off" spellcheck="false";
                }
                label {
                    "Path prefixes " span .muted { "(one per line, blank = unconstrained)" }
                    textarea name="path_prefixes" rows="3"
                        autocapitalize="off" autocorrect="off" spellcheck="false" {
                        (v.paths)
                    }
                }
                div .field-grid {
                    label {
                        "Max TTL seconds"
                        span .sub { "Caps each auto-granted TTL; blank = no cap." }
                        input type="number" name="max_ttl_seconds" min="1" inputmode="numeric"
                            value=(v.max_ttl);
                    }
                    label {
                        "Max uses"
                        span .sub { "Caps each auto-grant's uses; blank = unlimited (mainly for notify-only)." }
                        input type="number" name="max_uses" min="1" inputmode="numeric"
                            value=(v.max_uses);
                    }
                    label {
                        "Not after (UTC)"
                        input type="datetime-local" name="not_after" step="1" value=(v.not_after);
                    }
                }
            }
            div .actions-bar {
                button .primary type="submit" { (submit_label) }
                @if let Some(href) = cancel_href {
                    a .btn href=(href) { "Cancel" }
                }
            }
        }
    }
}

async fn policies_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(prefill): Query<PolicyPrefill>,
) -> UiResult<Html<String>> {
    let op = operator(&state, &headers).await?;
    let now = Utc::now();
    let policies = db::list_policies(&state.db).await?;
    let pickers = policy_pickers(&state).await?;
    let prefilled = !prefill.is_empty();
    let values = PolicyFormValues::from_prefill(&prefill);
    // Named on this page because it is where consent gets expressed: a client
    // can squat a name BEFORE the operator writes the matching rule, and the
    // unvetted clamp is what makes that harmless. Saying so here is what makes
    // it visible.
    let unvetted = db::list_unvetted_secret_names(&state.db).await?;
    let create_token = csrf::issue_token(&state.keyset, R_POLICY_CREATE, "", &op.subject, "", now);
    Ok(html_page_at(
        "Policies",
        "/ui/policies",
        html! {
            (page_head("Standing policies", html! {
                "Rules applied to a request before it reaches you."
            }))
            details .more {
                summary { "How a request is matched" }
                p .muted {
                    "A matching deny wins outright; otherwise the most specific match "
                    "does — naming a client, then a secret, outranks a wildcard, and "
                    "Priority only breaks ties between rows of equal specificity."
                }
            }
            @if policies.is_empty() { (empty_state("No policy rows.")) }
            @else {
                div .table-wrap .stack-wrap {
                    table .stack {
                        thead {
                            tr {
                                th { "Client" } th { "Secret" } th { "Mechanism" } th { "Outcome" }
                                th { "Conditions" } th { span .muted { "Action" } }
                            }
                        }
                        tbody {
                            @for p in &policies {
                                tr {
                                    td data-label="Client" {
                                        @match &p.client_name {
                                            Some(c) => { b { (c) } }
                                            None => { span .muted { "any" } }
                                        }
                                    }
                                    td data-label="Secret" {
                                        @if let Some(s) = &p.secret_name { span .mono { (s) } }
                                        @else if let Some(t) = &p.secret_tag { span .mono { "tag:" (t) } }
                                        @else { span .muted { "any" } }
                                    }
                                    td data-label="Mechanism" { (mechanism_badge(&p.mechanism)) }
                                    td data-label="Outcome" { (policy_outcome_badge(&p.outcome)) }
                                    td data-label="Conditions" {
                                        @let conditions = policy_conditions(p);
                                        span .muted {
                                            @if !conditions.is_empty() { (conditions.join(" · ")) }
                                            span .sub { "by " (p.created_by) }
                                        }
                                    }
                                    td .actions data-label="" {
                                        @if p.managed_by_config {
                                            span .badge .muted title="Provisioned from config; edit it there" { "config" }
                                        } @else {
                                        div .row-actions {
                                            a .btn .small href={ "/ui/policies/" (p.id) "/edit" } { "Edit" }
                                            form method="post" action={ "/ui/policies/" (p.id) "/delete" } .inline {
                                                input type="hidden" name="csrf_token"
                                                    value=(csrf::issue_token(&state.keyset, R_POLICY_DELETE, &p.id.to_string(), &op.subject, "", now));
                                                button .danger .quiet .small type="submit" { "Delete" }
                                            }
                                        }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            details #new-policy .panel open[policies.is_empty() || prefilled] {
                summary { "New policy" }
                @if prefilled {
                    p .muted {
                        "Pre-filled from a request. Review every field, and pick an "
                        "outcome, before creating the rule."
                    }
                }
                (unvetted_callout(&unvetted))
                (policy_form("/ui/policies", &create_token, "Create policy", &values, &pickers, None))
            }
        },
    ))
}

/// The policy forms' warning about client deposits nobody has reviewed yet.
fn unvetted_callout(unvetted: &[String]) -> Markup {
    html! {
        @if !unvetted.is_empty() {
            div .callout .callout-attention {
                p {
                    "Heads up: these secrets were deposited by a client and "
                    "nobody has reviewed them — "
                    @for (i, name) in unvetted.iter().enumerate() {
                        @if i > 0 { ", " }
                        span .mono { (name) }
                    }
                    ". A rule you write now will not auto-release them until "
                    "you review each one on the secrets page, so a client "
                    "cannot claim a name ahead of a policy you are about to "
                    "write."
                }
            }
        }
    }
}

/// A UI-owned policy row by id: 404 when absent, 409 when config owns it.
async fn editable_policy(state: &AppState, id: Uuid) -> UiResult<db::PolicyRow> {
    let policy = db::list_policies(&state.db)
        .await?
        .into_iter()
        .find(|p| p.id == id)
        .ok_or_else(|| UiError::new(StatusCode::NOT_FOUND, "no such policy"))?;
    if policy.managed_by_config {
        return Err(UiError::new(StatusCode::CONFLICT, MANAGED_POLICY));
    }
    Ok(policy)
}

async fn edit_policy_page(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> UiResult<Html<String>> {
    let op = operator(&state, &headers).await?;
    let now = Utc::now();
    let policy = editable_policy(&state, id).await?;
    let pickers = policy_pickers(&state).await?;
    let unvetted = db::list_unvetted_secret_names(&state.db).await?;
    let token = csrf::issue_token(
        &state.keyset,
        R_POLICY_UPDATE,
        &id.to_string(),
        &op.subject,
        "",
        now,
    );
    Ok(html_page_at(
        "Edit policy",
        "/ui/policies",
        html! {
            (page_head("Edit policy", html! {
                "Created by " (policy.created_by) " "
                (relative_time(policy.created_at, now)) ". "
                "Saving replaces the rule for new requests; grants already issued "
                "under it keep the limits they were issued with."
            }))
            div .card {
                (unvetted_callout(&unvetted))
                (policy_form(
                    &format!("/ui/policies/{id}"),
                    &token,
                    "Save changes",
                    &PolicyFormValues::from_row(&policy),
                    &pickers,
                    Some("/ui/policies"),
                ))
            }
        },
    ))
}

#[derive(Deserialize)]
struct PolicyForm {
    csrf_token: String,
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    secret_name: Option<String>,
    #[serde(default)]
    secret_tag: Option<String>,
    mechanism: String,
    outcome: String,
    #[serde(default)]
    priority: Option<String>,
    #[serde(default)]
    origins: Option<String>,
    #[serde(default)]
    methods: Option<String>,
    #[serde(default)]
    path_prefixes: Option<String>,
    #[serde(default)]
    max_ttl_seconds: Option<String>,
    #[serde(default)]
    max_uses: Option<String>,
    #[serde(default)]
    not_after: Option<String>,
}

/// Parse the policy form's comma/whitespace-separated method list.
///
/// Methods are RFC 9110 tokens, not just letters (`M-SEARCH`, `PATCH!` and
/// friends are legal), so validation defers to the same predicate the API-side
/// request validation uses. Values are normalized to upper case, matching the
/// case-insensitive comparison the policy matcher performs.
fn parse_methods_field(raw: &str) -> UiResult<Vec<String>> {
    let mut methods: Vec<String> = Vec::new();
    for m in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let m = m.trim();
        if m.is_empty() {
            continue;
        }
        if !crate::policy::is_valid_http_method(m) {
            return Err(UiError::bad_request("invalid HTTP method"));
        }
        methods.push(m.to_ascii_uppercase());
    }
    Ok(methods)
}

/// Validate a submitted policy form into a row. Creating and editing go
/// through this one function, so an edit can never write a rule creation
/// would have refused (e.g. flipping a brokered row to auto-approve without
/// naming an origin).
fn parse_policy_form(form: &PolicyForm, created_by: &str) -> UiResult<db::NewPolicy> {
    let secret_name = non_empty(&form.secret_name).map(str::to_owned);
    let secret_tag = non_empty(&form.secret_tag).map(str::to_owned);
    if secret_name.is_some() && secret_tag.is_some() {
        return Err(UiError::bad_request(
            "set at most one of secret name / secret tag",
        ));
    }
    let mechanism = Mechanism::from_str_opt(form.mechanism.trim())
        .ok_or_else(|| UiError::bad_request("invalid mechanism"))?;
    let outcome = form.outcome.trim();
    if !POLICY_OUTCOMES.contains(&outcome) {
        return Err(UiError::bad_request("invalid outcome"));
    }
    let priority: i32 = match non_empty(&form.priority) {
        None => 0,
        Some(raw) => raw
            .parse()
            .map_err(|_| UiError::bad_request("invalid priority"))?,
    };
    let mut origins: Vec<Origin> = Vec::new();
    for line in form.origins.as_deref().unwrap_or("").lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        origins.push(
            Origin::parse(line).map_err(|e| UiError::bad_request(format!("bad origin: {e}")))?,
        );
    }
    // A brokered row that grants without naming an origin is unconstrained in
    // the dimension that decides where the credential is SENT: it would match
    // any origin the client asks for, releasing the real credential to a
    // client-chosen host with no approval and (for auto-approve) no push.
    // The engine clamps such a row to require-approval anyway; refuse it here
    // so the operator finds out at creation rather than wondering why their
    // "auto-approve" rule keeps prompting.
    if mechanism == Mechanism::Brokered
        && origins.is_empty()
        && matches!(outcome, "auto-approve" | "notify-only")
    {
        return Err(UiError::bad_request(
            "a brokered auto-approve/notify-only policy must name at least one origin: \
             without one it would release the credential to any host the client asks for",
        ));
    }
    let methods = parse_methods_field(form.methods.as_deref().unwrap_or(""))?;
    let mut path_prefixes: Vec<String> = Vec::new();
    for line in form.path_prefixes.as_deref().unwrap_or("").lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        path_prefixes.push(
            crate::policy::paths::canonicalize(line)
                .map_err(|e| UiError::bad_request(format!("bad path prefix: {e}")))?,
        );
    }
    let max_ttl_seconds: Option<i64> = match non_empty(&form.max_ttl_seconds) {
        None => None,
        Some(raw) => Some(
            raw.parse::<i64>()
                .ok()
                .filter(|v| *v > 0)
                .ok_or_else(|| UiError::bad_request("invalid max_ttl_seconds"))?,
        ),
    };
    let max_uses: Option<i32> = match non_empty(&form.max_uses) {
        None => None,
        Some(raw) => Some(
            raw.parse::<i32>()
                .ok()
                .filter(|v| *v > 0)
                .ok_or_else(|| UiError::bad_request("invalid max_uses"))?,
        ),
    };
    let not_after: Option<DateTime<Utc>> = match non_empty(&form.not_after) {
        None => None,
        Some(raw) => Some(
            chrono::NaiveDateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M")
                .or_else(|_| chrono::NaiveDateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S"))
                .map_err(|_| UiError::bad_request("invalid not_after datetime"))?
                .and_utc(),
        ),
    };

    Ok(db::NewPolicy {
        client_name: non_empty(&form.client_name).map(str::to_owned),
        secret_name,
        secret_tag,
        mechanism: mechanism.as_str().to_owned(),
        outcome: outcome.to_owned(),
        priority,
        origins: serde_json::to_value(&origins).map_err(|e| anyhow::anyhow!(e))?,
        methods,
        path_prefixes,
        max_ttl_seconds,
        max_uses,
        not_after,
        created_by: created_by.to_owned(),
    })
}

async fn create_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<PolicyForm>,
) -> UiResult<Response> {
    let op = operator(&state, &headers).await?;
    check_post(
        &state,
        &headers,
        R_POLICY_CREATE,
        "",
        &op.subject,
        "",
        &form.csrf_token,
    )?;
    let policy = parse_policy_form(&form, &op.subject)?;
    // The policy row and its audit row commit together: a crash between them
    // would otherwise leave an active authorization rule with no audit record.
    policy_store::insert_policy_audited(&state.db, &policy, &op.subject).await?;
    Ok(Redirect::to("/ui/policies").into_response())
}

async fn update_policy(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Form(form): Form<PolicyForm>,
) -> UiResult<Response> {
    let op = operator(&state, &headers).await?;
    check_post(
        &state,
        &headers,
        R_POLICY_UPDATE,
        &id.to_string(),
        &op.subject,
        "",
        &form.csrf_token,
    )?;
    let policy = parse_policy_form(&form, &op.subject)?;
    match policy_store::update_policy_audited(&state.db, id, &policy, &op.subject).await? {
        policy_store::UpdatePolicyOutcome::Updated => {
            Ok(Redirect::to("/ui/policies").into_response())
        }
        policy_store::UpdatePolicyOutcome::Managed => {
            Err(UiError::new(StatusCode::CONFLICT, MANAGED_POLICY))
        }
        policy_store::UpdatePolicyOutcome::NotFound => Err(UiError::new(
            StatusCode::CONFLICT,
            "policy no longer exists",
        )),
    }
}

async fn delete_policy(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> UiResult<Response> {
    let op = operator(&state, &headers).await?;
    check_post(
        &state,
        &headers,
        R_POLICY_DELETE,
        &id.to_string(),
        &op.subject,
        "",
        &form.csrf_token,
    )?;
    if db::list_policies(&state.db)
        .await?
        .iter()
        .any(|p| p.id == id && p.managed_by_config)
    {
        return Err(UiError::new(StatusCode::CONFLICT, MANAGED_POLICY));
    }
    // Deletion and its audit row commit together (same reasoning as creation).
    // No matching row means nothing was deleted and nothing audited — report
    // the conflict instead of a silent no-op redirect.
    if !policy_store::delete_policy_audited(&state.db, id, &op.subject).await? {
        return Err(UiError::new(
            StatusCode::CONFLICT,
            "policy no longer exists",
        ));
    }
    Ok(Redirect::to("/ui/policies").into_response())
}

// ---------------------------------------------------------------------------
// Secrets

async fn secrets_page(State(state): State<AppState>, headers: HeaderMap) -> UiResult<Html<String>> {
    let op = operator(&state, &headers).await?;
    let now = Utc::now();
    let secrets = db::list_secrets(&state.db).await?;
    let mut tags_by_secret: std::collections::HashMap<Uuid, Vec<String>> =
        std::collections::HashMap::new();
    for (secret_id, tag) in db::list_tag_assignments(&state.db).await? {
        tags_by_secret.entry(secret_id).or_default().push(tag);
    }
    let token = csrf::issue_token(&state.keyset, R_SECRET_SAVE, "", &op.subject, "", now);
    Ok(html_page_at(
        "Secrets",
        "/ui/secrets",
        html! {
            (page_head("Stored secrets", html! {
                "Each secret is capped at the broadest tier it can ever be released through."
            }))
            @if secrets.iter().any(|s| !s.operator_vetted) {
                div .callout .callout-attention {
                    p {
                        "Some secrets were deposited by a client and nobody has reviewed "
                        "them. Until you do, every release needs your approval, even "
                        "under an auto-approve or notify-only policy."
                    }
                }
            }
            @if secrets.is_empty() { (empty_state("No stored secrets.")) }
            @else {
                div .table-wrap .stack-wrap {
                    table .stack {
                        thead {
                            tr {
                                th { "Name" } th { "Max tier" } th { "Injection" }
                                th { "Status" } th { "" }
                            }
                        }
                        tbody {
                            @for s in &secrets {
                                tr {
                                    td data-label="Name" {
                                        span {
                                            b .mono { (s.name) }
                                            " " span .muted title="Version" { "v" (s.current_version) }
                                            @if !s.description.is_empty() {
                                                span .sub { (s.description) }
                                            }
                                            @if let Some(tags) = tags_by_secret.get(&s.id) {
                                                span .sub .mono { @for t in tags { "tag:" (t) " " } }
                                            }
                                        }
                                    }
                                    td data-label="Max tier" {
                                        @match Tier::from_int(s.max_tier) {
                                            Some(t) => { (tier_badge(t)) }
                                            None => { span .badge .muted { "?" } }
                                        }
                                    }
                                    td data-label="Injection" {
                                        span .mono {
                                            (s.injection_kind)
                                            // Both free-text fields are shown: for kind 'basic'
                                            // the account identity lives in injection_username,
                                            // and the proxy builds the Authorization header from
                                            // it — an operator vetting a deposit has to see whose
                                            // account the client picked.
                                            @if let Some(h) = &s.injection_header { " (" (h) ")" }
                                            @if let Some(u) = &s.injection_username { " (user: " (u) ")" }
                                        }
                                    }
                                    td data-label="Status" {
                                        span .badges {
                                            @if !s.enabled { span .badge .badge-danger { "disabled" } }
                                            @if !s.operator_vetted { span .badge .badge-warn { "not reviewed" } }
                                            @if s.enabled && s.operator_vetted { span .badge .badge-ok { "ready" } }
                                        }
                                    }
                                    td .actions data-label="" {
                                        div .row-actions {
                                        @if !s.operator_vetted {
                                            form method="post"
                                                action={ "/ui/secrets/" (s.id) "/review" } .inline {
                                                input type="hidden" name="csrf_token"
                                                    value=(csrf::issue_token(&state.keyset, R_SECRET_REVEAL, &s.id.to_string(), &op.subject, "", now));
                                                button .small type="submit" { "Review" }
                                            }
                                        }
                                        // Goes to a confirmation page, never
                                        // straight to the delete: this is the
                                        // one action that destroys credential
                                        // bytes.
                                        @if s.managed_by_config {
                                            span .badge .muted title="Provisioned from config; edit it there" { "config" }
                                        } @else {
                                        a .btn .small href={ "/ui/secrets/" (s.id) "/edit" } { "Edit" }
                                        form method="post"
                                            action={ "/ui/secrets/" (s.id) "/delete" } .inline {
                                            input type="hidden" name="csrf_token"
                                                value=(csrf::issue_token(&state.keyset, R_SECRET_DELETE, &s.id.to_string(), &op.subject, "", now));
                                            button .danger .quiet .small type="submit" { "Delete" }
                                        }
                                        }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            details .panel open[secrets.is_empty()] {
                summary { "Add or rotate a secret" }
                p .muted {
                    "If the name matches an existing secret, the value is rotated in as a "
                    "new version. Otherwise a new secret is created."
                }
                form method="post" action="/ui/secrets" {
                    input type="hidden" name="csrf_token" value=(token);
                    div .field-grid {
                        label {
                            "Name"
                            // Suggestions, not a picker: a new name is just as
                            // valid as an existing one (which rotates it).
                            input type="text" name="name" required list="secret-names"
                                autocapitalize="off" autocorrect="off" spellcheck="false";
                            datalist #secret-names {
                                @for s in &secrets { option value=(s.name) {} }
                            }
                        }
                        label {
                            "Value"
                            input type="password" name="secret_value" autocomplete="off" required
                                autocapitalize="off" autocorrect="off" spellcheck="false";
                        }
                    }
                    details .more {
                        summary { "Settings for a new secret" }
                        p .muted { "Ignored when rotating an existing secret: use its Edit page to change those." }
                        div .field-grid {
                            label {
                                "Description"
                                input type="text" name="description";
                            }
                            label {
                                "Max tier"
                                select name="max_tier" {
                                    @for t in [Tier::Brokered, Tier::TrustedClient, Tier::CooperatingClient, Tier::Direct] {
                                        option value=(t.as_str()) selected[t == Tier::Brokered] { (t.as_str()) }
                                    }
                                }
                            }
                            label {
                                "Injection kind"
                                select name="injection_kind" {
                                    option value="bearer" selected { "bearer" }
                                    option value="header" { "header" }
                                    option value="basic" { "basic-password" }
                                    option value="aws-sigv4" { "aws-sigv4" }
                                }
                            }
                            label {
                                "Header name / basic-auth username / SigV4 access key id"
                                span .sub { "Only for header, basic-password and aws-sigv4." }
                                input type="text" name="injection_header"
                                    autocapitalize="off" autocorrect="off" spellcheck="false";
                            }
                            label {
                                "SigV4 scope"
                                span .sub { "Only for aws-sigv4: region/s3. The value is the secret access key." }
                                input type="text" name="injection_scope" placeholder="us-east-1/s3"
                                    autocapitalize="off" autocorrect="off" spellcheck="false";
                            }
                        }
                    }
                    div .actions-bar {
                        button .primary type="submit" { "Save" }
                    }
                }
            }
        },
    ))
}

#[derive(Deserialize)]
struct SecretForm {
    csrf_token: String,
    name: String,
    /// Operator-typed production credential. Wiped on drop for the same
    /// reason as [`ApproveForm`]: `save_secret` has fallible checks (stale
    /// CSRF token, empty name) that return before the value is taken and
    /// zeroized.
    #[serde(default)]
    secret_value: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    max_tier: Option<String>,
    #[serde(default)]
    injection_kind: Option<String>,
    #[serde(default)]
    injection_header: Option<String>,
    #[serde(default)]
    injection_scope: Option<String>,
}

impl Drop for SecretForm {
    fn drop(&mut self) {
        if let Some(v) = &mut self.secret_value {
            v.zeroize();
        }
    }
}

#[derive(Deserialize)]
struct ReviewForm {
    csrf_token: String,
    /// Present when the operator explicitly asked to see the plaintext.
    #[serde(default)]
    reveal: Option<String>,
}

/// Standing rows that would begin releasing this secret WITHOUT a human the
/// moment it is vetted — the actual consequence of the button, and the thing an
/// operator can meaningfully weigh.
///
/// Deliberately selector-only (client, name/tag/wildcard, live) rather than a
/// full policy evaluation: there is no request to evaluate yet, and listing a
/// superset is the safe direction for a warning.
fn policies_activated_by_vetting<'a>(
    policies: &'a [db::PolicyRow],
    secret_name: &str,
    tags: &[String],
    now: DateTime<Utc>,
) -> Vec<&'a db::PolicyRow> {
    policies
        .iter()
        .filter(|p| matches!(p.outcome.as_str(), "auto-approve" | "notify-only"))
        .filter(|p| p.not_after.is_none_or(|t| t > now))
        .filter(|p| match (&p.secret_name, &p.secret_tag) {
            (Some(name), _) => name == secret_name,
            (None, Some(tag)) => tags.contains(tag),
            (None, None) => true,
        })
        .collect()
}

/// POST /ui/secrets/{id}/review — the decision page for a client deposit.
///
/// Leads with what an operator can actually judge: which client put this here
/// and when, the injection template (for kind 'basic' that is an account
/// identity the client chose), the tier cap, and — the point of the page —
/// which standing policies would start releasing it with no human once it is
/// vetted. A credential's BYTES are not judgeable by eye; its provenance and
/// its consequences are.
///
/// The plaintext is therefore shown only when explicitly asked for (`reveal`),
/// and only that path decrypts and audits `secret-revealed`. POST, not GET: a
/// URL that renders a secret would land in browser history and be re-fetchable.
///
/// The confirmation form is bound to the version displayed here, so a rotation
/// landing in between cannot get unseen bytes vetted.
async fn review_secret(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Form(form): Form<ReviewForm>,
) -> UiResult<Response> {
    let op = operator(&state, &headers).await?;
    check_post(
        &state,
        &headers,
        R_SECRET_REVEAL,
        &id.to_string(),
        &op.subject,
        "",
        &form.csrf_token,
    )?;
    let secret = db::list_secrets(&state.db)
        .await?
        .into_iter()
        .find(|s| s.id == id)
        .ok_or_else(|| UiError::new(StatusCode::NOT_FOUND, "no such secret"))?;
    if secret.operator_vetted {
        return Err(UiError::new(
            StatusCode::CONFLICT,
            "that secret is already marked reviewed",
        ));
    }
    let version = db::get_secret_version(&state.db, secret.id, secret.current_version)
        .await?
        .ok_or_else(|| UiError::new(StatusCode::NOT_FOUND, "no stored version to review"))?;
    let now = Utc::now();
    let origin = db::client_deposit_origin(&state.db, &secret.name).await?;
    let tags = db::get_tags_for_secret(&state.db, secret.id).await?;
    let policies = db::list_policies(&state.db).await?;
    let activated = policies_activated_by_vetting(&policies, &secret.name, &tags, now);

    // Only the explicit reveal decrypts, and only it is audited: seeing a
    // credential is an event, but opening the decision page is not.
    let revealed = match form.reveal.as_deref() {
        Some("1") => {
            let plaintext = state
                .keyset
                .open(
                    &version.ciphertext,
                    &version.nonce,
                    &version.wrapped_dek,
                    &version.kek_id,
                    AadContext::SecretVersion {
                        secret_id: secret.id,
                        version: version.version,
                    },
                )
                .map_err(|e| {
                    tracing::warn!(secret_id = %secret.id, error = %e, "secret version undecryptable");
                    UiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "that secret\'s stored value could not be decrypted",
                    )
                })?;
            audit::insert_audit(
                &state.db,
                &audit::AuditEvent {
                    kind: audit::kinds::SECRET_REVEALED,
                    secret_name: Some(secret.name.clone()),
                    secret_version_id: Some(version.id),
                    actor: Some(op.subject.clone()),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| UiError::from(anyhow::Error::from(e)))?;
            // A faithful rendering, or the operator is looking at something
            // other than what is stored. Valid UTF-8 goes out verbatim;
            // anything else (the CLI deposits non-UTF-8 credentials as base64,
            // and binary keys are a real case) is shown as base64 rather than
            // lossily mangled into replacement characters. Always a TEXT node —
            // auto-escaped like every other client-derived string — inside a
            // <pre>, so a PEM\'s line breaks survive the trip to the screen.
            use secrecy::ExposeSecret;
            let bytes = plaintext.expose_secret();
            Some(match std::str::from_utf8(bytes) {
                Ok(text) => (text.to_owned(), false),
                Err(_) => (
                    base64::engine::general_purpose::STANDARD.encode(bytes),
                    true,
                ),
            })
        }
        _ => None,
    };

    let marker = version.version.to_string();
    let vet_token = csrf::issue_token(
        &state.keyset,
        R_SECRET_VET,
        &id.to_string(),
        &op.subject,
        &marker,
        now,
    );
    let reveal_token = csrf::issue_token(
        &state.keyset,
        R_SECRET_REVEAL,
        &id.to_string(),
        &op.subject,
        "",
        now,
    );
    Ok(html_page_at(
        "Review secret",
        "/ui/secrets",
        html! {
            (page_head("Review a deposited secret", html! {
                "A client stored this credential and nobody has reviewed it, so Keychute "
                "will not release it without your approval — not even under a standing "
                "auto-approve policy. Marking it reviewed lifts that."
            }))
            div .card {
                h2 { span .mono { (secret.name) } }
                table .kv {
                    tr {
                        th { "Deposited by" }
                        td {
                            @match &origin {
                                Some((client, at)) => {
                                    span .mono { (client) }
                                    " on " (at.format("%Y-%m-%d %H:%M UTC"))
                                }
                                // Belt and braces: an unvetted row with no
                                // client deposit audit row should not exist.
                                None => { span .muted { "unknown (no deposit record)" } }
                            }
                        }
                    }
                    tr { th { "Version" } td { (version.version) } }
                    tr {
                        th { "Max tier" }
                        td {
                            @match Tier::from_int(secret.max_tier) {
                                Some(t) => { (tier_badge(t)) }
                                None => { span .badge .muted { "?" } }
                            }
                        }
                    }
                    tr {
                        th { "Injection" }
                        td {
                            span .mono { (secret.injection_kind) }
                            @if let Some(h) = &secret.injection_header {
                                " into header " span .mono { (h) }
                            }
                            @if let Some(u) = &secret.injection_username {
                                " as user " span .mono { (u) }
                                " "
                                span .caveat { "(the account the client chose)" }
                            }
                        }
                    }
                    @if !secret.description.is_empty() {
                        tr { th { "Client description" } td { (secret.description) } }
                    }
                }
            }
            div .card {
                h2 { "What marking this reviewed allows" }
                @if activated.is_empty() {
                    p {
                        "No standing policy currently matches this secret, so releases "
                        "will keep coming to you for approval either way. Reviewing it "
                        "only means a future auto-approve or notify-only policy would "
                        "apply."
                    }
                } @else {
                    div .callout .callout-attention {
                        p {
                            "These standing policies would begin releasing this secret "
                            b { " without asking you" } ":"
                        }
                        ul {
                            @for p in &activated {
                                li {
                                    (policy_outcome_badge(&p.outcome)) " "
                                    span .mono { (p.mechanism) }
                                    " for client "
                                    span .mono {
                                        @match &p.client_name {
                                            Some(c) => { (c) }
                                            None => { "ANY CLIENT" }
                                        }
                                    }
                                    @match (&p.secret_name, &p.secret_tag) {
                                        (Some(_), _) => { " (this secret by name)" }
                                        (None, Some(tag)) => { " (tag " span .mono { (tag) } ")" }
                                        (None, None) => { " (any secret)" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            div .card {
                h2 { "The stored value" }
                @match &revealed {
                    Some((shown, is_base64)) => {
                        @if *is_base64 {
                            p {
                                "As deposited — " b { "not valid UTF-8" }
                                ", shown base64-encoded:"
                            }
                        } @else {
                            p { "As deposited:" }
                        }
                        pre { (shown) }
                    }
                    None => {
                        p .muted {
                            "Hidden. A credential\'s bytes are rarely judgeable by eye — "
                            "the questions above usually decide this. Reveal it if you "
                            "need to compare it against something you already have; "
                            "doing so is recorded in the audit log."
                        }
                        form method="post" action={ "/ui/secrets/" (secret.id) "/review" } .inline {
                            input type="hidden" name="csrf_token" value=(reveal_token);
                            input type="hidden" name="reveal" value="1";
                            button .small type="submit" { "Reveal stored value" }
                        }
                    }
                }
            }
            div .card {
                p .muted {
                    "Marking this reviewed applies to version " (version.version)
                    " specifically. If it is rotated before you confirm, you will be "
                    "asked to look again."
                }
                div .actions-bar {
                    form method="post" action={ "/ui/secrets/" (secret.id) "/reviewed" } .inline {
                        input type="hidden" name="csrf_token" value=(vet_token);
                        input type="hidden" name="reviewed_version" value=(marker);
                        button .primary type="submit" {
                            "Mark reviewed (version " (version.version) ")"
                        }
                    }
                    a .button href="/ui/secrets" { "Back without reviewing" }
                }
            }
        },
    )
    .into_response())
}

#[derive(Deserialize)]
struct ReviewedForm {
    csrf_token: String,
    /// The version whose plaintext was displayed. Echoed back and bound into
    /// the CSRF token, so it cannot be swapped for another.
    reviewed_version: String,
}

/// POST /ui/secrets/{id}/reviewed — the operator has looked at a
/// client-deposited value and accepts it. Until this happens the policy engine
/// treats the secret like one that does not exist: no auto-approve, no
/// notify-only, every release needs a decision (migration 0007).
async fn mark_reviewed(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Form(form): Form<ReviewedForm>,
) -> UiResult<Response> {
    let op = operator(&state, &headers).await?;
    // The version is part of the token's binding: only the page that actually
    // displayed those bytes can produce a token that verifies here.
    check_post(
        &state,
        &headers,
        R_SECRET_VET,
        &id.to_string(),
        &op.subject,
        &form.reviewed_version,
        &form.csrf_token,
    )?;
    let reviewed_version: i32 = form
        .reviewed_version
        .parse()
        .map_err(|_| UiError::bad_request("invalid reviewed version"))?;
    // Already reviewed, gone, or rotated since the reveal: nothing was written
    // and nothing audited, so say so rather than redirecting as if this call
    // did the work — same as the revoke handler.
    if !db::mark_secret_vetted(&state.db, id, reviewed_version, &op.subject).await? {
        return Err(UiError::new(
            StatusCode::CONFLICT,
            "that secret is already reviewed, no longer exists, or has been rotated \
             since you looked at it — open it again to review the current value",
        ));
    }
    Ok(Redirect::to("/ui/secrets").into_response())
}

/// Standing policy rows that select this secret — by name, by one of its
/// tags, or by matching everything. They are NOT deleted with the secret: a
/// tag-scoped or wildcard row is about other secrets too, and silently
/// removing an authorization rule an operator wrote elsewhere is not something
/// a delete button should do. Listed on the confirmation page instead, because
/// a by-name row outliving its secret would apply again to anything later
/// created under that name.
fn policies_selecting_secret<'a>(
    policies: &'a [db::PolicyRow],
    secret_name: &str,
    tags: &[String],
) -> Vec<&'a db::PolicyRow> {
    policies
        .iter()
        .filter(|p| match (&p.secret_name, &p.secret_tag) {
            (Some(name), _) => name == secret_name,
            (None, Some(tag)) => tags.contains(tag),
            (None, None) => true,
        })
        .collect()
}

/// POST /ui/secrets/{id}/delete — the confirmation page for a deletion.
///
/// Deleting a secret destroys the only copy of a credential Keychute holds,
/// so the button on the list page lands here rather than doing the work: this
/// page says what else goes with it — the live grants that will be revoked,
/// the pending requests that will no longer have a stored value to release,
/// and the standing policies that will outlive the name.
///
/// POST like the review page, and for the same reason in reverse: no URL that
/// mutates or that a browser might re-issue from history should sit between
/// the operator and a destructive action.
///
/// The confirm form is bound to the version shown here (CSRF token AND the
/// `AND current_version = $2` in the delete), so a rotation landing in between
/// sends the operator back to look rather than destroying bytes they never saw.
async fn delete_secret_page(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> UiResult<Response> {
    let op = operator(&state, &headers).await?;
    check_post(
        &state,
        &headers,
        R_SECRET_DELETE,
        &id.to_string(),
        &op.subject,
        "",
        &form.csrf_token,
    )?;
    let secret = db::list_secrets(&state.db)
        .await?
        .into_iter()
        .find(|s| s.id == id)
        .ok_or_else(|| UiError::new(StatusCode::NOT_FOUND, "no such secret"))?;
    if secret.managed_by_config {
        return Err(UiError::new(StatusCode::CONFLICT, MANAGED_SECRET));
    }
    let now = Utc::now();
    let tags = db::get_tags_for_secret(&state.db, secret.id).await?;
    let policies = db::list_policies(&state.db).await?;
    let selecting = policies_selecting_secret(&policies, &secret.name, &tags);
    // Same "active" definition the grants page uses, so the two cannot
    // disagree about what deletion is about to revoke. Passthrough grants are
    // excluded here for the same reason the delete leaves them alone: their
    // payload never came from this row.
    let grants: Vec<db::GrantRow> =
        db::ui_ext::list_active_grants(&state.db, state.config.limits.replay_window_seconds)
            .await?
            .into_iter()
            .filter(|g| g.secret_name == secret.name && !g.passthrough_ephemeral)
            .collect();
    let pending: Vec<db::AccessRequestRow> = db::list_pending(&state.db)
        .await?
        .into_iter()
        .filter(|r| r.secret_name == secret.name)
        .collect();

    let marker = secret.current_version.to_string();
    let confirm_token = csrf::issue_token(
        &state.keyset,
        R_SECRET_DELETE_CONFIRM,
        &id.to_string(),
        &op.subject,
        &marker,
        now,
    );
    Ok(html_page_at(
        "Delete secret",
        "/ui/secrets",
        html! {
            (page_head("Delete a stored secret", html! {
                "This removes the credential itself — every stored version of it — from "
                "the live database, and cannot be undone here. It is "
                b { "not erasure" }
                ": database backups taken before now still contain the ciphertext, and "
                "the KEK that unwraps it still exists, so a restore can bring this "
                "credential back. Only rotating the credential at the provider makes "
                "those copies worthless — do that first if that is what you are after."
            }))
            div .card {
                h2 { span .mono { (secret.name) } }
                table .kv {
                    tr {
                        th { "Versions stored" }
                        td { (secret.current_version) " (all of them go)" }
                    }
                    tr {
                        th { "Max tier" }
                        td {
                            @match Tier::from_int(secret.max_tier) {
                                Some(t) => { (tier_badge(t)) }
                                None => { span .badge .muted { "?" } }
                            }
                        }
                    }
                    tr {
                        th { "Injection" }
                        td {
                            span .mono { (secret.injection_kind) }
                            @if let Some(h) = &secret.injection_header {
                                " into header " span .mono { (h) }
                            }
                            @if let Some(u) = &secret.injection_username {
                                " as user " span .mono { (u) }
                            }
                        }
                    }
                    @if !secret.description.is_empty() {
                        tr { th { "Description" } td { (secret.description) } }
                    }
                    @if !tags.is_empty() {
                        tr {
                            th { "Tags" }
                            td { @for t in &tags { span .mono { (t) } " " } }
                        }
                    }
                }
            }
            div .card {
                h2 { "What goes with it" }
                @if grants.is_empty() {
                    p { "No live grant can currently release this secret." }
                } @else {
                    div .callout .callout-danger {
                        p {
                            "These live grants will be " b { "revoked" }
                            " — a grant whose secret is gone cannot release anything, "
                            "and the client will be told so on its next call:"
                        }
                        ul {
                            @for g in &grants {
                                li {
                                    span .mono { (g.client_name) }
                                    " via " span .mono { (g.mechanism) }
                                    ", until " (g.not_after.format("%Y-%m-%d %H:%M UTC"))
                                }
                            }
                        }
                    }
                }
                @if !pending.is_empty() {
                    div .callout .callout-attention {
                        p {
                            (pending.len())
                            @if pending.len() == 1 { " pending request asks" } @else { " pending requests ask" }
                            " for this secret. They stay pending: approving one after the "
                            "deletion means typing a value in yourself or releasing a "
                            "different stored secret instead."
                        }
                    }
                }
                @if !selecting.is_empty() {
                    div .callout .callout-attention {
                        p {
                            "These standing policies select this secret and are "
                            b { "kept" } " — a by-name row would apply again to anything "
                            "later created under the same name. Delete them separately on "
                            a href="/ui/policies" { "the policies page" } " if they are no "
                            "longer wanted:"
                        }
                        ul {
                            @for p in &selecting {
                                li {
                                    (policy_outcome_badge(&p.outcome)) " "
                                    span .mono { (p.mechanism) }
                                    " for client "
                                    span .mono {
                                        @match &p.client_name {
                                            Some(c) => { (c) }
                                            None => { "ANY CLIENT" }
                                        }
                                    }
                                    @match (&p.secret_name, &p.secret_tag) {
                                        (Some(_), _) => { " (this secret by name)" }
                                        (None, Some(tag)) => { " (tag " span .mono { (tag) } ")" }
                                        (None, None) => { " (any secret)" }
                                    }
                                }
                            }
                        }
                    }
                }
                p .muted {
                    "The audit log keeps its record of this secret — every release, "
                    "rotation and the deletion itself. Only the credential bytes go."
                }
            }
            div .card {
                p .muted {
                    "This deletes version " (secret.current_version) " and everything "
                    "before it. If the secret is rotated before you confirm, you will be "
                    "asked to look again."
                }
                div .actions-bar {
                    form method="post" action={ "/ui/secrets/" (secret.id) "/deleted" } .inline {
                        input type="hidden" name="csrf_token" value=(confirm_token);
                        input type="hidden" name="current_version" value=(marker);
                        button .danger type="submit" {
                            "Delete " (secret.name) " permanently"
                        }
                    }
                    a .btn href="/ui/secrets" { "Keep it" }
                }
            }
        },
    )
    .into_response())
}

#[derive(Deserialize)]
struct DeleteSecretForm {
    csrf_token: String,
    /// The version the confirmation page displayed. Echoed back and bound into
    /// the CSRF token, so it cannot be swapped for another.
    current_version: String,
}

/// POST /ui/secrets/{id}/deleted — carry out a confirmed deletion.
async fn delete_secret(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Form(form): Form<DeleteSecretForm>,
) -> UiResult<Response> {
    let op = operator(&state, &headers).await?;
    // The version is part of the token's binding: only the confirmation page
    // that actually described those versions can produce a token that verifies
    // here.
    check_post(
        &state,
        &headers,
        R_SECRET_DELETE_CONFIRM,
        &id.to_string(),
        &op.subject,
        &form.current_version,
        &form.csrf_token,
    )?;
    let current_version: i32 = form
        .current_version
        .parse()
        .map_err(|_| UiError::bad_request("invalid version"))?;
    if db::list_secrets(&state.db)
        .await?
        .iter()
        .any(|s| s.id == id && s.managed_by_config)
    {
        return Err(UiError::new(StatusCode::CONFLICT, MANAGED_SECRET));
    }
    // Gone or rotated since the confirmation page rendered: nothing was
    // written and nothing audited, so say so rather than redirecting as if
    // this call did the work — same as the revoke and vet handlers.
    match db::ui_ext::delete_secret_audited(&state.db, id, current_version, &op.subject).await? {
        db::ui_ext::DeleteSecretOutcome::Stale => Err(UiError::new(
            StatusCode::CONFLICT,
            "that secret no longer exists, or has been rotated since you opened the \
             confirmation — open it again to delete the current value",
        )),
        db::ui_ext::DeleteSecretOutcome::Deleted { .. } => {
            Ok(Redirect::to("/ui/secrets").into_response())
        }
    }
}

/// A UI-owned secret by id: 404 when absent, 409 when config owns it.
async fn editable_secret(state: &AppState, id: Uuid) -> UiResult<db::SecretRow> {
    let secret = db::list_secrets(&state.db)
        .await?
        .into_iter()
        .find(|s| s.id == id)
        .ok_or_else(|| UiError::new(StatusCode::NOT_FOUND, "no such secret"))?;
    if secret.managed_by_config {
        return Err(UiError::new(StatusCode::CONFLICT, MANAGED_SECRET));
    }
    Ok(secret)
}

/// A stored injection template as the secret form spells it:
/// `(kind option, header/username/access-key field, SigV4 scope field)` —
/// the inverse of [`validate_injection`], so saving unchanged round-trips.
fn injection_form_fields(s: &db::SecretRow) -> (&'static str, String, String) {
    let header = s.injection_header.clone().unwrap_or_default();
    let username = s.injection_username.clone();
    match s.injection_kind.as_str() {
        "header" => ("header", header, String::new()),
        // Pre-0003 'basic' rows keep the username in injection_header; the
        // proxy falls back to it, and so does the form.
        "basic" | "basic-password" => ("basic", username.unwrap_or(header), String::new()),
        "aws-sigv4" => ("aws-sigv4", username.unwrap_or_default(), header),
        _ => ("bearer", String::new(), String::new()),
    }
}

/// Parse the secret form's tag list (comma/space separated) into the sorted,
/// deduplicated set the row will carry.
fn parse_tags_field(raw: &str) -> UiResult<Vec<String>> {
    let mut tags: Vec<String> = Vec::new();
    for t in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        if t.is_empty() {
            continue;
        }
        if t.len() > 128 || t.chars().any(char::is_control) {
            return Err(UiError::bad_request("invalid tag"));
        }
        tags.push(t.to_owned());
    }
    tags.sort();
    tags.dedup();
    Ok(tags)
}

async fn edit_secret_page(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> UiResult<Html<String>> {
    let op = operator(&state, &headers).await?;
    let now = Utc::now();
    let secret = editable_secret(&state, id).await?;
    let tags = db::get_tags_for_secret(&state.db, id).await?;
    let (kind, header_field, scope_field) = injection_form_fields(&secret);
    let current_tier = Tier::from_int(secret.max_tier);
    let id_str = id.to_string();
    let settings_token = csrf::issue_token(
        &state.keyset,
        R_SECRET_UPDATE,
        &id_str,
        &op.subject,
        "",
        now,
    );
    let rotate_token = csrf::issue_token(
        &state.keyset,
        R_SECRET_ROTATE,
        &id_str,
        &op.subject,
        "",
        now,
    );
    Ok(html_page_at(
        "Edit secret",
        "/ui/secrets",
        html! {
            (page_head("Edit secret", html! {
                span .mono { (secret.name) } " · v" (secret.current_version)
            }))
            @if !secret.operator_vetted {
                div .callout .callout-attention {
                    p {
                        "This secret was deposited by a client and nobody has reviewed "
                        "its value. Editing its settings does not count as a review; "
                        "rotating in a value of your own does."
                    }
                }
            }
            div .card {
                h2 { "Settings" }
                p .muted {
                    "Changes apply at once, including to live grants: each use is "
                    "rechecked against the secret's tier and enabled flag, and brokered "
                    "calls use the current injection template. Tags decide which "
                    "tag-scoped policies select this secret. The name cannot be changed, "
                    "since grants, requests and policies refer to it."
                }
                form method="post" action={ "/ui/secrets/" (id) } {
                    input type="hidden" name="csrf_token" value=(settings_token);
                    div .field-grid {
                        label {
                            "Description"
                            input type="text" name="description" value=(secret.description);
                        }
                        label {
                            "Max tier"
                            select name="max_tier" {
                                @for t in [Tier::Brokered, Tier::TrustedClient, Tier::CooperatingClient, Tier::Direct] {
                                    option value=(t.as_str()) selected[current_tier == Some(t)] { (t.as_str()) }
                                }
                            }
                        }
                        label {
                            "Injection kind"
                            select name="injection_kind" {
                                @for (value, label) in [("bearer", "bearer"), ("header", "header"), ("basic", "basic-password"), ("aws-sigv4", "aws-sigv4")] {
                                    option value=(value) selected[kind == value] { (label) }
                                }
                            }
                        }
                        label {
                            "Header name / basic-auth username / SigV4 access key id"
                            span .sub { "Only for header, basic-password and aws-sigv4." }
                            input type="text" name="injection_header" value=(header_field)
                                autocapitalize="off" autocorrect="off" spellcheck="false";
                        }
                        label {
                            "SigV4 scope"
                            span .sub { "Only for aws-sigv4: region/s3." }
                            input type="text" name="injection_scope" value=(scope_field) placeholder="us-east-1/s3"
                                autocapitalize="off" autocorrect="off" spellcheck="false";
                        }
                        label {
                            "Tags " span .muted { "(comma/space separated)" }
                            input type="text" name="tags" value=(tags.join(", "))
                                autocapitalize="off" autocorrect="off" spellcheck="false";
                        }
                    }
                    label .check {
                        input type="checkbox" name="enabled" value="on" checked[secret.enabled];
                        span {
                            "Enabled"
                            span .sub { "A disabled secret is never released, and its live grants stop working until it is re-enabled." }
                        }
                    }
                    div .actions-bar {
                        button .primary type="submit" { "Save settings" }
                        a .btn href="/ui/secrets" { "Cancel" }
                    }
                }
            }
            div .card {
                h2 { "Rotate value" }
                p .muted {
                    "Stores a new version; the settings above are unchanged. Grants "
                    "release the current version on their next use."
                }
                form method="post" action={ "/ui/secrets/" (id) "/rotate" } {
                    input type="hidden" name="csrf_token" value=(rotate_token);
                    label {
                        "New value"
                        input type="password" name="secret_value" autocomplete="off" required
                            autocapitalize="off" autocorrect="off" spellcheck="false";
                    }
                    div .actions-bar {
                        button .primary type="submit" { "Rotate" }
                    }
                }
            }
        },
    ))
}

#[derive(Deserialize)]
struct SecretSettingsForm {
    csrf_token: String,
    #[serde(default)]
    description: Option<String>,
    max_tier: String,
    injection_kind: String,
    #[serde(default)]
    injection_header: Option<String>,
    #[serde(default)]
    injection_scope: Option<String>,
    #[serde(default)]
    tags: Option<String>,
    /// An unchecked checkbox is simply absent.
    #[serde(default)]
    enabled: Option<String>,
}

async fn update_secret(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Form(form): Form<SecretSettingsForm>,
) -> UiResult<Response> {
    let op = operator(&state, &headers).await?;
    check_post(
        &state,
        &headers,
        R_SECRET_UPDATE,
        &id.to_string(),
        &op.subject,
        "",
        &form.csrf_token,
    )?;
    let max_tier = tier_from_str(form.max_tier.trim())
        .ok_or_else(|| UiError::bad_request("invalid max_tier"))?;
    let (injection_kind, injection_header, injection_username) = validate_injection(
        form.injection_kind.trim(),
        non_empty(&form.injection_header),
        non_empty(&form.injection_scope),
    )?;
    let settings = db::ui_ext::SecretSettings {
        description: form.description.as_deref().unwrap_or("").trim().to_owned(),
        max_tier: max_tier.as_int(),
        injection_kind,
        injection_header,
        injection_username,
        enabled: form.enabled.is_some(),
        tags: parse_tags_field(form.tags.as_deref().unwrap_or(""))?,
    };
    match db::ui_ext::update_secret_settings_audited(&state.db, id, &settings, &op.subject).await? {
        db::ui_ext::UpdateSecretOutcome::Updated => Ok(Redirect::to("/ui/secrets").into_response()),
        db::ui_ext::UpdateSecretOutcome::Managed => {
            Err(UiError::new(StatusCode::CONFLICT, MANAGED_SECRET))
        }
        db::ui_ext::UpdateSecretOutcome::NotFound => Err(UiError::new(
            StatusCode::CONFLICT,
            "that secret was deleted while you were editing it",
        )),
    }
}

#[derive(Deserialize)]
struct RotateForm {
    csrf_token: String,
    /// Wiped on drop, as [`SecretForm`].
    #[serde(default)]
    secret_value: Option<String>,
}

impl Drop for RotateForm {
    fn drop(&mut self) {
        if let Some(v) = &mut self.secret_value {
            v.zeroize();
        }
    }
}

/// Rotate a secret picked by id, from its edit page. Unlike the by-name form
/// on the list page, a secret deleted meanwhile is a 409 here, never a
/// silent re-create under default settings.
async fn rotate_secret(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Form(mut form): Form<RotateForm>,
) -> UiResult<Response> {
    let op = operator(&state, &headers).await?;
    check_post(
        &state,
        &headers,
        R_SECRET_ROTATE,
        &id.to_string(),
        &op.subject,
        "",
        &form.csrf_token,
    )?;
    let value = {
        let mut raw = form
            .secret_value
            .take()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| UiError::bad_request("secret value is required"))?;
        let boxed: Box<[u8]> = raw.as_bytes().into();
        raw.zeroize();
        SecretBox::new(boxed)
    };
    let secret = editable_secret(&state, id).await?;
    let rotated = db::ui_ext::rotate_secret_version(
        &state.db,
        secret.id,
        &secret.name,
        &op.subject,
        |version| {
            state.keyset.seal(
                &value,
                AadContext::SecretVersion {
                    secret_id: secret.id,
                    version,
                },
            )
        },
    )
    .await?;
    if rotated.is_none() {
        return Err(UiError::new(
            StatusCode::CONFLICT,
            "that secret was deleted while you were editing it; nothing was stored",
        ));
    }
    Ok(Redirect::to("/ui/secrets").into_response())
}

async fn save_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(mut form): Form<SecretForm>,
) -> UiResult<Response> {
    let op = operator(&state, &headers).await?;
    check_post(
        &state,
        &headers,
        R_SECRET_SAVE,
        "",
        &op.subject,
        "",
        &form.csrf_token,
    )?;
    let name = form.name.trim().to_owned();
    if name.is_empty() {
        return Err(UiError::bad_request("secret name is required"));
    }
    let value = {
        let mut raw = form
            .secret_value
            .take()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| UiError::bad_request("secret value is required"))?;
        let boxed: Box<[u8]> = raw.as_bytes().into();
        raw.zeroize();
        SecretBox::new(boxed)
    };

    match db::get_secret_by_name(&state.db, &name).await? {
        Some(existing) if existing.managed_by_config => {
            return Err(UiError::new(StatusCode::CONFLICT, MANAGED_SECRET));
        }
        Some(existing) => {
            // Rotation: append a new version; metadata unchanged.
            let rotated = db::ui_ext::rotate_secret_version(
                &state.db,
                existing.id,
                &existing.name,
                &op.subject,
                |version| {
                    state.keyset.seal(
                        &value,
                        AadContext::SecretVersion {
                            secret_id: existing.id,
                            version,
                        },
                    )
                },
            )
            .await?;
            if rotated.is_none() {
                // The row was deleted between the lookup above and the update —
                // another operator's confirmed deletion. Nothing was written;
                // say so rather than surfacing it as a 500, and warn that the
                // same submission now means something different.
                return Err(UiError::new(
                    StatusCode::CONFLICT,
                    "that secret was deleted while you were editing it. \
                     Reload the page: submitting again would CREATE it, not rotate it.",
                ));
            }
        }
        None => {
            let max_tier = match non_empty(&form.max_tier) {
                None => Tier::Brokered,
                Some(raw) => {
                    tier_from_str(raw).ok_or_else(|| UiError::bad_request("invalid max_tier"))?
                }
            };
            let kind = non_empty(&form.injection_kind).unwrap_or("bearer");
            let (injection_kind, injection_header, injection_username) = validate_injection(
                kind,
                non_empty(&form.injection_header),
                non_empty(&form.injection_scope),
            )?;
            let secret_id = Uuid::new_v4();
            let keyset = &state.keyset;
            let created = db::ui_ext::create_secret_with_version(
                &state.db,
                StoreSecretParams {
                    secret_id,
                    name,
                    description: non_empty(&form.description).unwrap_or("").to_owned(),
                    max_tier: max_tier.as_int(),
                    injection_kind,
                    injection_header,
                    injection_username,
                    // Sealed inside the insert transaction, under the KEK
                    // shared lock (addendum #19).
                    seal: Box::new(move || {
                        keyset.seal(
                            &value,
                            AadContext::SecretVersion {
                                secret_id,
                                version: 1,
                            },
                        )
                    }),
                },
                &op.subject,
            )
            .await?;
            if !created {
                // The name was claimed between the lookup above and the
                // insert — a client deposit (`POST /v1/secrets`) racing this
                // form. Nothing was overwritten either way; say so rather than
                // surfacing a unique violation as a 500.
                return Err(UiError::new(
                    StatusCode::CONFLICT,
                    "a secret with that name was just created by someone else. \
                     Reload the page: submitting again would ROTATE it, not create it.",
                ));
            }
        }
    }
    Ok(Redirect::to("/ui/secrets").into_response())
}

// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_injection_routes_basic_username_to_username_column() {
        let Ok((kind, header, username)) = validate_injection("basic", Some("svc"), None) else {
            panic!("basic injection should validate");
        };
        assert_eq!(kind, "basic");
        assert_eq!(header, None);
        assert_eq!(username.as_deref(), Some("svc"));
        // 'basic-password' is an accepted alias, normalized to 'basic'.
        let Ok((kind, header, username)) = validate_injection("basic-password", Some("svc"), None)
        else {
            panic!("basic-password alias should validate");
        };
        assert_eq!(kind, "basic");
        assert_eq!(header, None);
        assert_eq!(username.as_deref(), Some("svc"));
        // 'header' keeps using the header column; no username.
        let Ok((kind, header, username)) = validate_injection("header", Some("X-Api-Key"), None)
        else {
            panic!("header injection should validate");
        };
        assert_eq!(kind, "header");
        assert_eq!(header.as_deref(), Some("X-Api-Key"));
        assert_eq!(username, None);
        // Bad usernames still rejected.
        assert!(validate_injection("basic", Some("a:b"), None).is_err());
        assert!(validate_injection("basic", None, None).is_err());
    }

    /// The edit page's values, submitted unchanged, parse back to the row.
    #[test]
    fn policy_form_round_trips_a_row() {
        let row = db::PolicyRow {
            id: Uuid::new_v4(),
            client_name: Some("family-assistant".into()),
            secret_name: None,
            secret_tag: Some("prod".into()),
            mechanism: "brokered".into(),
            outcome: "notify-only".into(),
            priority: 7,
            origins: serde_json::to_value(vec![
                Origin::parse("api.example.com").unwrap(),
                Origin::parse("api.example.com:8443").unwrap(),
            ])
            .unwrap(),
            methods: vec!["GET".into(), "POST".into()],
            path_prefixes: vec![
                "/v1".into(),
                "/reports/100%".into(),
                "/x/%41".into(),
                "/ ".into(),
                "/a b\u{a0}".into(),
            ],
            max_ttl_seconds: Some(600),
            max_uses: Some(3),
            not_after: Some(
                chrono::NaiveDateTime::parse_from_str("2027-01-02T03:04:05", "%Y-%m-%dT%H:%M:%S")
                    .unwrap()
                    .and_utc(),
            ),
            created_by: "alice".into(),
            created_at: Utc::now(),
            managed_by_config: false,
        };
        let v = PolicyFormValues::from_row(&row);
        assert!(v.has_more_conditions());
        let form = PolicyForm {
            csrf_token: String::new(),
            client_name: v.client.clone(),
            secret_name: v.secret.clone(),
            secret_tag: v.tag.clone(),
            mechanism: v.mechanism.unwrap().as_str().to_owned(),
            outcome: v.outcome.clone().unwrap(),
            priority: Some(v.priority.clone()),
            origins: Some(v.origins.clone()),
            methods: Some(v.methods.clone()),
            path_prefixes: Some(v.paths.clone()),
            max_ttl_seconds: Some(v.max_ttl.clone()),
            max_uses: Some(v.max_uses.clone()),
            not_after: Some(v.not_after.clone()),
        };
        let Ok(p) = parse_policy_form(&form, "bob") else {
            panic!("unchanged edit form should parse");
        };
        assert_eq!(p.client_name, row.client_name);
        assert_eq!(p.secret_name, row.secret_name);
        assert_eq!(p.secret_tag, row.secret_tag);
        assert_eq!(p.mechanism, row.mechanism);
        assert_eq!(p.outcome, row.outcome);
        assert_eq!(p.priority, row.priority);
        assert_eq!(p.origins, row.origins);
        assert_eq!(p.methods, row.methods);
        assert_eq!(p.path_prefixes, row.path_prefixes);
        assert_eq!(p.max_ttl_seconds, row.max_ttl_seconds);
        assert_eq!(p.max_uses, row.max_uses);
        assert_eq!(p.not_after, row.not_after);
    }

    #[test]
    fn injection_form_fields_invert_validation() {
        for (kind, header, scope) in [
            ("bearer", "", ""),
            ("header", "X-Api-Key", ""),
            ("basic", "svc", ""),
            ("aws-sigv4", "AKIAIOSFODNN7EXAMPLE", "us-east-1/s3"),
        ] {
            let opt = |v: &'static str| (!v.is_empty()).then_some(v);
            let Ok((k, h, u)) = validate_injection(kind, opt(header), opt(scope)) else {
                panic!("{kind} should validate");
            };
            let row = db::SecretRow {
                id: Uuid::new_v4(),
                name: "s".into(),
                description: String::new(),
                max_tier: 0,
                injection_kind: k,
                injection_header: h,
                injection_username: u,
                current_version: 1,
                enabled: true,
                operator_vetted: true,
                managed_by_config: false,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            };
            let (fk, fh, fs) = injection_form_fields(&row);
            assert_eq!((fk, fh.as_str(), fs.as_str()), (kind, header, scope));
        }
    }

    #[test]
    fn tags_field_is_split_sorted_and_deduplicated() {
        let Ok(tags) = parse_tags_field(" web, prod web,,") else {
            panic!("tags should parse");
        };
        assert_eq!(tags, ["prod", "web"]);
        assert!(parse_tags_field(&"x".repeat(129)).is_err());
    }

    #[test]
    fn client_context_is_escaped() {
        let ctx = RequestContext {
            reason: "<script>alert(1)</script>".to_owned(),
            structured: Some(serde_json::json!({
                "snippet": "<img src=x onerror=alert(2)>",
            })),
        };
        let rendered = context_block(Some(&ctx), Mechanism::CliRead).into_string();
        assert!(rendered.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!rendered.contains("<script>alert(1)"));
        assert!(rendered.contains("&lt;img src=x onerror=alert(2)&gt;"));
        assert!(!rendered.contains("<img src=x"));
        // Tier-2 caveat is present for cli-read.
        assert!(rendered.contains("Tier-2 caveat"));
        // ...and absent for other mechanisms.
        let other = context_block(Some(&ctx), Mechanism::Autofill).into_string();
        assert!(!other.contains("Tier-2 caveat"));
    }

    #[test]
    fn grant_block_is_server_vocabulary() {
        let constraints = Constraints {
            origins: vec![Origin::parse("api.example.com").unwrap()],
            methods: vec!["GET".into(), "POST".into()],
            path_prefixes: vec!["/v1".into()],
            ttl_seconds: 3600,
            max_uses: None,
        };
        let rendered = grant_block(
            Mechanism::Brokered,
            &constraints,
            html! { "example-api-token" },
        )
        .into_string();
        assert!(rendered.contains("What you are approving"));
        assert!(rendered.contains("https://api.example.com"));
        assert!(rendered.contains("GET, POST"));
        assert!(rendered.contains("/v1"));
        assert!(rendered.contains("3600"));
        assert!(rendered.contains("unlimited uses within TTL"));
        assert!(rendered.contains("the client never sees the secret"));
        // The prefixes shown are the canonical ones the proxy matches, and the
        // page says so — that is what lets a client display an escaped
        // spelling without misleading anyone.
        assert!(rendered.contains("Canonical form"));
    }

    /// A client-supplied `target` is promoted out of the JSON blob and marked
    /// as a claim. It is the one context key an operator is likely to read as
    /// fact, because it looks like a request line — so the page says outright
    /// that the block above is what constrains the call.
    #[test]
    fn a_claimed_target_is_labelled_a_claim() {
        let ctx = RequestContext {
            reason: "ship it".to_owned(),
            structured: Some(serde_json::json!({
                "target": "GET https://api.example.com/users/%7Ealice?force=1",
                "cwd": "/srv/app",
            })),
        };
        let rendered = context_block(Some(&ctx), Mechanism::Brokered).into_string();
        assert!(rendered.contains("Target claimed by the client"));
        assert!(rendered.contains("A claim, not a constraint"));
        // Promoted, not moved: the raw structured blob still shows everything.
        assert!(rendered.contains("Structured context"));
        assert!(rendered.contains("cwd"));
        // Escaped like every other client string.
        let ctx = RequestContext {
            reason: String::new(),
            structured: Some(serde_json::json!({ "target": "<img src=x>" })),
        };
        let rendered = context_block(Some(&ctx), Mechanism::Brokered).into_string();
        assert!(rendered.contains("&lt;img src=x&gt;"));
        assert!(!rendered.contains("<img src=x"));
        // A non-string `target` is not a request line; no promoted line.
        let ctx = RequestContext {
            reason: String::new(),
            structured: Some(serde_json::json!({ "target": 7 })),
        };
        let rendered = context_block(Some(&ctx), Mechanism::Brokered).into_string();
        assert!(!rendered.contains("Target claimed by the client"));

        // Brokered only: the caveat speaks of an approved origin, method and
        // canonical path, and of a query string forwarded as written. A
        // cli-read grant has none of those, so promoting a client-chosen
        // `target` there would describe protections that do not exist — the
        // page's own claim, made on the client's say-so.
        let ctx = RequestContext {
            reason: "ship it".to_owned(),
            structured: Some(serde_json::json!({
                "target": "GET https://api.example.com/users",
            })),
        };
        for mechanism in [
            Mechanism::CliRead,
            Mechanism::Autofill,
            Mechanism::DirectRead,
        ] {
            let rendered = context_block(Some(&ctx), mechanism).into_string();
            assert!(
                !rendered.contains("Target claimed by the client"),
                "{mechanism:?} has no brokered constraints to point at"
            );
            assert!(!rendered.contains("A claim, not a constraint"));
            // Still visible as ordinary client context, just not promoted.
            assert!(rendered.contains("Structured context"));
            assert!(rendered.contains("api.example.com"));
        }
    }

    #[test]
    fn a_claimed_ssh_target_is_labelled_a_claim() {
        let ctx = RequestContext {
            reason: "check k3s".to_owned(),
            structured: Some(serde_json::json!({
                "ssh": {
                    "target": "ssh ansibleadm@grotten -- sudo systemctl status k3s",
                    "host": "grotten",
                    "user": "ansibleadm",
                    "port": 22,
                },
            })),
        };
        let rendered = context_block(Some(&ctx), Mechanism::CliRead).into_string();
        assert!(rendered.contains("SSH session claimed by the client"));
        assert!(rendered.contains("ssh ansibleadm@grotten -- sudo systemctl status k3s"));
        assert!(rendered.contains("A claim, not a constraint"));
        assert!(rendered.contains("ephemeral local ssh-agent"));
        assert!(rendered.contains("Structured context"));

        // Escaped like every other client string.
        let xss_ctx = RequestContext {
            reason: String::new(),
            structured: Some(serde_json::json!({ "ssh": { "target": "<img src=x>" } })),
        };
        let rendered = context_block(Some(&xss_ctx), Mechanism::CliRead).into_string();
        assert!(rendered.contains("&lt;img src=x&gt;"));
        assert!(!rendered.contains("<img src=x"));

        // Non-string `ssh.target` is not promoted.
        let non_str_ctx = RequestContext {
            reason: String::new(),
            structured: Some(serde_json::json!({ "ssh": { "target": 42 } })),
        };
        let rendered = context_block(Some(&non_str_ctx), Mechanism::CliRead).into_string();
        assert!(!rendered.contains("SSH session claimed by the client"));

        // Only cli-read promotes the SSH session block.
        for mechanism in [
            Mechanism::Brokered,
            Mechanism::Autofill,
            Mechanism::DirectRead,
        ] {
            let rendered = context_block(Some(&ctx), mechanism).into_string();
            assert!(
                !rendered.contains("SSH session claimed by the client"),
                "{mechanism:?} should not promote ssh session block"
            );
            assert!(rendered.contains("Structured context"));
        }
    }

    fn secret_row(name: &str, version: i32) -> db::SecretRow {
        db::SecretRow {
            id: Uuid::new_v4(),
            name: name.to_owned(),
            description: String::new(),
            max_tier: Tier::Direct.as_int(),
            injection_kind: "bearer".into(),
            injection_header: None,
            injection_username: None,
            current_version: version,
            enabled: true,
            operator_vetted: true,
            managed_by_config: false,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn substitute_option_round_trips() {
        let value = substitute_option_value(&secret_row("api-token", 3));
        assert_eq!(value, "3:api-token");
        assert_eq!(parse_substitute_option(&value), Some((3, "api-token")));

        // Names may contain colons: the split takes the FIRST one, so only the
        // version is consumed.
        let value = substitute_option_value(&secret_row("ns:api-token", 12));
        assert_eq!(parse_substitute_option(&value), Some((12, "ns:api-token")));

        // Anything that is not "<int>:<non-empty name>" is not a value this
        // page rendered.
        for bad in ["", "api-token", ":api-token", "3:", "x:api-token", "3"] {
            assert_eq!(
                parse_substitute_option(bad),
                None,
                "expected reject: {bad:?}"
            );
        }
    }

    #[test]
    fn narrowing_validation() {
        assert_eq!(parse_narrow_u64(None, 100, "ttl").unwrap(), 100);
        assert_eq!(parse_narrow_u64(Some("50"), 100, "ttl").unwrap(), 50);
        assert_eq!(parse_narrow_u64(Some("100"), 100, "ttl").unwrap(), 100);
        assert!(parse_narrow_u64(Some("101"), 100, "ttl").is_err());
        assert!(parse_narrow_u64(Some("0"), 100, "ttl").is_err());
        assert!(parse_narrow_u64(Some("abc"), 100, "ttl").is_err());
        assert!(parse_narrow_u64(Some("-1"), 100, "ttl").is_err());
    }

    /// The review page's headline question — what would vetting switch on —
    /// has to include the rows that release without a human and exclude the
    /// ones that don't, across all three selector shapes.
    #[test]
    fn vetting_activates_only_human_free_policies() {
        let now = Utc::now();
        let row = |outcome: &str, name: Option<&str>, tag: Option<&str>| db::PolicyRow {
            id: Uuid::new_v4(),
            client_name: None,
            secret_name: name.map(str::to_owned),
            secret_tag: tag.map(str::to_owned),
            mechanism: "cli-read".to_owned(),
            outcome: outcome.to_owned(),
            priority: 0,
            origins: serde_json::Value::Array(vec![]),
            methods: vec![],
            path_prefixes: vec![],
            max_ttl_seconds: None,
            max_uses: None,
            not_after: None,
            created_by: "andrew".into(),
            created_at: now,
            managed_by_config: false,
        };
        let tags = vec!["prod".to_owned()];

        // Selector shapes that match: by name, by tag, and the wildcard row.
        let by_name = row("auto-approve", Some("k"), None);
        let by_tag = row("notify-only", None, Some("prod"));
        let wildcard = row("auto-approve", None, None);
        // ...and ones that must not be listed.
        let other_name = row("auto-approve", Some("other"), None);
        let other_tag = row("auto-approve", None, Some("staging"));
        let needs_human = row("require-approval", None, None);
        let denies = row("deny", None, None);
        let mut expired = row("auto-approve", None, None);
        expired.not_after = Some(now - Duration::hours(1));

        let all = vec![
            by_name.clone(),
            by_tag.clone(),
            wildcard.clone(),
            other_name,
            other_tag,
            needs_human,
            denies,
            expired,
        ];
        let got = policies_activated_by_vetting(&all, "k", &tags, now);
        let ids: Vec<Uuid> = got.iter().map(|p| p.id).collect();
        assert_eq!(ids, vec![by_name.id, by_tag.id, wildcard.id]);

        // A secret with no tags loses the tag row but keeps the wildcard.
        let got = policies_activated_by_vetting(&all, "k", &[], now);
        let ids: Vec<Uuid> = got.iter().map(|p| p.id).collect();
        assert_eq!(ids, vec![by_name.id, wildcard.id]);
    }

    #[test]
    fn injection_validation() {
        assert_eq!(
            validate_injection("bearer", None, None).unwrap(),
            ("bearer".into(), None, None)
        );
        assert_eq!(
            validate_injection("header", Some("X-Api-Key"), None).unwrap(),
            ("header".into(), Some("X-Api-Key".into()), None)
        );
        assert!(validate_injection("header", None, None).is_err());
        assert!(validate_injection("header", Some("Authorization"), None).is_err());
        assert!(validate_injection("header", Some("host"), None).is_err());
        assert!(validate_injection("header", Some("X-Forwarded-For"), None).is_err());
        assert!(validate_injection("header", Some("Bad Header"), None).is_err());
        assert!(validate_injection("header", Some("Transfer-Encoding"), None).is_err());
        assert_eq!(
            validate_injection("basic", Some("svc-user"), None).unwrap(),
            ("basic".into(), None, Some("svc-user".into()))
        );
        assert!(validate_injection("basic", Some("user:name"), None).is_err());
        assert!(validate_injection("basic", None, None).is_err());
        assert!(validate_injection("nonsense", None, None).is_err());
    }

    #[test]
    fn duration_label_is_exact() {
        assert_eq!(duration_label(0), "0s");
        assert_eq!(duration_label(45), "45s");
        assert_eq!(duration_label(600), "10m");
        assert_eq!(duration_label(3600), "1h");
        assert_eq!(duration_label(3630), "1h 30s");
        assert_eq!(duration_label(5400), "1h 30m");
        assert_eq!(duration_label(2 * 86_400 + 4 * 3600 + 59), "2d 4h 59s");
    }

    #[test]
    fn tier_parse_roundtrip() {
        for t in [
            Tier::Brokered,
            Tier::TrustedClient,
            Tier::CooperatingClient,
            Tier::Direct,
        ] {
            assert_eq!(tier_from_str(t.as_str()), Some(t));
        }
        assert_eq!(tier_from_str("bogus"), None);
    }

    #[test]
    fn policy_cap_elapsed_refuses_only_past_caps() {
        let now = Utc::now();
        // No standing policy cap: never elapsed.
        assert!(!policy_cap_elapsed(None, now));
        // Cap still in the future: approvable.
        assert!(!policy_cap_elapsed(Some(now + Duration::seconds(1)), now));
        // Cap in the past: a grant minted now would be born expired.
        assert!(policy_cap_elapsed(Some(now - Duration::seconds(1)), now));
        // Exactly at the cap is elapsed too: not_after == now yields a grant
        // with zero remaining lifetime.
        assert!(policy_cap_elapsed(Some(now), now));
    }

    #[test]
    fn stale_approval_form_is_detected_in_both_directions() {
        // Rendered against an absent secret, still absent: the form means what
        // it said (operator's typed value is the one released).
        assert_eq!(parse_secret_present(Some("0")), Some(false));
        // Rendered against a stored secret, at a specific version.
        assert_eq!(parse_secret_present(Some("1:3")), Some(true));
        // No usable marker: never guess a branch.
        assert_eq!(parse_secret_present(None), None);
        assert_eq!(parse_secret_present(Some("yes")), None);
        // Bare "1" is not a marker this server ever renders.
        assert_eq!(parse_secret_present(Some("1")), None);
        assert_eq!(parse_secret_present(Some("1:")), None);
        assert_eq!(parse_secret_present(Some("1:v3")), None);

        // The handler compares the WHOLE marker against current state, so the
        // 409 covers three transitions: appeared, vanished, and rotated.
        assert_ne!("0", "1:3"); // secret appeared under an "absent" form
        assert_ne!("1:3", "0"); // ...or vanished under a "stored" one
        assert_ne!("1:3", "1:4"); // ...or was rotated mid-review
    }

    /// The approve token is minted against the render-time secret state, so a
    /// token from the "absent" page cannot be replayed with the "stored"
    /// marker (or vice versa) — the guard is tamper-evident, not advisory.
    #[test]
    fn approve_token_is_bound_to_the_rendered_secret_state() {
        let ks = csrf::test_keyset();
        let now = Utc::now();
        let (route, id, subj) = (R_APPROVE, "req-1", "andrew");
        // Absent, stored-at-v3, stored-at-v4: a token minted for any one of
        // these must not verify against either of the others, so neither a
        // secret appearing/vanishing nor a rotation can be replayed past the
        // guard.
        let markers = ["0", "1:3", "1:4"];
        for minted in markers {
            let token = csrf::issue_token(&ks, route, id, subj, minted, now);
            for candidate in markers {
                let ok = csrf::verify_token(&ks, route, id, subj, candidate, &token, now);
                assert_eq!(
                    ok,
                    candidate == minted,
                    "token for {minted:?} verified against {candidate:?}"
                );
            }
        }
    }

    #[test]
    fn policy_form_accepts_rfc9110_method_tokens() {
        assert_eq!(
            parse_methods_field("get, M-SEARCH\npatch").unwrap(),
            vec!["GET".to_owned(), "M-SEARCH".to_owned(), "PATCH".to_owned()]
        );
        // Empty input yields no constraint.
        assert!(parse_methods_field("  ,\n ").unwrap().is_empty());
        // Non-token garbage is still rejected.
        assert!(parse_methods_field("GET;DROP").is_err());
        assert!(parse_methods_field("GET(x)").is_err());
        assert!(parse_methods_field("\"GET\"").is_err());
        assert!(parse_methods_field("GET/1").is_err());
    }

    #[test]
    fn requests_view_and_page_parsing() {
        use db::ui_ext::PastRequestFilter;

        assert_eq!(RequestsView::parse(None).unwrap(), RequestsView::Pending);
        assert_eq!(
            RequestsView::parse(Some("")).unwrap(),
            RequestsView::Pending
        );
        assert_eq!(
            RequestsView::parse(Some("pending")).unwrap(),
            RequestsView::Pending
        );
        assert_eq!(
            RequestsView::parse(Some("past")).unwrap(),
            RequestsView::Past(PastRequestFilter::All)
        );
        assert_eq!(
            RequestsView::parse(Some("approved")).unwrap(),
            RequestsView::Past(PastRequestFilter::Approved)
        );
        assert_eq!(
            RequestsView::parse(Some("denied")).unwrap(),
            RequestsView::Past(PastRequestFilter::Denied)
        );
        assert_eq!(
            RequestsView::parse(Some("expired")).unwrap(),
            RequestsView::Past(PastRequestFilter::Expired)
        );
        assert!(RequestsView::parse(Some("bogus")).is_err());

        assert_eq!(RequestsView::Pending.href(1), "/ui/requests");
        assert_eq!(
            RequestsView::Past(PastRequestFilter::All).href(1),
            "/ui/requests?state=past"
        );
        assert_eq!(
            RequestsView::Past(PastRequestFilter::Denied).href(3),
            "/ui/requests?state=denied&page=3"
        );

        assert_eq!(parse_page(None).unwrap(), 1);
        assert_eq!(parse_page(Some(" ")).unwrap(), 1);
        assert_eq!(parse_page(Some("1")).unwrap(), 1);
        assert_eq!(parse_page(Some("7")).unwrap(), 7);
        assert!(parse_page(Some("0")).is_err());
        assert!(parse_page(Some("-1")).is_err());
        assert!(parse_page(Some("abc")).is_err());
    }

    #[test]
    fn past_relative_label_formats_ranges() {
        let now = Utc::now();
        assert_eq!(past_relative_label(now, now), "just now");
        assert_eq!(
            past_relative_label(now + Duration::seconds(2), now),
            "just now"
        );
        assert_eq!(
            past_relative_label(now - Duration::seconds(45), now),
            "45s ago"
        );
        assert_eq!(
            past_relative_label(now - Duration::seconds(120), now),
            "2m ago"
        );
        assert_eq!(
            past_relative_label(now - Duration::seconds(125), now),
            "2m 5s ago"
        );
        assert_eq!(past_relative_label(now - Duration::hours(3), now), "3h ago");
        assert_eq!(
            past_relative_label(now - Duration::minutes(195), now),
            "3h 15m ago"
        );
        assert_eq!(past_relative_label(now - Duration::days(2), now), "2d ago");
        assert_eq!(
            past_relative_label(now - Duration::hours(51), now),
            "2d 3h ago"
        );
    }
}
