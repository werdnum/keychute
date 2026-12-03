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

mod app_js;
pub mod csrf;
mod icons;
mod policy_store;
mod style;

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
        .route("/ui/assets/app.js", get(app_js_asset))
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
        .route("/ui/secrets/{id}/delete", post(delete_secret_page))
        .route("/ui/secrets/{id}/deleted", post(delete_secret))
        .layer(axum::middleware::from_fn(security_headers))
        .with_state(state)
}

async fn app_js_asset() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/javascript; charset=utf-8"),
        )],
        app_js::APP_JS,
    )
}

/// Applied to EVERY ui response, including errors.
async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; \
             frame-ancestors 'none'; form-action 'self'",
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
        let code = self.status.as_u16();
        let page = layout(
            "Error",
            html! {
                div .error-shell {
                    (page_head("Something went wrong", html! {
                        span .badge .badge-danger { (code) }
                        " The action was not carried out."
                    }))
                    div .callout .callout-danger {
                        span .callout-icon { (icons::alert_circle()) }
                        div .callout-body {
                            p { (self.msg) }
                        }
                    }
                    p { a .btn-link href="/ui/requests" { "← Back to pending requests" } }
                }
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

fn layout(title: &str, body: Markup) -> Markup {
    layout_at(title, None, body)
}

/// `current` is the nav href to mark as the active section (`aria-current`).
fn layout_at(title: &str, current: Option<&str>, body: Markup) -> Markup {
    let sections: [(&str, &str, icons::Icon); 5] = [
        ("/", "Overview", icons::nav_overview()),
        ("/ui/requests", "Requests", icons::nav_requests()),
        ("/ui/grants", "Grants", icons::nav_grants()),
        ("/ui/policies", "Policies", icons::nav_policies()),
        ("/ui/secrets", "Secrets", icons::nav_secrets()),
    ];
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                meta name="color-scheme" content="light dark";
                title { (title) " — Keychute" }
                style { (maud::PreEscaped(style::STYLE)) }
                script src="/ui/assets/app.js" defer {}
            }
            body {
                header .topbar {
                    div .topbar-inner {
                        a .brand href="/" {
                            span .brand-mark aria-hidden="true" { (icons::brand_mark()) }
                            span { "Keychute" }
                        }
                        nav .sections aria-label="Sections" {
                            @for (href, label, icon) in sections {
                                a href=(href) aria-current=[
                                    (current == Some(href)).then_some("page")
                                ] {
                                    (icon)
                                    span { (label) }
                                }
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

/// Future expiry timestamp with a `data-expires-epoch` attribute so `app.js`
/// can tick down smoothly while keeping an exact UTC hover tooltip.
fn relative_expiry(at: DateTime<Utc>, now: DateTime<Utc>) -> Markup {
    let secs = (at - now).num_seconds();
    let label = if secs >= 0 {
        format!("in {}", duration_label(secs.unsigned_abs()))
    } else {
        "expired".to_owned()
    };
    html! {
        span data-expires-epoch=(at.timestamp()) title=(at.format("%Y-%m-%d %H:%M:%S UTC")) {
            (label)
        }
    }
}

/// Clickable monospace secret chip that jumps to `/ui/secrets?q=<name>`.
fn secret_chip_link(name: &str) -> Markup {
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    q.append_pair("q", name);
    let href = format!("/ui/secrets?{}", q.finish());
    html! { a .code-chip .chip-link href=(href) title="Inspect in Secrets" { (name) } }
}

/// Compact server-parsed scope summary for request queues and active grants.
fn constraints_summary(raw: &serde_json::Value) -> String {
    let Ok(c) = serde_json::from_value::<Constraints>(raw.clone()) else {
        return String::new();
    };
    let mut parts = Vec::new();
    if !c.methods.is_empty() {
        parts.push(c.methods.join(", "));
    }
    if !c.origins.is_empty() {
        let hosts: Vec<String> = c.origins.iter().map(origin_field).collect();
        parts.push(hosts.join(", "));
    }
    if !c.path_prefixes.is_empty() {
        let first = &c.path_prefixes[0];
        if c.path_prefixes.len() > 1 {
            parts.push(format!("{first} (+{})", c.path_prefixes.len() - 1));
        } else {
            parts.push(first.clone());
        }
    }
    parts.join(" · ")
}

/// Heuristic similarity check to surface likely typo corrections at the top of
/// the unstored-secret substitute picker (e.g. `cloudflare-api-key` →
/// `cloudflare-dns-token`). Generic credential words (`api`, `key`, `token`,
/// `ssh`, etc.) are excluded so unrelated secrets don't flood the top group.
fn is_close_secret_match(requested: &str, candidate: &str) -> bool {
    const STOPWORDS: &[&str] = &[
        "api", "key", "keys", "token", "tokens", "secret", "secrets", "pass", "password", "cred",
        "creds", "auth", "ssh", "pat", "bot", "prod", "dev", "admin", "login", "user", "client",
        "service", "access", "private", "public",
    ];
    let req = requested.to_ascii_lowercase();
    let cand = candidate.to_ascii_lowercase();
    if cand.contains(&req) || req.contains(&cand) {
        return true;
    }
    fn split_tokens(s: &str) -> Vec<&str> {
        s.split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|t| t.len() >= 3 && !STOPWORDS.contains(t))
            .collect()
    }
    let req_tokens = split_tokens(&req);
    let cand_tokens = split_tokens(&cand);
    req_tokens.iter().any(|rt| {
        cand_tokens
            .iter()
            .any(|ct| ct == rt || ct.starts_with(rt) || rt.starts_with(ct))
    })
}

fn policy_outcome_badge(outcome: &str) -> Markup {
    let class = match outcome {
        "auto-approve" => "badge badge-warn",
        "deny" => "badge badge-danger",
        "notify-only" => "badge",
        _ => "badge badge-accent",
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
    html! {
        div .empty {
            span .empty-icon aria-hidden="true" { (icons::empty_tray()) }
            p { (msg) }
        }
    }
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
            div .block-head {
                span .block-head-icon aria-hidden="true" { (icons::shield_check()) }
                div .block-head-text {
                    span .block-label { "What the server will enforce" }
                    h2 { "What you are approving" }
                }
            }
            div .block-body {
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
                                        @for o in &constraints.origins {
                                            li { span .code-chip { (o.to_display()) } }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    @if show_scope(constraints.methods.is_empty()) {
                        tr { th { "Methods" }
                            td {
                                @if constraints.methods.is_empty() { span .muted { "(none)" } }
                                @else { span .code-chip { (constraints.methods.join(", ")) } }
                            }
                        }
                    }
                    @if show_scope(constraints.path_prefixes.is_empty()) {
                        tr { th { "Path prefixes" }
                            td {
                                @if constraints.path_prefixes.is_empty() { span .muted { "(none)" } }
                                @else {
                                    ul .list-plain {
                                        @for p in &constraints.path_prefixes {
                                            li { span .code-chip { (p) } }
                                        }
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
                        td .numeric {
                            b title={ (constraints.ttl_seconds) " seconds" } {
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
    let ssh_target = context
        .and_then(|ctx| claimed_ssh_target(ctx.structured.as_ref()))
        .filter(|_| mechanism == Mechanism::CliRead);
    html! {
        section .context-block {
            div .block-head {
                span .block-head-icon aria-hidden="true" { (icons::alert_triangle()) }
                div .block-head-text {
                    span .block-label { "What the client claims" }
                    p .muted {
                        "Unchecked: an agent under prompt injection can write anything here, "
                        "and none of it changes what the server enforces."
                    }
                }
            }
            div .block-body {
                @if mechanism == Mechanism::CliRead && ssh_target.is_none() {
                    p .caveat-note {
                        (icons::alert_triangle())
                        span {
                            "Tier-2 caveat: this is tagged as coming from the keychute CLI, "
                            "but the reason below is the agent's own words — and the agent can "
                            "read the released secret from stdout."
                        }
                    }
                }
                @match context {
                    Some(ctx) => {
                        h3 { "Reason" }
                        @if ctx.reason.is_empty() { p .muted { "(no reason given)" } }
                        @else { div .reason-box { (ctx.reason) } }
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
                            p .code-well { (target) }
                            p .caveat-note {
                                (icons::alert_triangle())
                                span {
                                    "A claim, not a constraint: only the origin, method and path "
                                    "above are enforced. A query string is forwarded as written."
                                }
                            }
                        }
                        @if let Some(ssh_target) = ssh_target {
                            h3 { "SSH session claimed by the client" }
                            p .code-well { (ssh_target) }
                            p .caveat-note {
                                (icons::alert_triangle())
                                span {
                                    "Tier-2 caveat — A claim, not a constraint: cli-read releases the "
                                    "SSH key once to the client container, where keychute ssh loads it "
                                    "into an ephemeral local ssh-agent without writing it to stdout or "
                                    "disk (a compromised agent in that container can still access it)."
                                }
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
    let pending = db::count_pending(&state.db).await?;
    let grants =
        db::ui_ext::count_active_grants(&state.db, state.config.limits.replay_window_seconds)
            .await?;
    let policies = db::count_policies(&state.db).await?;
    let secrets = db::count_secrets(&state.db).await?;

    // Only load pending metadata when something is actually waiting, and NEVER
    // decrypt client context on Overview — this just lets the operator jump
    // straight from the landing page to a decision in one click.
    let (now, preview_pending, stored_names) = if pending > 0 {
        let now = db::db_now(&state.db).await?;
        let rows: Vec<AccessRequestRow> = db::list_pending(&state.db)
            .await?
            .into_iter()
            .filter(|r| r.expires_at > now)
            .take(5)
            .collect();
        let names: std::collections::HashSet<String> = db::list_secrets(&state.db)
            .await?
            .into_iter()
            .map(|s| s.name)
            .collect();
        (Some(now), rows, names)
    } else {
        (None, Vec::new(), std::collections::HashSet::new())
    };

    Ok(html_page_at(
        "Overview",
        "/",
        html! {
            div .page-head-row {
                (page_head("Overview", html! {
                    "Credential approvals, active grants, and vault configuration."
                }))
                div .page-head-actions {
                    a .btn .small href="/ui/secrets?new=1#add-secret" {
                        (icons::plus()) "Add secret"
                    }
                    a .btn .small href="/ui/policies?new=1#new-policy" {
                        (icons::plus()) "New policy"
                    }
                }
            }

            @if pending > 0 {
                div .callout .callout-attention .status-banner {
                    span .callout-icon aria-hidden="true" { (icons::alert_triangle()) }
                    div .callout-body {
                        p {
                            b {
                                (pending)
                                @if pending == 1 { " request is" } @else { " requests are" }
                                " waiting for your decision."
                            }
                        }
                        a .btn .small .status-cta href="/ui/requests" {
                            "Review all" (icons::arrow_right())
                        }
                    }
                }
            } @else {
                div .callout .callout-calm .status-banner {
                    span .callout-icon aria-hidden="true" { (icons::shield_check()) }
                    div .callout-body {
                        p { "Nothing is waiting for your decision." }
                    }
                }
            }

            // Each tile is the section link itself: on a phone the whole card
            // is the tap target, not a word inside a table cell. Keeping the
            // compact 2x2 stat grid above the pending preview ensures all four
            // sections remain reachable above the fold on mobile too.
            ul .stats {
                li {
                    a .stat .stat-alert[pending > 0] href="/ui/requests" {
                        div .stat-top {
                            span .stat-icon aria-hidden="true" { (icons::nav_requests()) }
                            span .stat-arrow aria-hidden="true" { (icons::arrow_right()) }
                        }
                        div .stat-meta {
                            span .stat-name { "Requests" }
                            span .stat-value { (pending) " pending" }
                        }
                    }
                }
                li {
                    a .stat href="/ui/grants" {
                        div .stat-top {
                            span .stat-icon aria-hidden="true" { (icons::nav_grants()) }
                            span .stat-arrow aria-hidden="true" { (icons::arrow_right()) }
                        }
                        div .stat-meta {
                            span .stat-name { "Grants" }
                            span .stat-value { (grants) " active" }
                        }
                    }
                }
                li {
                    a .stat href="/ui/policies" {
                        div .stat-top {
                            span .stat-icon aria-hidden="true" { (icons::nav_policies()) }
                            span .stat-arrow aria-hidden="true" { (icons::arrow_right()) }
                        }
                        div .stat-meta {
                            span .stat-name { "Policies" }
                            span .stat-value { (policies) }
                        }
                    }
                }
                li {
                    a .stat href="/ui/secrets" {
                        div .stat-top {
                            span .stat-icon aria-hidden="true" { (icons::nav_secrets()) }
                            span .stat-arrow aria-hidden="true" { (icons::arrow_right()) }
                        }
                        div .stat-meta {
                            span .stat-name { "Secrets" }
                            span .stat-value { (secrets) " stored" }
                        }
                    }
                }
            }

            @if let (Some(now), false) = (now, preview_pending.is_empty()) {
                div .section-head {
                    h2 { "Waiting for decision" }
                    @if pending > preview_pending.len() as i64 {
                        a .btn-link href="/ui/requests" { "All " (pending) " pending →" }
                    }
                }
                div .table-wrap .stack-wrap {
                    table .stack {
                        thead {
                            tr {
                                th { "Client" } th { "Secret" } th { "Mechanism" }
                                th { "Scope" } th .numeric { "Age" } th .actions { "Action" }
                            }
                        }
                        tbody {
                            @for r in &preview_pending {
                                @let scope = constraints_summary(&r.constraints);
                                @let is_stored = stored_names.contains(&r.secret_name);
                                tr {
                                    td data-label="Client" { b .client-name { (r.client_name) } }
                                    td data-label="Secret" {
                                        span {
                                            @if is_stored {
                                                (secret_chip_link(&r.secret_name))
                                            } @else {
                                                span .code-chip { (r.secret_name) }
                                                " " span .badge .badge-warn { "unstored" }
                                            }
                                        }
                                    }
                                    td data-label="Mechanism" { (mechanism_badge(&r.mechanism)) }
                                    td .scope-cell data-label="Scope" {
                                        @if scope.is_empty() { span .muted { "unscoped" } }
                                        @else { span .mono .muted { (scope) } }
                                    }
                                    td .numeric data-label="Age" {
                                        span {
                                            (age_label(r.created_at, now))
                                            span .sub { "exp " (relative_expiry(r.expires_at, now)) }
                                        }
                                    }
                                    td .actions data-label="" {
                                        a .btn .primary .small href={ "/ui/requests/" (r.id) } { "Review" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            div .operator-foot {
                (icons::user())
                span { "Signed in as " span .code-chip { (op.subject) } "." }
            }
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

fn requests_tabs(active: RequestsView, pending_count: i64) -> Markup {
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
                    @if view == RequestsView::Pending && pending_count > 0 {
                        span .tab-count { (pending_count) }
                    }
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
            let stored_names: std::collections::HashSet<String> = db::list_secrets(&state.db)
                .await?
                .into_iter()
                .map(|s| s.name)
                .collect();
            let pending_count = rows.len() as i64;
            let mut clients: Vec<String> = rows.iter().map(|r| r.client_name.clone()).collect();
            clients.sort();
            clients.dedup();
            Ok(html_page_at(
                "Pending requests",
                "/ui/requests",
                html! {
                    (page_head("Pending requests", html! {
                        "Access requests awaiting your approval or denial."
                    }))
                    (requests_tabs(view, pending_count))
                    @if rows.is_empty() { (empty_state("No pending requests.")) }
                    @else {
                        div data-filter-root {
                            @if rows.len() > 1 {
                                div .filter-bar role="search" aria-label="Filter pending requests" {
                                    div .search-wrap {
                                        (icons::search())
                                        input type="search" data-filter-query
                                            placeholder="Filter by client, secret, scope…"
                                            aria-label="Filter pending requests";
                                        span .kbd-hint aria-hidden="true" { "/" }
                                    }
                                    @if clients.len() > 1 {
                                        span .select-wrap .filter-select {
                                            select data-filter-select="client" aria-label="Filter by client" {
                                                option value="" { "All clients" }
                                                @for c in &clients { option value=(c) { (c) } }
                                            }
                                        }
                                    }
                                    span .select-wrap .filter-select {
                                        select data-filter-select="mechanism" aria-label="Filter by mechanism" {
                                            option value="" { "All mechanisms" }
                                            @for m in [Mechanism::Brokered, Mechanism::Autofill, Mechanism::CliRead, Mechanism::DirectRead] {
                                                option value=(m.as_str()) { (m.as_str()) }
                                            }
                                        }
                                    }
                                    div .filter-meta {
                                        span data-filter-count { (rows.len()) " total" }
                                        button .small type="button" data-filter-clear hidden { "Clear" }
                                    }
                                }
                            }
                            div .table-wrap .stack-wrap data-filter-table {
                                table .stack {
                                    thead {
                                        tr {
                                            th { "Client" } th { "Secret" } th { "Mechanism" }
                                            th { "Scope" } th .numeric { "Age" } th .actions { "Action" }
                                        }
                                    }
                                    tbody {
                                        @for r in &rows {
                                            @let scope = constraints_summary(&r.constraints);
                                            @let is_stored = stored_names.contains(&r.secret_name);
                                            @let search_hay = format!(
                                                "{} {} {} {} {}",
                                                r.client_name,
                                                r.secret_name,
                                                r.mechanism,
                                                scope,
                                                if is_stored { "stored" } else { "unstored" }
                                            );
                                            tr data-filter-item
                                                data-search=(search_hay)
                                                data-client=(r.client_name)
                                                data-mechanism=(r.mechanism) {
                                                td data-label="Client" { b .client-name { (r.client_name) } }
                                                td data-label="Secret" {
                                                    span {
                                                        @if is_stored {
                                                            (secret_chip_link(&r.secret_name))
                                                        } @else {
                                                            span .code-chip { (r.secret_name) }
                                                            " " span .badge .badge-warn { "unstored" }
                                                        }
                                                    }
                                                }
                                                td data-label="Mechanism" { (mechanism_badge(&r.mechanism)) }
                                                td .scope-cell data-label="Scope" {
                                                    @if scope.is_empty() { span .muted { "unscoped" } }
                                                    @else { span .mono .muted { (scope) } }
                                                }
                                                td .numeric data-label="Age" {
                                                    span {
                                                        (age_label(r.created_at, now))
                                                        span .sub { "exp " (relative_expiry(r.expires_at, now)) }
                                                    }
                                                }
                                                td .actions data-label="" {
                                                    a .btn .primary .small href={ "/ui/requests/" (r.id) } { "Review" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            div .empty data-filter-empty hidden {
                                span .empty-icon aria-hidden="true" { (icons::search()) }
                                p { "No pending requests match your filter." }
                            }
                        }
                    }
                },
            ))
        }
        RequestsView::Past(filter) => {
            let pending_count = db::count_pending(&state.db).await?;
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
            let mut clients: Vec<String> = rows.iter().map(|r| r.client_name.clone()).collect();
            clients.sort();
            clients.dedup();
            let has_auto_rows = rows
                .iter()
                .any(|r| r.resolved_by.as_deref() == Some("policy:auto"));
            Ok(html_page_at(
                title,
                "/ui/requests",
                html! {
                    (page_head(title, html! {
                        "Resolved and expired requests, newest first. Open any request to "
                        "inspect its constraints and retained context."
                    }))
                    (requests_tabs(view, pending_count))
                    @if rows.is_empty() {
                        @if page > 1 {
                            (empty_state("No more past requests on this page."))
                        } @else {
                            (empty_state(empty_msg))
                        }
                    } @else {
                        div data-filter-root {
                            div .filter-bar role="search" aria-label="Filter past requests" {
                                div .search-wrap {
                                    (icons::search())
                                    input type="search" data-filter-query
                                        placeholder="Filter by client, secret, actor…"
                                        aria-label="Filter past requests";
                                    span .kbd-hint aria-hidden="true" { "/" }
                                }
                                @if clients.len() > 1 {
                                    span .select-wrap .filter-select {
                                        select data-filter-select="client" aria-label="Filter by client" {
                                            option value="" { "All clients" }
                                            @for c in &clients { option value=(c) { (c) } }
                                        }
                                    }
                                }
                                span .select-wrap .filter-select {
                                    select data-filter-select="mechanism" aria-label="Filter by mechanism" {
                                        option value="" { "All mechanisms" }
                                        @for m in [Mechanism::Brokered, Mechanism::Autofill, Mechanism::CliRead, Mechanism::DirectRead] {
                                            option value=(m.as_str()) { (m.as_str()) }
                                        }
                                    }
                                }
                                @if has_auto_rows {
                                    label .filter-toggle {
                                        input type="checkbox" data-filter-toggle="hide-auto";
                                        span { "Hide auto-approved" }
                                    }
                                }
                                div .filter-meta {
                                    span data-filter-count { (rows.len()) " total" }
                                    button .small type="button" data-filter-clear hidden { "Clear" }
                                }
                            }
                            div .table-wrap .stack-wrap data-filter-table {
                                table .stack {
                                    thead {
                                        tr {
                                            th { "Client" } th { "Secret" } th { "Mechanism" }
                                            th { "Outcome" } th { "Resolved" }
                                            th .actions { "Action" }
                                        }
                                    }
                                    tbody {
                                        @for r in &rows {
                                            @let released = r.released_secret_name
                                                .as_deref()
                                                .unwrap_or(&r.secret_name);
                                            @let is_auto = r.resolved_by.as_deref() == Some("policy:auto");
                                            @let search_hay = format!(
                                                "{} {} {} {} {} {}",
                                                r.client_name,
                                                released,
                                                r.secret_name,
                                                r.mechanism,
                                                r.state,
                                                r.resolved_by.as_deref().unwrap_or("")
                                            );
                                            tr data-filter-item
                                                data-search=(search_hay)
                                                data-client=(r.client_name)
                                                data-mechanism=(r.mechanism)
                                                data-auto=[is_auto.then_some("1")] {
                                                td data-label="Client" { b .client-name { (r.client_name) } }
                                                td data-label="Secret" {
                                                    span {
                                                        (secret_chip_link(released))
                                                        @if released != r.secret_name {
                                                            span .sub {
                                                                "requested " span .mono { (r.secret_name) }
                                                            }
                                                        }
                                                    }
                                                }
                                                td data-label="Mechanism" { (mechanism_badge(&r.mechanism)) }
                                                td data-label="Outcome" {
                                                    span {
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
                                                }
                                                td data-label="Resolved" {
                                                    span {
                                                        span title=(r.resolved_at.format("%Y-%m-%d %H:%M:%S UTC")) {
                                                            (past_relative_label(r.resolved_at, now))
                                                        }
                                                        span .sub { (r.resolved_at.format("%Y-%m-%d %H:%M UTC")) }
                                                    }
                                                }
                                                td .actions data-label="" {
                                                    a .btn .small href={ "/ui/requests/" (r.id) } { "View" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            div .empty data-filter-empty hidden {
                                span .empty-icon aria-hidden="true" { (icons::search()) }
                                p { "No requests on this page match your filter." }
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
                    span .code-chip { (s.name) } " "
                    span .muted {
                        "(stored, version " (s.current_version)
                        ", max tier: "
                        (Tier::from_int(s.max_tier).map(|t| t.as_str()).unwrap_or("?"))
                        ")"
                    }
                }
                None => { span .code-chip { (released) } }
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
                    a .crumb href="/ui/requests?state=past" { "← Past requests" }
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
                            tr { th { "Resolved at" } td .numeric { (at.format("%Y-%m-%d %H:%M:%S UTC")) } }
                        } @else if label == "expired" {
                            tr { th { "Expired at" } td .numeric { (row.expires_at.format("%Y-%m-%d %H:%M:%S UTC")) } }
                        }
                        @if let Some(reason) = &row.deny_reason {
                            tr { th { "Deny reason" } td { (reason) } }
                        }
                    }
                }
                (grant_block(mechanism, &constraints, secret_line))
                (context_block(context.as_ref(), mechanism))
                div .foot-actions {
                    a .btn-link href=(new_policy_href(&row.client_name, &released, mechanism, &constraints)) {
                        (icons::plus())
                        "Create a policy for requests like this"
                    }
                    a .btn-link href="/ui/requests?state=past" { "← Back to past requests" }
                }
            },
        ));
    }
    if policy_cap_elapsed(row.policy_not_after, now) {
        return Ok(html_page_at(
            "Request no longer approvable",
            "/ui/requests",
            html! {
                div .page-head {
                    a .crumb href="/ui/requests" { "← Pending requests" }
                    h1 { "Request no longer approvable" }
                    p .lede { span .code-chip { (row.id) } }
                }
                div .callout .callout-danger {
                    span .callout-icon aria-hidden="true" { (icons::alert_circle()) }
                    div .callout-body {
                        p {
                            "The standing policy this request matched has "
                            b { "expired" }
                            ", so any grant issued now would already be past its cap. "
                            "This request can no longer be approved and must be re-submitted \
                             by the client."
                        }
                    }
                }
                p { a .btn-link href="/ui/requests" { "← Back to pending requests" } }
            },
        ));
    }
    let mechanism = parse_mechanism(&row.mechanism)?;
    let constraints = parse_constraints(row)?;
    let secret = db::get_secret_by_name(&state.db, &row.secret_name).await?;
    let deposit_origin = match &secret {
        Some(s) if !s.operator_vetted => db::client_deposit_origin(&state.db, &s.name).await?,
        _ => None,
    };
    let context = decrypt_context(state, row);

    let secret_line = match &secret {
        Some(s) => html! {
            span .code-chip { (s.name) } " "
            span .muted {
                "(stored, version " (s.current_version)
                ", max tier: "
                (Tier::from_int(s.max_tier).map(|t| t.as_str()).unwrap_or("?"))
                ")"
            }
            // Who put these bytes here matters to the decision: an unvetted
            // deposit was chosen by a client, not by an operator.
            @if !s.operator_vetted {
                " "
                span .caveat {
                    @match &deposit_origin {
                        Some((client, _)) => { "(deposited by " (client) ")" }
                        None => { "(deposited by a client)" }
                    }
                }
            }
        },
        None => html! {
            span .code-chip { (row.secret_name) } " "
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
    let unvetted_sub_names: Vec<String> = substitutes
        .iter()
        .filter(|s| !s.operator_vetted)
        .map(|s| s.name.clone())
        .collect();
    let sub_deposit_origins = db::client_deposit_origins(&state.db, &unvetted_sub_names).await?;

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
                a .crumb href="/ui/requests" { "← Pending requests" }
                h1 { "Access request from " span .client-name { (row.client_name) } }
                p .lede {
                    "Created " (age_label(row.created_at, now)) " ago · expires "
                    (relative_expiry(row.expires_at, now)) " "
                    span .muted { "(" (row.expires_at.format("%H:%M:%S UTC")) ")" }
                }
            }
            @if let Some(text) = notice {
                div .callout .callout-danger {
                    span .callout-icon aria-hidden="true" { (icons::alert_triangle()) }
                    div .callout-body {
                        p .caveat { (text) }
                    }
                }
            }
            @let (close_subs, same_tier_subs, other_subs) = {
                let mut close = Vec::new();
                let mut same_tier = Vec::new();
                let mut other = Vec::new();
                for s in &substitutes {
                    if is_close_secret_match(&row.secret_name, &s.name) {
                        close.push(s);
                    } else if s.max_tier == mechanism.tier().as_int() {
                        same_tier.push(s);
                    } else {
                        other.push(s);
                    }
                }
                (close, same_tier, other)
            };
            @let render_sub_opt = |s: &db::SecretRow| -> Markup {
                html! {
                    option value=(substitute_option_value(s)) {
                        (s.name)
                        " (version " (s.current_version)
                        ", max tier: "
                        (Tier::from_int(s.max_tier).map(|t| t.as_str()).unwrap_or("?"))
                        // Substituting is a human decision, so an unvetted
                        // deposit is a legitimate choice here — but the
                        // operator should know which client chose those bytes.
                        @if !s.operator_vetted {
                            @match sub_deposit_origins.get(&s.name) {
                                Some(client) => { ", deposited by " (client) }
                                None => { ", deposited by a client" }
                            }
                        }
                        ")"
                    }
                }
            };
            @let use_sub_groups = !close_subs.is_empty()
                || (!same_tier_subs.is_empty() && !other_subs.is_empty());
            @let ttl_presets: Vec<(&str, u64)> = [
                ("1m", 60u64),
                ("5m", 300),
                ("10m", 600),
                ("30m", 1800),
                ("1h", 3600),
            ]
            .into_iter()
            .filter(|(_, secs)| *secs < constraints.ttl_seconds)
            .collect();
            @let show_max_uses = !mechanism.is_releasing() && constraints.max_uses != Some(1);

            div .approval-grid {
                div .approval-main {
                    (grant_block(mechanism, &constraints, secret_line))
                    (context_block(context.as_ref(), mechanism))
                }
                aside .approval-side {
                    div .card {
                        div .card-head {
                            h2 { "Your decision" }
                            @if secret.is_none() {
                                button .danger .small type="submit" form="deny-form" {
                                    (icons::x_mark()) "Deny"
                                }
                            }
                        }
                        form method="post" action={ "/ui/requests/" (id) "/approve" } {
                            input type="hidden" name="csrf_token" value=(approve_token);
                            input type="hidden" name=(F_SECRET_PRESENT) value=(secret_present);
                            @if secret.is_none() {
                                fieldset data-unstored-fieldset {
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
                                            @if substitutes.len() > 6 {
                                                input .sub-filter type="search" data-select-filter
                                                    placeholder="Filter stored secrets…"
                                                    aria-label="Filter stored secrets";
                                            }
                                            span .select-wrap {
                                                select name=(F_SUBSTITUTE) {
                                                    option value="" selected {
                                                        "— none: enter the value below —"
                                                    }
                                                    @if use_sub_groups {
                                                        @if !close_subs.is_empty() {
                                                            optgroup label="Closest matches" {
                                                                @for s in &close_subs { (render_sub_opt(s)) }
                                                            }
                                                        }
                                                        @if !same_tier_subs.is_empty() {
                                                            optgroup label="Same tier" {
                                                                @for s in &same_tier_subs { (render_sub_opt(s)) }
                                                            }
                                                        }
                                                        @if !other_subs.is_empty() {
                                                            optgroup label="Other compatible secrets" {
                                                                @for s in &other_subs { (render_sub_opt(s)) }
                                                            }
                                                        }
                                                    } @else {
                                                        @for s in &substitutes { (render_sub_opt(s)) }
                                                    }
                                                }
                                            }
                                        }
                                        p .mode-pill .mode-pill-ok data-substitute-notice hidden {}
                                    }
                                    div data-manual-secret-block {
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
                                        details .more data-storage-options data-injection-form {
                                            summary { "Storage options" }
                                            p .muted {
                                                "Max tier when stored: " b { (default_tier.as_str()) }
                                                ", the tier you are approving. Widen it later from the "
                                                "secrets page if you mean to."
                                            }
                                            input type="hidden" name="store_max_tier" value=(default_tier.as_str());
                                            div .field-grid-2 {
                                                label {
                                                    "Injection kind"
                                                    span .select-wrap {
                                                        select name="injection_kind" {
                                                            option value="bearer" selected { "bearer (Authorization: Bearer …)" }
                                                            option value="header" { "header (named header)" }
                                                            option value="basic" { "basic-password (Authorization: Basic)" }
                                                        }
                                                    }
                                                }
                                                label data-injection-header-wrap {
                                                    span data-injection-header-label { "Header name / basic-auth username" }
                                                    span .sub data-injection-header-sub { "Only for header and basic-password." }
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
                            }
                            details .more {
                                summary { "Narrow the grant" }
                                p .muted {
                                    @if show_max_uses {
                                        "Either value can only shrink what was requested."
                                    } @else {
                                        "You can shorten the requested TTL."
                                    }
                                }
                                @if !ttl_presets.is_empty() {
                                    div .ttl-presets role="group" aria-label="Quick TTL presets" {
                                        @for (lbl, secs) in &ttl_presets {
                                            button .preset-btn type="button" data-ttl-preset=(secs) { (lbl) }
                                        }
                                        button .preset-btn .is-active type="button" data-ttl-preset="" {
                                            "Full (" (duration_label(constraints.ttl_seconds)) ")"
                                        }
                                    }
                                }
                                div .field-grid {
                                    label {
                                        "TTL seconds (≤ " (constraints.ttl_seconds) ")"
                                        input type="number" name="ttl_seconds" min="1" inputmode="numeric"
                                            max=(constraints.ttl_seconds) placeholder=(constraints.ttl_seconds);
                                    }
                                    @if show_max_uses {
                                        label {
                                            "Max uses"
                                            input type="number" name="max_uses" min="1" inputmode="numeric"
                                                max=[constraints.max_uses]
                                                placeholder=(constraints.max_uses
                                                    .map(|n| n.to_string())
                                                    .unwrap_or_else(|| "unlimited".to_owned()));
                                        }
                                    }
                                }
                            }
                            div .actions-bar {
                                button .approve type="submit" { (icons::check()) "Approve" }
                                // Submits the deny form below: forms cannot nest, and
                                // this keeps both decisions on one row.
                                button .danger type="submit" form="deny-form" { (icons::x_mark()) "Deny" }
                                a .btn-link href="/ui/requests" { "Decide later" }
                            }
                        }
                        form #deny-form method="post" action={ "/ui/requests/" (id) "/deny" } {
                            input type="hidden" name="csrf_token" value=(deny_token);
                        }
                    }
                    // A GET to a pre-filled form: it decides nothing about this
                    // request, which stays pending until approved or denied above.
                    div .foot-actions {
                        a .btn-link href=(new_policy_href(&row.client_name, &row.secret_name, mechanism, &constraints)) {
                            (icons::plus())
                            "Create a policy for requests like this"
                        }
                    }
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
    let mut clients: Vec<String> = grants.iter().map(|g| g.client_name.clone()).collect();
    clients.sort();
    clients.dedup();
    Ok(html_page_at(
        "Active grants",
        "/ui/grants",
        html! {
            (page_head("Active grants", html! {
                "Revoking a grant cuts the client off immediately."
            }))
            @if grants.is_empty() { (empty_state("No active grants.")) }
            @else {
                div data-filter-root {
                    @if grants.len() > 1 {
                        div .filter-bar role="search" aria-label="Filter active grants" {
                            div .search-wrap {
                                (icons::search())
                                input type="search" data-filter-query
                                    placeholder="Filter by client, secret, origin…"
                                    aria-label="Filter active grants";
                                span .kbd-hint aria-hidden="true" { "/" }
                            }
                            @if clients.len() > 1 {
                                span .select-wrap .filter-select {
                                    select data-filter-select="client" aria-label="Filter by client" {
                                        option value="" { "All clients" }
                                        @for c in &clients { option value=(c) { (c) } }
                                    }
                                }
                            }
                            div .filter-meta {
                                span data-filter-count { (grants.len()) " total" }
                                button .small type="button" data-filter-clear hidden { "Clear" }
                            }
                        }
                    }
                    div .table-wrap .stack-wrap data-filter-table {
                        table .stack {
                            thead {
                                tr {
                                    th { "Client" } th { "Secret" } th { "Mechanism" }
                                    th { "Scope" } th { "Expires" } th .numeric { "Uses" }
                                    th .actions { "Action" }
                                }
                            }
                            tbody {
                                @for g in &grants {
                                    @let scope = constraints_summary(&g.constraints);
                                    @let search_hay = format!(
                                        "{} {} {} {}",
                                        g.client_name, g.secret_name, g.mechanism, scope
                                    );
                                    tr data-filter-item
                                        data-search=(search_hay)
                                        data-client=(g.client_name) {
                                        td data-label="Client" { b .client-name { (g.client_name) } }
                                        td data-label="Secret" { (secret_chip_link(&g.secret_name)) }
                                        td data-label="Mechanism" { (mechanism_badge(&g.mechanism)) }
                                        td .scope-cell data-label="Scope" {
                                            @if scope.is_empty() {
                                                span .muted { "—" }
                                            } @else {
                                                span .muted .mono { (scope) }
                                            }
                                        }
                                        td data-label="Expires" { (relative_expiry(g.not_after, db_now)) }
                                        td .numeric data-label="Uses" {
                                            span {
                                                (g.use_count)
                                                @if let Some(m) = g.max_uses { " / " (m) }
                                                @else { span .muted { " / unlimited" } }
                                            }
                                        }
                                        td .actions data-label="" {
                                            div .row-actions {
                                                a .btn .small href={ "/ui/requests/" (g.request_id) } { "Request" }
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
                    div .empty data-filter-empty hidden {
                        span .empty-icon aria-hidden="true" { (icons::search()) }
                        p { "No active grants match your filter." }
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
    /// `?new=1` opens the "New policy" panel without showing the "Pre-filled
    /// from a request" banner.
    #[serde(default)]
    new: Option<String>,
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
        span .select-wrap {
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
    let secret_rows = db::list_secrets(&state.db).await?;
    let unvetted_names: Vec<String> = secret_rows
        .iter()
        .filter(|s| !s.operator_vetted)
        .map(|s| s.name.clone())
        .collect();
    let deposit_origins = db::client_deposit_origins(&state.db, &unvetted_names).await?;
    let secrets = secret_rows
        .into_iter()
        .map(|s| {
            let label = if s.operator_vetted {
                s.name.clone()
            } else if let Some(client) = deposit_origins.get(&s.name) {
                format!("{} (deposited by {client})", s.name)
            } else {
                format!("{} (deposited by a client)", s.name)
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
        form method="post" action=(action) data-policy-form {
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
                    span .select-wrap {
                        select name="mechanism" {
                            @for m in [Mechanism::Brokered, Mechanism::Autofill, Mechanism::CliRead, Mechanism::DirectRead] {
                                option value=(m.as_str()) selected[v.mechanism == Some(m)] { (m.as_str()) }
                            }
                        }
                    }
                }
                label {
                    "Outcome"
                    span .select-wrap {
                        select name="outcome" {
                            @for o in POLICY_OUTCOMES {
                                option value=(o) selected[v.outcome.as_deref() == Some(o)] { (o) }
                            }
                        }
                    }
                }
            }
            // Visible, not under "More conditions": the handler refuses a
            // brokered auto-approve or notify-only rule without one.
            label data-policy-origins-wrap {
                "Origins "
                span .muted { "(host[:port], one per line) " }
                span .badge .badge-warn data-origins-required-badge hidden { "Required" }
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
                label data-policy-http-scope {
                    "Methods " span .muted { "(comma/space separated, blank = unconstrained)" }
                    input type="text" name="methods" value=(v.methods)
                        autocapitalize="characters" autocorrect="off" spellcheck="false";
                }
                label data-policy-http-scope {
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
            div .rule-preview data-policy-preview aria-live="polite" {}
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
    let mut policies = db::list_policies(&state.db).await?;
    // Order by evaluation salience: deny rules first, then specific clients
    // before wildcards, then named secrets/tags, then highest priority first.
    policies.sort_by(|a, b| {
        let a_deny = u8::from(a.outcome != "deny");
        let b_deny = u8::from(b.outcome != "deny");
        (
            a_deny,
            a.client_name.is_none(),
            a.client_name.as_deref().unwrap_or(""),
            a.secret_name.is_none() && a.secret_tag.is_none(),
            a.secret_name.as_deref().unwrap_or(""),
            a.secret_tag.as_deref().unwrap_or(""),
            std::cmp::Reverse(a.priority),
        )
            .cmp(&(
                b_deny,
                b.client_name.is_none(),
                b.client_name.as_deref().unwrap_or(""),
                b.secret_name.is_none() && b.secret_tag.is_none(),
                b.secret_name.as_deref().unwrap_or(""),
                b.secret_tag.as_deref().unwrap_or(""),
                std::cmp::Reverse(b.priority),
            ))
    });
    let secret_names_by_id: std::collections::HashMap<Uuid, String> = db::list_secrets(&state.db)
        .await?
        .into_iter()
        .map(|s| (s.id, s.name))
        .collect();
    let mut secrets_by_tag: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    for (secret_id, tag) in db::list_tag_assignments(&state.db).await? {
        if let Some(name) = secret_names_by_id.get(&secret_id) {
            secrets_by_tag.entry(tag).or_default().push(name.clone());
        }
    }
    let mut clients: Vec<String> = policies
        .iter()
        .filter_map(|p| p.client_name.clone())
        .collect();
    clients.sort();
    clients.dedup();
    let has_any_client_rule = policies.iter().any(|p| p.client_name.is_none());

    let pickers = policy_pickers(&state).await?;
    let prefilled = !prefill.is_empty();
    let open_new = non_empty(&prefill.new).is_some();
    let panel_open = policies.is_empty() || prefilled || open_new;
    let values = PolicyFormValues::from_prefill(&prefill);
    let create_token = csrf::issue_token(&state.keyset, R_POLICY_CREATE, "", &op.subject, "", now);
    Ok(html_page_at(
        "Policies",
        "/ui/policies",
        html! {
            div .page-head .page-head-row {
                div .page-head-text {
                    h1 { "Standing policies" }
                    p .lede { "Rules applied to a request before it reaches you." }
                }
                div .page-head-actions {
                    button .primary type="button"
                        data-open-panel="new-policy"
                        aria-controls="new-policy"
                        aria-expanded=(if panel_open { "true" } else { "false" }) {
                        (icons::plus()) "New policy"
                    }
                }
            }
            details #new-policy .panel open[panel_open] {
                summary { "New policy" }
                @if prefilled {
                    p .muted {
                        "Pre-filled from a request. Review every field, and pick an "
                        "outcome, before creating the rule."
                    }
                }
                (policy_form("/ui/policies", &create_token, "Create policy", &values, &pickers, None))
            }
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
                div data-filter-root {
                    div .filter-bar role="search" aria-label="Filter policies" {
                        div .search-wrap {
                            (icons::search())
                            input type="search" data-filter-query
                                placeholder="Filter by client, secret, tag, origin…"
                                aria-label="Filter policies";
                            span .kbd-hint aria-hidden="true" { "/" }
                        }
                        @if !clients.is_empty() || has_any_client_rule {
                            span .select-wrap .filter-select {
                                select data-filter-select="client" aria-label="Filter by client" {
                                    option value="" { "All clients" }
                                    @for c in &clients { option value=(c) { (c) } }
                                    @if has_any_client_rule {
                                        option value="any" { "any (wildcard)" }
                                    }
                                }
                            }
                        }
                        span .select-wrap .filter-select {
                            select data-filter-select="mechanism" aria-label="Filter by mechanism" {
                                option value="" { "All mechanisms" }
                                @for m in [Mechanism::Brokered, Mechanism::Autofill, Mechanism::CliRead, Mechanism::DirectRead] {
                                    option value=(m.as_str()) { (m.as_str()) }
                                }
                            }
                        }
                        div .filter-pills role="group" aria-label="Filter by outcome" {
                            @for o in ["deny", "auto-approve", "notify-only", "require-approval"] {
                                button .filter-pill type="button"
                                    data-filter-pill="outcome"
                                    data-filter-value=(o)
                                    aria-pressed="false" {
                                    (o)
                                }
                            }
                        }
                        div .filter-meta {
                            span data-filter-count { (policies.len()) " total" }
                            button .small type="button" data-filter-clear hidden { "Clear" }
                        }
                    }
                    div .table-wrap .stack-wrap data-filter-table {
                        table .stack {
                            thead {
                                tr {
                                    th { "Client" } th { "Secret" } th { "Mechanism" } th { "Outcome" }
                                    th { "Conditions" } th .actions { "Action" }
                                }
                            }
                            tbody {
                                @for p in &policies {
                                    @let conditions = policy_conditions(p);
                                    @let cond_text = conditions.join(" · ");
                                    @let tag_matches = p.secret_tag.as_deref()
                                        .and_then(|t| secrets_by_tag.get(t));
                                    @let tag_search = tag_matches
                                        .map(|v| v.join(" "))
                                        .unwrap_or_default();
                                    @let search_hay = format!(
                                        "{} {} {} {} {} {} {} {}",
                                        p.client_name.as_deref().unwrap_or("any"),
                                        p.secret_name.as_deref().unwrap_or(""),
                                        p.secret_tag.as_deref().map(|t| format!("tag:{t}")).unwrap_or_default(),
                                        tag_search,
                                        p.mechanism,
                                        p.outcome,
                                        cond_text,
                                        p.created_by,
                                    );
                                    tr data-filter-item
                                        data-search=(search_hay)
                                        data-client=(p.client_name.as_deref().unwrap_or("any"))
                                        data-mechanism=(p.mechanism)
                                        data-outcome=(p.outcome) {
                                        td data-label="Client" {
                                            @match &p.client_name {
                                                Some(c) => { b .client-name { (c) } }
                                                None => { span .muted { "any" } }
                                            }
                                        }
                                        td data-label="Secret" {
                                            @if let Some(s) = &p.secret_name {
                                                (secret_chip_link(s))
                                            } @else if let Some(t) = &p.secret_tag {
                                                @let tag_href = {
                                                    let mut q = url::form_urlencoded::Serializer::new(String::new());
                                                    q.append_pair("tag", t);
                                                    format!("/ui/secrets?{}", q.finish())
                                                };
                                                span {
                                                    a .code-chip .chip-link href=(tag_href) title="View tagged secrets" {
                                                        "tag:" (t)
                                                    }
                                                    @if let Some(matched) = tag_matches {
                                                        span .sub {
                                                            (matched.len())
                                                            @if matched.len() == 1 { " secret" } @else { " secrets" }
                                                        }
                                                    }
                                                }
                                            } @else {
                                                span .muted { "any" }
                                            }
                                        }
                                        td data-label="Mechanism" { (mechanism_badge(&p.mechanism)) }
                                        td data-label="Outcome" { (policy_outcome_badge(&p.outcome)) }
                                        td .conditions-cell data-label="Conditions" {
                                            span .muted {
                                                @if !cond_text.is_empty() { (cond_text) }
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
                                                        button .danger .quiet .small type="submit" data-confirm-click="Confirm?" { "Delete" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    div .empty data-filter-empty hidden {
                        span .empty-icon aria-hidden="true" { (icons::search()) }
                        p { "No policies match your filter." }
                    }
                }
            }
        },
    ))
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
            div .page-head {
                a .crumb href="/ui/policies" { "← Standing policies" }
                h1 { "Edit policy" }
                p .lede {
                    "Created by " (policy.created_by) " "
                    (relative_time(policy.created_at, now)) ". "
                    "Saving replaces the rule for new requests; grants already issued "
                    "under it keep the limits they were issued with."
                }
            }
            div .card {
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

#[derive(Deserialize, Default)]
struct SecretsQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    tag: Option<String>,
    /// `?new=1` opens the "Add or rotate a secret" panel immediately.
    #[serde(default)]
    new: Option<String>,
}

async fn secrets_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SecretsQuery>,
) -> UiResult<Html<String>> {
    let op = operator(&state, &headers).await?;
    let now = Utc::now();
    let secrets = db::list_secrets(&state.db).await?;
    let mut tags_by_secret: std::collections::HashMap<Uuid, Vec<String>> =
        std::collections::HashMap::new();
    let mut all_tags: Vec<String> = Vec::new();
    for (secret_id, tag) in db::list_tag_assignments(&state.db).await? {
        all_tags.push(tag.clone());
        tags_by_secret.entry(secret_id).or_default().push(tag);
    }
    all_tags.sort();
    all_tags.dedup();
    let has_config_secrets = secrets.iter().any(|s| s.managed_by_config);
    let ui_secrets_attr = secrets
        .iter()
        .filter(|s| !s.managed_by_config)
        .map(|s| format!("{}:{}", s.current_version, s.name))
        .collect::<Vec<_>>()
        .join("\n");
    let config_secrets_attr = secrets
        .iter()
        .filter(|s| s.managed_by_config)
        .map(|s| s.name.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let panel_open = secrets.is_empty() || non_empty(&query.new).is_some();
    let initial_q = non_empty(&query.q).unwrap_or("");
    let initial_tag = non_empty(&query.tag).unwrap_or("");
    let token = csrf::issue_token(&state.keyset, R_SECRET_SAVE, "", &op.subject, "", now);
    Ok(html_page_at(
        "Secrets",
        "/ui/secrets",
        html! {
            div .page-head .page-head-row {
                div .page-head-text {
                    h1 { "Stored secrets" }
                    p .lede {
                        "Each secret is capped at the broadest tier it can ever be released through."
                    }
                }
                div .page-head-actions {
                    button .primary type="button"
                        data-open-panel="add-secret"
                        aria-controls="add-secret"
                        aria-expanded=(if panel_open { "true" } else { "false" }) {
                        (icons::plus()) "Add secret"
                    }
                }
            }
            details #add-secret .panel open[panel_open] {
                summary { "Add or rotate a secret" }
                p .muted {
                    "If the name matches an existing secret, the value is rotated in as a "
                    "new version. Otherwise a new secret is created."
                }
                form method="post" action="/ui/secrets"
                    data-secret-save-form
                    data-injection-form
                    data-ui-secrets=(ui_secrets_attr)
                    data-config-secrets=(config_secrets_attr) {
                    input type="hidden" name="csrf_token" value=(token);
                    div .field-grid-2 {
                        label {
                            "Name"
                            // Suggestions, not a picker: a new name is just as
                            // valid as an existing one (which rotates it).
                            // Config-managed secrets cannot be rotated from the UI.
                            input type="text" name="name" required list="secret-names"
                                autocapitalize="off" autocorrect="off" spellcheck="false";
                            datalist #secret-names {
                                @for s in secrets.iter().filter(|s| !s.managed_by_config) {
                                    option value=(s.name) {}
                                }
                            }
                        }
                        label {
                            "Value"
                            input type="password" name="secret_value" autocomplete="off" required
                                autocapitalize="off" autocorrect="off" spellcheck="false";
                        }
                    }
                    div .mode-pill data-secret-mode-status hidden {}
                    details .more data-new-secret-settings {
                        summary { "Settings for a new secret" }
                        p .muted { "Ignored when rotating an existing secret: use its Edit page to change those." }
                        div .field-grid-2 {
                            label .span-2 {
                                "Description"
                                input type="text" name="description";
                            }
                            label {
                                "Max tier"
                                span .select-wrap {
                                    select name="max_tier" {
                                        @for t in [Tier::Brokered, Tier::TrustedClient, Tier::CooperatingClient, Tier::Direct] {
                                            option value=(t.as_str()) selected[t == Tier::Brokered] { (t.as_str()) }
                                        }
                                    }
                                }
                            }
                            label {
                                "Injection kind"
                                span .select-wrap {
                                    select name="injection_kind" {
                                        option value="bearer" selected { "bearer" }
                                        option value="header" { "header" }
                                        option value="basic" { "basic-password" }
                                        option value="aws-sigv4" { "aws-sigv4" }
                                    }
                                }
                            }
                            label data-injection-header-wrap {
                                span data-injection-header-label { "Header name / basic-auth username / SigV4 access key id" }
                                span .sub data-injection-header-sub { "Only for header, basic-password and aws-sigv4." }
                                input type="text" name="injection_header"
                                    autocapitalize="off" autocorrect="off" spellcheck="false";
                            }
                            label data-injection-scope-wrap {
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
            @if secrets.is_empty() { (empty_state("No stored secrets.")) }
            @else {
                div data-filter-root {
                    div .filter-bar role="search" aria-label="Filter stored secrets" {
                        div .search-wrap {
                            (icons::search())
                            input type="search" data-filter-query
                                value=(initial_q)
                                placeholder="Filter by name, description, tag…"
                                aria-label="Filter stored secrets";
                            span .kbd-hint aria-hidden="true" { "/" }
                        }
                        span .select-wrap .filter-select {
                            select data-filter-select="tier" aria-label="Filter by max tier" {
                                option value="" { "All tiers" }
                                @for t in [Tier::Brokered, Tier::TrustedClient, Tier::CooperatingClient, Tier::Direct] {
                                    option value=(t.as_str()) { (t.as_str()) }
                                }
                            }
                        }
                        @if !all_tags.is_empty() {
                            span .select-wrap .filter-select {
                                select data-filter-select="tag" aria-label="Filter by tag" {
                                    option value="" { "All tags" }
                                    @for t in &all_tags {
                                        option value=(t) selected[initial_tag == t] { "tag:" (t) }
                                    }
                                }
                            }
                        }
                        @if has_config_secrets {
                            span .select-wrap .filter-select {
                                select data-filter-select="source" aria-label="Filter by source" {
                                    option value="" { "All sources" }
                                    option value="ui" { "UI-managed" }
                                    option value="config" { "Config-managed" }
                                }
                            }
                        }
                        div .filter-meta {
                            span data-filter-count { (secrets.len()) " total" }
                            button .small type="button" data-filter-clear hidden { "Clear" }
                        }
                    }
                    div .table-wrap .stack-wrap data-filter-table {
                        table .stack {
                            thead {
                                tr {
                                    th { "Name" } th { "Max tier" } th { "Injection" }
                                    th { "Status" } th .actions { "Action" }
                                }
                            }
                            tbody {
                                @for s in &secrets {
                                    @let tier_str = Tier::from_int(s.max_tier)
                                        .map(|t| t.as_str())
                                        .unwrap_or("");
                                    @let row_tags = tags_by_secret
                                        .get(&s.id)
                                        .map(Vec::as_slice)
                                        .unwrap_or(&[]);
                                    @let tags_attr = row_tags.join(" ");
                                    @let tag_search = row_tags
                                        .iter()
                                        .map(|t| format!("tag:{t} {t}"))
                                        .collect::<Vec<_>>()
                                        .join(" ");
                                    @let search_hay = format!(
                                        "{} {} {} {} {} {} {}",
                                        s.name,
                                        s.description,
                                        tier_str,
                                        s.injection_kind,
                                        s.injection_header.as_deref().unwrap_or(""),
                                        s.injection_username.as_deref().unwrap_or(""),
                                        tag_search,
                                    );
                                    tr data-filter-item
                                        data-search=(search_hay)
                                        data-tier=(tier_str)
                                        data-tag=(tags_attr)
                                        data-source=(if s.managed_by_config { "config" } else { "ui" }) {
                                        td data-label="Name" {
                                            span {
                                                span .code-chip { (s.name) }
                                                " " span .muted .numeric title="Version" { "v" (s.current_version) }
                                                @if !s.description.is_empty() {
                                                    span .sub { (s.description) }
                                                }
                                                @if !row_tags.is_empty() {
                                                    span .tag-list {
                                                        @for t in row_tags {
                                                            @let tag_href = {
                                                                let mut q = url::form_urlencoded::Serializer::new(String::new());
                                                                q.append_pair("tag", t);
                                                                format!("/ui/secrets?{}", q.finish())
                                                            };
                                                            a .tag-chip data-tag-chip=(t) href=(tag_href) { "tag:" (t) }
                                                        }
                                                    }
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
                                                // and for 'aws-sigv4' it holds the access key ID.
                                                @if let Some(h) = &s.injection_header { " (" (h) ")" }
                                                @if let Some(u) = &s.injection_username {
                                                    @if s.injection_kind == "aws-sigv4" {
                                                        " (key: " (u) ")"
                                                    } @else {
                                                        " (user: " (u) ")"
                                                    }
                                                }
                                            }
                                        }
                                        td data-label="Status" {
                                            span .badges {
                                                @if !s.enabled { span .badge .badge-danger { "disabled" } }
                                                @if s.enabled { span .badge .badge-ok { "ready" } }
                                            }
                                        }
                                        td .actions data-label="" {
                                            div .row-actions {
                                                // Goes to a confirmation page, never
                                                // straight to the delete: this is the
                                                // one action that destroys credential
                                                // bytes.
                                                @if s.managed_by_config {
                                                    span .badge .muted title="Provisioned from config; edit it there" { "config" }
                                                } @else {
                                                    a .btn .small href={ "/ui/secrets/" (s.id) "/edit#rotate" } {
                                                        (icons::rotate()) "Rotate"
                                                    }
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
                    div .empty data-filter-empty hidden {
                        span .empty-icon aria-hidden="true" { (icons::search()) }
                        p { "No secrets match your filter." }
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
            div .page-head {
                a .crumb href="/ui/secrets" { "← Stored secrets" }
                h1 { "Delete a stored secret" }
                p .lede {
                    "This removes the credential itself — every stored version of it — from "
                    "the live database, and cannot be undone here. It is "
                    b { "not erasure" }
                    ": database backups taken before now still contain the ciphertext, and "
                    "the KEK that unwraps it still exists, so a restore can bring this "
                    "credential back. Only rotating the credential at the provider makes "
                    "those copies worthless — do that first if that is what you are after."
                }
            }
            div .card {
                h2 { span .code-chip { (secret.name) } }
                table .kv {
                    tr {
                        th { "Versions stored" }
                        td .numeric { (secret.current_version) " (all of them go)" }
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
                            span .code-chip { (secret.injection_kind) }
                            @if let Some(h) = &secret.injection_header {
                                " into header " span .code-chip { (h) }
                            }
                            @if let Some(u) = &secret.injection_username {
                                " as user " span .code-chip { (u) }
                            }
                        }
                    }
                    @if !secret.description.is_empty() {
                        tr { th { "Description" } td { (secret.description) } }
                    }
                    @if !tags.is_empty() {
                        tr {
                            th { "Tags" }
                            td { @for t in &tags { span .code-chip { (t) } " " } }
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
                        span .callout-icon aria-hidden="true" { (icons::alert_circle()) }
                        div .callout-body {
                            p {
                                "These live grants will be " b { "revoked" }
                                " — a grant whose secret is gone cannot release anything, "
                                "and the client will be told so on its next call:"
                            }
                            ul .bullet-list {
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
                }
                @if !pending.is_empty() {
                    div .callout .callout-attention {
                        span .callout-icon aria-hidden="true" { (icons::alert_triangle()) }
                        div .callout-body {
                            p {
                                (pending.len())
                                @if pending.len() == 1 { " pending request asks" } @else { " pending requests ask" }
                                " for this secret. They stay pending: approving one after the "
                                "deletion means typing a value in yourself or releasing a "
                                "different stored secret instead."
                            }
                        }
                    }
                }
                @if !selecting.is_empty() {
                    div .callout .callout-attention {
                        span .callout-icon aria-hidden="true" { (icons::alert_triangle()) }
                        div .callout-body {
                            p {
                                "These standing policies select this secret and are "
                                b { "kept" } " — a by-name row would apply again to anything "
                                "later created under the same name. Delete them separately on "
                                a href="/ui/policies" { "the policies page" } " if they are no "
                                "longer wanted:"
                            }
                            ul .bullet-list {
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
                        button .danger-solid type="submit" {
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
    let db_now = db::db_now(&state.db).await?;
    let secret = editable_secret(&state, id).await?;
    let tags = db::get_tags_for_secret(&state.db, id).await?;
    let existing_tags = db::list_secret_tags(&state.db).await?;
    let all_policies = db::list_policies(&state.db).await?;
    let selecting = policies_selecting_secret(&all_policies, &secret.name, &tags);
    let active_grants: Vec<db::GrantRow> =
        db::ui_ext::list_active_grants(&state.db, state.config.limits.replay_window_seconds)
            .await?
            .into_iter()
            .filter(|g| g.secret_name == secret.name && !g.passthrough_ephemeral)
            .collect();
    let deposit_origin = if !secret.operator_vetted {
        db::client_deposit_origin(&state.db, &secret.name).await?
    } else {
        None
    };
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
    let delete_token = csrf::issue_token(
        &state.keyset,
        R_SECRET_DELETE,
        &id_str,
        &op.subject,
        "",
        now,
    );
    Ok(html_page_at(
        "Edit secret",
        "/ui/secrets",
        html! {
            div .page-head .page-head-row {
                div .page-head-text {
                    a .crumb href="/ui/secrets" { "← Stored secrets" }
                    h1 { "Edit secret" }
                    p .lede {
                        span .code-chip { (secret.name) } " · v" (secret.current_version)
                        @if !secret.operator_vetted {
                            " · "
                            @match &deposit_origin {
                                Some((client, _)) => { "deposited by " span .mono { (client) } }
                                None => { "deposited by a client" }
                            }
                        }
                    }
                }
                div .page-head-actions .mobile-only {
                    a .btn .small href="#rotate" { (icons::rotate()) "Rotate value" }
                }
            }
            div .edit-grid {
                div .edit-main {
                    div .card {
                        h2 { "Settings" }
                        p .muted {
                            "Applies immediately, including to active grants. "
                            "The name cannot be changed because grants, requests, and policies reference it."
                        }
                        form method="post" action={ "/ui/secrets/" (id) } data-injection-form {
                            input type="hidden" name="csrf_token" value=(settings_token);
                            div .field-grid-2 {
                                label .span-2 {
                                    "Description"
                                    input type="text" name="description" value=(secret.description);
                                }
                                label {
                                    "Max tier"
                                    span .select-wrap {
                                        select name="max_tier" {
                                            @for t in [Tier::Brokered, Tier::TrustedClient, Tier::CooperatingClient, Tier::Direct] {
                                                option value=(t.as_str()) selected[current_tier == Some(t)] { (t.as_str()) }
                                            }
                                        }
                                    }
                                }
                                label {
                                    "Injection kind"
                                    span .select-wrap {
                                        select name="injection_kind" {
                                            @for (value, label) in [("bearer", "bearer"), ("header", "header"), ("basic", "basic-password"), ("aws-sigv4", "aws-sigv4")] {
                                                option value=(value) selected[kind == value] { (label) }
                                            }
                                        }
                                    }
                                }
                                label data-injection-header-wrap {
                                    span data-injection-header-label { "Header name / basic-auth username / SigV4 access key id" }
                                    span .sub data-injection-header-sub { "Only for header, basic-password and aws-sigv4." }
                                    input type="text" name="injection_header" value=(header_field)
                                        autocapitalize="off" autocorrect="off" spellcheck="false";
                                }
                                label data-injection-scope-wrap {
                                    "SigV4 scope"
                                    span .sub { "Only for aws-sigv4: region/s3." }
                                    input type="text" name="injection_scope" value=(scope_field) placeholder="us-east-1/s3"
                                        autocapitalize="off" autocorrect="off" spellcheck="false";
                                }
                                label .span-2 {
                                    "Tags " span .muted { "(comma/space separated)" }
                                    input type="text" name="tags" value=(tags.join(", "))
                                        list="existing-tags"
                                        autocapitalize="off" autocorrect="off" spellcheck="false";
                                    @if !existing_tags.is_empty() {
                                        datalist #existing-tags {
                                            @for t in &existing_tags { option value=(t) {} }
                                        }
                                    }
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
                }
                aside .edit-side {
                    div #rotate .card {
                        h2 { "Rotate value" }
                        p .muted {
                            "Stores v" (secret.current_version + 1) " without changing settings. "
                            "Active grants release the new version on their next use."
                        }
                        form method="post" action={ "/ui/secrets/" (id) "/rotate" } {
                            input type="hidden" name="csrf_token" value=(rotate_token);
                            label {
                                "New value"
                                input type="password" name="secret_value" autocomplete="off" required
                                    autocapitalize="off" autocorrect="off" spellcheck="false";
                            }
                            div .actions-bar {
                                button .primary type="submit" { (icons::rotate()) "Rotate" }
                            }
                        }
                    }
                    div .card {
                        h2 { "In use by" }
                        p .muted {
                            b { (active_grants.len()) }
                            @if active_grants.len() == 1 { " active grant" } @else { " active grants" }
                            " · "
                            b { (selecting.len()) }
                            @if selecting.len() == 1 { " matching policy" } @else { " matching policies" }
                        }
                        @if !active_grants.is_empty() {
                            ul .bullet-list {
                                @for g in &active_grants {
                                    li {
                                        span .mono { (g.client_name) } " · "
                                        (mechanism_badge(&g.mechanism)) " · expires "
                                        (relative_expiry(g.not_after, db_now))
                                    }
                                }
                            }
                        }
                        @if !selecting.is_empty() {
                            ul .bullet-list {
                                @for p in &selecting {
                                    li {
                                        (policy_outcome_badge(&p.outcome)) " "
                                        span .mono {
                                            @match &p.client_name {
                                                Some(c) => { (c) }
                                                None => { "any" }
                                            }
                                        }
                                        " (" (p.mechanism) ")"
                                        @match (&p.secret_name, &p.secret_tag) {
                                            (Some(_), _) => { " · by name" }
                                            (None, Some(tag)) => { " · tag:" (tag) }
                                            (None, None) => { " · wildcard" }
                                        }
                                        @if !p.managed_by_config {
                                            " "
                                            a href={ "/ui/policies/" (p.id) "/edit" } { "edit" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    div .card .danger-zone {
                        h2 { "Delete secret" }
                        p .muted {
                            "Removes all stored versions and revokes live grants. "
                            "Opens a confirmation screen first."
                        }
                        form method="post" action={ "/ui/secrets/" (id) "/delete" } {
                            input type="hidden" name="csrf_token" value=(delete_token);
                            button .danger type="submit" { "Delete " (secret.name) "…" }
                        }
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

    #[test]
    fn close_secret_match_surfaces_typos_without_stopword_noise() {
        assert!(is_close_secret_match(
            "cloudflare-api-key",
            "cloudflare-dns-token"
        ));
        assert!(is_close_secret_match(
            "cloudflare-api-key",
            "cloudflare-tunnel-api"
        ));
        // Generic words like `api`, `key`, `ssh` should not pull unrelated secrets
        // into the "Closest matches" optgroup.
        assert!(!is_close_secret_match(
            "cloudflare-api-key",
            "anthropic-api-key"
        ));
        assert!(!is_close_secret_match(
            "cloudflare-api-key",
            "aachen-ssh-key"
        ));
        assert!(is_close_secret_match("grotten-key", "grotten-ssh-key"));
    }

    #[test]
    fn constraints_summary_formats_http_scope() {
        let raw = serde_json::json!({
            "origins": [{"scheme": "https", "host": "api.cloudflare.com", "port": null}],
            "methods": ["GET", "POST"],
            "path_prefixes": ["/client/v4/zones", "/client/v4/accounts"],
            "ttl_seconds": 600,
            "max_uses": 5
        });
        assert_eq!(
            constraints_summary(&raw),
            "GET, POST · api.cloudflare.com · /client/v4/zones (+1)"
        );
        let empty = serde_json::json!({
            "origins": [],
            "methods": [],
            "path_prefixes": [],
            "ttl_seconds": 300,
            "max_uses": 1
        });
        assert_eq!(constraints_summary(&empty), "");
    }

    #[tokio::test]
    async fn app_js_asset_sets_strict_content_and_cache_headers() {
        use tower::ServiceExt as _;

        let app = Router::new()
            .route("/ui/assets/app.js", get(app_js_asset))
            .layer(axum::middleware::from_fn(security_headers));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/ui/assets/app.js")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(
            resp.headers().get(header::CONTENT_SECURITY_POLICY).unwrap(),
            "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; \
             frame-ancestors 'none'; form-action 'self'"
        );
    }
}
