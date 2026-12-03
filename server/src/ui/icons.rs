//! Static inline SVG icons for the approval UI.
//!
//! Inline `<svg>` elements are part of the HTML document itself, so they work
//! under the UI's `default-src 'none'` CSP without fetching external assets or
//! using `data:` URLs. Every icon here is a compile-time literal — never
//! client-derived.

use maud::PreEscaped;

pub(super) type Icon = PreEscaped<&'static str>;

/// Shield-and-keyhole emblem for the top bar brand mark.
pub(super) fn brand_mark() -> Icon {
    PreEscaped(
        r#"<svg class="icon-brand" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2.5L4.5 5.8v5.7c0 4.9 3.2 9.1 7.5 10.5 4.3-1.4 7.5-5.6 7.5-10.5V5.8L12 2.5z"/><circle cx="12" cy="10.2" r="2.1"/><path d="M12 12.3v3.7"/></svg>"#,
    )
}

pub(super) fn nav_overview() -> Icon {
    PreEscaped(
        r#"<svg class="icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7.5" height="7.5" rx="1.8"/><rect x="13.5" y="3" width="7.5" height="7.5" rx="1.8"/><rect x="3" y="13.5" width="7.5" height="7.5" rx="1.8"/><rect x="13.5" y="13.5" width="7.5" height="7.5" rx="1.8"/></svg>"#,
    )
}

pub(super) fn nav_requests() -> Icon {
    PreEscaped(
        r#"<svg class="icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3.5 12h4.2l1.8 3h5l1.8-3h4.2"/><path d="M5.45 5.11L3.5 12v6a2 2 0 0 0 2 2h13a2 2 0 0 0 2-2v-6l-1.95-6.89A2 2 0 0 0 16.63 4H7.37a2 2 0 0 0-1.92 1.11z"/></svg>"#,
    )
}

pub(super) fn nav_grants() -> Icon {
    PreEscaped(
        r#"<svg class="icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="15" r="4.5"/><path d="M11.4 11.6L20 3"/><path d="M16.5 6.5l2.5 2.5"/><path d="M14 9l2 2"/></svg>"#,
    )
}

pub(super) fn nav_policies() -> Icon {
    PreEscaped(
        r#"<svg class="icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l7.5 3.2v5.4c0 4.6-3.1 8.5-7.5 9.9-4.4-1.4-7.5-5.3-7.5-9.9V6.2L12 3z"/><path d="M9 12.2l2 2 4.2-4.2"/></svg>"#,
    )
}

pub(super) fn nav_secrets() -> Icon {
    PreEscaped(
        r#"<svg class="icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2.2"/><path d="M8 11V7.5a4 4 0 0 1 8 0V11"/></svg>"#,
    )
}

pub(super) fn shield_check() -> Icon {
    PreEscaped(
        r#"<svg class="icon" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2.5l7.5 3.3v5.7c0 4.8-3.2 8.9-7.5 10.3-4.3-1.4-7.5-5.5-7.5-10.3V5.8L12 2.5z"/><path d="M8.8 12.2l2.2 2.2 4.4-4.6"/></svg>"#,
    )
}

pub(super) fn alert_triangle() -> Icon {
    PreEscaped(
        r#"<svg class="icon" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>"#,
    )
}

pub(super) fn alert_circle() -> Icon {
    PreEscaped(
        r#"<svg class="icon" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9.5"/><line x1="12" y1="8" x2="12" y2="12.5"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>"#,
    )
}

pub(super) fn check() -> Icon {
    PreEscaped(
        r#"<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>"#,
    )
}

pub(super) fn x_mark() -> Icon {
    PreEscaped(
        r#"<svg class="icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>"#,
    )
}

pub(super) fn arrow_right() -> Icon {
    PreEscaped(
        r#"<svg class="icon icon-arrow" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="13 6 19 12 13 18"/></svg>"#,
    )
}

pub(super) fn plus() -> Icon {
    PreEscaped(
        r#"<svg class="icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>"#,
    )
}

pub(super) fn search() -> Icon {
    PreEscaped(
        r#"<svg class="icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><line x1="20" y1="20" x2="16.2" y2="16.2"/></svg>"#,
    )
}

pub(super) fn rotate() -> Icon {
    PreEscaped(
        r#"<svg class="icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>"#,
    )
}

pub(super) fn user() -> Icon {
    PreEscaped(
        r#"<svg class="icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>"#,
    )
}

pub(super) fn empty_tray() -> Icon {
    PreEscaped(
        r#"<svg class="icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3.5 12h4.2l1.8 3h5l1.8-3h4.2"/><path d="M5.45 5.11L3.5 12v6a2 2 0 0 0 2 2h13a2 2 0 0 0 2-2v-6l-1.95-6.89A2 2 0 0 0 16.63 4H7.37a2 2 0 0 0-1.92 1.11z"/></svg>"#,
    )
}
