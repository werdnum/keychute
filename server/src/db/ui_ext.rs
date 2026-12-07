//! Store-layer additions owned by the approval-UI/notify task. Keep UI-specific
//! queries here rather than editing the Phase-A modules.

use crate::audit::{insert_audit, kinds, AuditEvent};
use crate::crypto::Sealed;
use crate::db::grants::GrantRow;
use crate::db::requests::{AccessRequestRow, GrantParams};
use crate::db::secrets::SecretVersionRow;
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::db::{take_kek_shared_lock, SealFn};

/// Secret created at approval time ("store this secret in Keychute",
/// addendum #16). `secret_id` is app-generated so the payload's
/// `SecretVersion { secret_id, version: 1 }` AAD is known before the
/// transaction opens — the sealing itself happens inside it.
pub struct StoreSecretParams<'a> {
    pub secret_id: Uuid,
    pub name: String,
    pub description: String,
    pub max_tier: i32,
    /// 'bearer' | 'header' | 'basic'.
    pub injection_kind: String,
    /// Header name for 'header'; NULL for 'bearer' and 'basic'.
    pub injection_header: Option<String>,
    /// Username for 'basic' (migration 0003); NULL otherwise. The proxy also
    /// falls back to `injection_header` for pre-0003 'basic' rows.
    pub injection_username: Option<String>,
    /// Seals the value under the durable keyset with AAD
    /// SecretVersion{secret_id, 1}. Called inside the writing transaction,
    /// under the KEK shared lock ([`crate::db::SealFn`]).
    pub seal: SealFn<'a>,
}

/// Outcome of [`approve_request`]. Every non-`Approved` variant means nothing
/// was written at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApproveOutcome {
    Approved(Uuid),
    /// The request was resolved or expired concurrently.
    NotApprovable,
    /// "Also store this secret" lost a race for the name — a client deposit
    /// (`POST /v1/secrets`) or another operator got there first.
    SecretNameTaken,
    /// The stored secret this grant would release was deleted while the
    /// approval was in flight ([`delete_secret_audited`]). Approving anyway
    /// would mint a grant that can only ever return `payload-lost`.
    SecretGone,
}

/// Approve a pending request with an app-supplied grant id (required for
/// passthrough payloads, whose AAD binds the grant id before insert).
///
/// One transaction: flip `pending -> approved` (rowcount-checked, incl.
/// `now() < expires_at` per addendum #8), optionally create the secret +
/// version 1 (addendum #16, sealed here under the KEK shared lock), insert the
/// grant, audit. Nothing is written unless the whole thing succeeds.
pub async fn approve_request(
    db: &PgPool,
    request_id: Uuid,
    resolved_by: &str,
    grant_id: Uuid,
    grant: &GrantParams,
    store: Option<StoreSecretParams<'_>>,
) -> anyhow::Result<ApproveOutcome> {
    let mut tx = db.begin().await?;
    // A grant with no payload of its own releases the STORED secret, so it must
    // serialize against that secret's deletion — taken first, before the KEK
    // lock, per the order documented on [`crate::db::take_secret_shared_lock`].
    // A grant created together with its secret (`store`) cannot lose that race:
    // the `ON CONFLICT DO NOTHING` insert below decides the name inside this
    // same transaction.
    let stored_backed = grant.passthrough.is_none();
    if stored_backed {
        crate::db::take_secret_shared_lock(&mut tx, &grant.secret_name).await?;
        // The row the operator decided about, by id — not merely "something
        // called that": a delete plus a re-create under the same name would
        // otherwise release bytes nobody reviewed ([`GrantParams::secret_id`]).
        // Skipped only when this transaction creates the row itself.
        if store.is_none() {
            let same_row = match grant.secret_id {
                Some(id) => {
                    crate::db::secret_incarnation_exists(&mut tx, id, &grant.secret_name).await?
                }
                // Fail closed: a payload-less grant with no identity cannot be
                // shown to release what was decided about.
                None => false,
            };
            if !same_row {
                tx.rollback().await?;
                return Ok(ApproveOutcome::SecretGone);
            }
        }
    }
    // Only the stored-secret path inserts a KEYSET-wrapped DEK. A passthrough
    // payload is wrapped under the process-local ephemeral KEK, which is not in
    // the keyset and is never retired ([`crate::db::PassthroughPayload`]), so
    // addendum #19 does not apply to it.
    if store.is_some() {
        take_kek_shared_lock(&mut tx).await?;
    }
    // `$3` is the proposed grant deadline (requested TTL already capped at
    // `policy_not_after` by the handler), rechecked on the DB clock inside
    // this transaction: the handler computed it before waiting on the KEK
    // advisory lock and sealing, and approving past it would hand the client
    // an approved status whose grant can only ever return `grant-expired`.
    // `RETURNING secret_name` is the request's OWN name, read inside the
    // transaction that resolves it: the operator may have approved against a
    // different stored secret (UI substitution), and the audit row below has to
    // record which name was asked for versus which one was actually released.
    let requested_name: Option<String> = sqlx::query_scalar(
        "UPDATE access_requests \
         SET state = 'approved', resolved_by = $2, resolved_at = now() \
         WHERE id = $1 AND state = 'pending' AND now() < expires_at AND now() < $3 \
         RETURNING secret_name",
    )
    .bind(request_id)
    .bind(resolved_by)
    .bind(grant.not_after)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(requested_name) = requested_name else {
        return Ok(ApproveOutcome::NotApprovable);
    };

    let existing_stored = stored_backed && store.is_none();
    if let Some(s) = store {
        // Sealed here, not by the caller: the KEK shared lock is already held,
        // so the key this picks cannot be retired before the version row
        // commits (addendum #19).
        let sealed = (s.seal)().map_err(|e| anyhow::anyhow!("sealing secret: {e}"))?;
        // The approval page rendered against "no such secret" and the handler
        // rechecked it, but a client deposit (`POST /v1/secrets`) can claim the
        // name in the gap. Losing that race must roll the approval back with a
        // 409 the operator can act on — not a unique violation surfacing as a
        // 500 — and must never touch the bytes the winner stored.
        let inserted = sqlx::query(
            "INSERT INTO secrets \
             (id, name, description, max_tier, injection_kind, injection_header, \
              injection_username, current_version) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, 1) \
             ON CONFLICT (name) DO NOTHING",
        )
        .bind(s.secret_id)
        .bind(&s.name)
        .bind(&s.description)
        .bind(s.max_tier)
        .bind(&s.injection_kind)
        .bind(&s.injection_header)
        .bind(&s.injection_username)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if inserted == 0 {
            tx.rollback().await?;
            return Ok(ApproveOutcome::SecretNameTaken);
        }
        sqlx::query(
            "INSERT INTO secret_versions \
             (secret_id, version, ciphertext, nonce, wrapped_dek, kek_id, created_by_request) \
             VALUES ($1, 1, $2, $3, $4, $5, $6)",
        )
        .bind(s.secret_id)
        .bind(&sealed.ciphertext)
        .bind(&sealed.nonce)
        .bind(&sealed.wrapped_dek)
        .bind(&sealed.kek_id)
        .bind(request_id)
        .execute(&mut *tx)
        .await?;
        insert_audit(
            &mut *tx,
            &AuditEvent {
                kind: kinds::SECRET_CREATED,
                request_id: Some(request_id),
                secret_name: Some(s.name.clone()),
                actor: Some(resolved_by.to_owned()),
                ..Default::default()
            },
        )
        .await?;
    }

    // See `requests::resolve_approve`: payloads are ephemeral-KEK-sealed by
    // construction, and the flag outlives the ciphertext the sweeper nulls.
    let (pt_ct, pt_nonce, pt_dek, pt_eph) = match &grant.passthrough {
        Some(p) => {
            let (ct, nonce, dek) = p.parts();
            (Some(ct), Some(nonce), Some(dek), true)
        }
        None => (None, None, None, false),
    };
    sqlx::query(
        "INSERT INTO grants \
         (id, request_id, client_name, secret_name, mechanism, constraints, not_after, max_uses, \
          passthrough_ciphertext, passthrough_nonce, passthrough_wrapped_dek, passthrough_ephemeral) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(grant_id)
    .bind(request_id)
    .bind(&grant.client_name)
    .bind(&grant.secret_name)
    .bind(&grant.mechanism)
    .bind(&grant.constraints)
    .bind(grant.not_after)
    .bind(grant.max_uses)
    .bind(pt_ct)
    .bind(pt_nonce)
    .bind(pt_dek)
    .bind(pt_eph)
    .execute(&mut *tx)
    .await?;
    if existing_stored {
        if let Some(secret_id) = grant.secret_id {
            // Approving a release of a client-deposited secret is explicit
            // operator consent for it; lift the unvetted clamp in the same
            // transaction so subsequent standing policies apply without a
            // separate review step.
            let vetted_version: Option<i32> = sqlx::query_scalar(
                "UPDATE secrets SET operator_vetted = true, updated_at = now() \
                 WHERE id = $1 AND NOT operator_vetted \
                 RETURNING current_version",
            )
            .bind(secret_id)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(version) = vetted_version {
                insert_audit(
                    &mut *tx,
                    &AuditEvent {
                        kind: kinds::SECRET_VETTED,
                        request_id: Some(request_id),
                        secret_name: Some(grant.secret_name.clone()),
                        actor: Some(resolved_by.to_owned()),
                        detail: Some(serde_json::json!({
                            "version": version,
                            "via": "approval",
                        })),
                        ..Default::default()
                    },
                )
                .await?;
            }
        }
    }
    insert_audit(
        &mut *tx,
        &AuditEvent {
            kind: kinds::REQUEST_APPROVED,
            request_id: Some(request_id),
            grant_id: Some(grant_id),
            client_name: Some(grant.client_name.clone()),
            secret_name: Some(grant.secret_name.clone()),
            actor: Some(resolved_by.to_owned()),
            // Server vocabulary only: the name the client asked for, recorded
            // when the operator released a DIFFERENT stored secret instead.
            // `secret_name` above is always what was actually released.
            detail: (requested_name != grant.secret_name)
                .then(|| serde_json::json!({ "substituted_for_requested_name": requested_name })),
            ..Default::default()
        },
    )
    .await?;
    tx.commit().await?;
    Ok(ApproveOutcome::Approved(grant_id))
}

/// Create a secret with its version 1 from the admin UI (`POST /ui/secrets`),
/// with the `secret-created` audit row in the same transaction. The payload is
/// sealed inside that transaction, under the KEK shared lock (addendum #19).
///
/// Returns `Ok(false)` when the name was taken between the handler's
/// "does this exist?" lookup and this insert — a real race now that clients can
/// deposit secrets too (`POST /v1/secrets`). The caller re-renders instead of
/// surfacing a unique-violation as a 500; nothing is overwritten either way.
pub async fn create_secret_with_version(
    db: &PgPool,
    store: StoreSecretParams<'_>,
    actor: &str,
) -> anyhow::Result<bool> {
    let mut tx = db.begin().await?;
    take_kek_shared_lock(&mut tx).await?;
    let sealed = (store.seal)().map_err(|e| anyhow::anyhow!("sealing secret: {e}"))?;
    let inserted = sqlx::query(
        "INSERT INTO secrets \
         (id, name, description, max_tier, injection_kind, injection_header, \
          injection_username, current_version) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, 1) \
         ON CONFLICT (name) DO NOTHING",
    )
    .bind(store.secret_id)
    .bind(&store.name)
    .bind(&store.description)
    .bind(store.max_tier)
    .bind(&store.injection_kind)
    .bind(&store.injection_header)
    .bind(&store.injection_username)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if inserted == 0 {
        tx.rollback().await?;
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO secret_versions \
         (secret_id, version, ciphertext, nonce, wrapped_dek, kek_id) \
         VALUES ($1, 1, $2, $3, $4, $5)",
    )
    .bind(store.secret_id)
    .bind(&sealed.ciphertext)
    .bind(&sealed.nonce)
    .bind(&sealed.wrapped_dek)
    .bind(&sealed.kek_id)
    .execute(&mut *tx)
    .await?;
    insert_audit(
        &mut *tx,
        &AuditEvent {
            kind: kinds::SECRET_CREATED,
            secret_name: Some(store.name.clone()),
            actor: Some(actor.to_owned()),
            ..Default::default()
        },
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Rotate a stored secret: bump `current_version`, seal the new payload with
/// the version-bound AAD (the closure receives the new version number), insert
/// the version row, and audit `secret-rotated` — one transaction.
///
/// Rotation is operator-only, and the value being rotated in is the operator's
/// own: it clears any unvetted flag left by a client deposit (migration 0007)
/// in the same statement that bumps the version. Leaving it set would keep
/// forcing manual approval for a credential the operator just typed, and would
/// still label their own value as client-deposited.
pub async fn rotate_secret_version(
    db: &PgPool,
    secret_id: Uuid,
    secret_name: &str,
    actor: &str,
    seal: impl FnOnce(i32) -> Result<Sealed, crate::crypto::CryptoError>,
) -> anyhow::Result<Option<SecretVersionRow>> {
    let mut tx = db.begin().await?;
    take_kek_shared_lock(&mut tx).await?;
    let version: Option<i32> = sqlx::query_scalar(
        "UPDATE secrets \
         SET current_version = current_version + 1, operator_vetted = true, updated_at = now() \
         WHERE id = $1 RETURNING current_version",
    )
    .bind(secret_id)
    .fetch_optional(&mut *tx)
    .await?;
    // The row was deleted between the handler's lookup and this update
    // ([`delete_secret_audited`]). That is a race an operator can act on — the
    // name is free again, and submitting the same form would now CREATE rather
    // than rotate — so it is reported, not raised as an internal error.
    let Some(version) = version else {
        tx.rollback().await?;
        return Ok(None);
    };
    let sealed = seal(version).map_err(|e| anyhow::anyhow!("sealing rotated secret: {e}"))?;
    let row = sqlx::query_as::<_, SecretVersionRow>(
        "INSERT INTO secret_versions \
         (secret_id, version, ciphertext, nonce, wrapped_dek, kek_id) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING *",
    )
    .bind(secret_id)
    .bind(version)
    .bind(&sealed.ciphertext)
    .bind(&sealed.nonce)
    .bind(&sealed.wrapped_dek)
    .bind(&sealed.kek_id)
    .fetch_one(&mut *tx)
    .await?;
    insert_audit(
        &mut *tx,
        &AuditEvent {
            kind: kinds::SECRET_ROTATED,
            secret_name: Some(secret_name.to_owned()),
            secret_version_id: Some(row.id),
            actor: Some(actor.to_owned()),
            ..Default::default()
        },
    )
    .await?;
    tx.commit().await?;
    Ok(Some(row))
}

/// An operator's edit of a stored secret's settings — everything except its
/// name (grants, requests and audit rows refer to a secret by name) and its
/// value (rotation is [`rotate_secret_version`]).
pub struct SecretSettings {
    pub description: String,
    pub max_tier: i32,
    /// Already normalized by [`crate::injection::validate_injection`].
    pub injection_kind: String,
    pub injection_header: Option<String>,
    pub injection_username: Option<String>,
    pub enabled: bool,
    /// Sorted, deduplicated.
    pub tags: Vec<String>,
}

/// Outcome of [`update_secret_settings_audited`]. Every variant but
/// `Updated` means nothing was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateSecretOutcome {
    Updated,
    /// Deleted by someone else meanwhile.
    NotFound,
    /// Provisioned from config; the UI does not edit it.
    Managed,
}

/// Replace a UI-owned secret's settings and tags and audit `secret-updated`,
/// in one transaction. The new tier, template and enabled flag take effect at
/// once for live grants too: every grant use revalidates them against the
/// row (`api::revalidate_grant`, addendum #15). Adding a tag to an unvetted
/// client deposit lifts the unvetted clamp (auditing `secret-vetted`); editing
/// other fields without adding tags leaves it unvetted so disabling or
/// tightening a deposit cannot accidentally unlock a wildcard policy.
pub async fn update_secret_settings_audited(
    db: &PgPool,
    secret_id: Uuid,
    s: &SecretSettings,
    actor: &str,
) -> anyhow::Result<UpdateSecretOutcome> {
    let mut tx = db.begin().await?;
    let before =
        sqlx::query_as::<_, crate::db::SecretRow>("SELECT * FROM secrets WHERE id = $1 FOR UPDATE")
            .bind(secret_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(prev) = before else {
        tx.rollback().await?;
        return Ok(UpdateSecretOutcome::NotFound);
    };
    if prev.managed_by_config {
        tx.rollback().await?;
        return Ok(UpdateSecretOutcome::Managed);
    }
    let prev_tags: Vec<String> =
        sqlx::query_scalar("SELECT tag FROM secret_tags WHERE secret_id = $1 ORDER BY tag")
            .bind(secret_id)
            .fetch_all(&mut *tx)
            .await?;
    let added_tags = s.tags.iter().any(|t| !prev_tags.contains(t));
    let vet_now = !prev.operator_vetted && added_tags;
    sqlx::query(
        "UPDATE secrets SET description = $2, max_tier = $3, injection_kind = $4, \
         injection_header = $5, injection_username = $6, enabled = $7, \
         operator_vetted = operator_vetted OR $8, updated_at = now() \
         WHERE id = $1",
    )
    .bind(secret_id)
    .bind(&s.description)
    .bind(s.max_tier)
    .bind(&s.injection_kind)
    .bind(&s.injection_header)
    .bind(&s.injection_username)
    .bind(s.enabled)
    .bind(vet_now)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM secret_tags WHERE secret_id = $1")
        .bind(secret_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO secret_tags (secret_id, tag) SELECT $1, unnest($2::text[]) \
         ON CONFLICT DO NOTHING",
    )
    .bind(secret_id)
    .bind(&s.tags)
    .execute(&mut *tx)
    .await?;
    let injection_changed = prev.injection_kind != s.injection_kind
        || prev.injection_header != s.injection_header
        || prev.injection_username != s.injection_username;
    insert_audit(
        &mut *tx,
        &AuditEvent {
            kind: kinds::SECRET_UPDATED,
            secret_name: Some(prev.name.clone()),
            actor: Some(actor.to_owned()),
            // Server vocabulary only: tier ints, flags and operator-chosen
            // tags. The template's header/username are left out, as in the
            // config reconciler's row.
            detail: Some(serde_json::json!({
                "max_tier": s.max_tier,
                "previous_max_tier": prev.max_tier,
                "enabled": s.enabled,
                "previous_enabled": prev.enabled,
                "injection_kind": s.injection_kind,
                "injection_changed": injection_changed,
                "tags": s.tags,
                "previous_tags": prev_tags,
            })),
            ..Default::default()
        },
    )
    .await?;
    if vet_now {
        insert_audit(
            &mut *tx,
            &AuditEvent {
                kind: kinds::SECRET_VETTED,
                secret_name: Some(prev.name),
                actor: Some(actor.to_owned()),
                detail: Some(serde_json::json!({
                    "version": prev.current_version,
                    "via": "tags",
                })),
                ..Default::default()
            },
        )
        .await?;
    }
    tx.commit().await?;
    Ok(UpdateSecretOutcome::Updated)
}

/// Outcome of [`delete_secret_audited`]. `Stale` means nothing at all was
/// written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteSecretOutcome {
    Deleted {
        /// Live stored-backed grants revoked along with the secret.
        grants_revoked: u64,
    },
    /// No such secret, or it was rotated between the confirmation page and
    /// the confirmation.
    Stale,
}

/// Delete a stored secret, its versions and its tags, and revoke every live
/// grant that could still have released it — one transaction, audited.
///
/// `expected_version` is `current_version` as the confirmation page displayed
/// it, and the delete only lands if that is still true. A rotation arriving in
/// between means the operator is looking at a decision about bytes that are no
/// longer the ones stored, so they are asked to look again rather than
/// destroying a credential they never saw.
///
/// Revoking the dependent grants is part of deletion, not a courtesy: a grant
/// whose secret is gone can no longer release anything (the read path pins a
/// `secret_version_id` that cascade-deletes with the secret and would report
/// `payload-lost`), so leaving it "live" would show the operator a grant that
/// cannot work and quietly rely on a downstream failure for the security
/// property. Revoking says it out loud, in the audit log, in the same
/// transaction that removes the bytes.
///
/// Passthrough grants are deliberately left alone: their payload was entered
/// at approval time and wrapped under the ephemeral KEK — it never came from
/// this secret row, so deleting the row takes nothing away from them.
///
/// The `secret_versions` rows go with the secret (`ON DELETE CASCADE`), and
/// with them the ciphertext: this is the one operation that removes stored
/// credential bytes. Audit rows naming those version ids survive by design —
/// they are how an incident responder reconstructs what was released before
/// the deletion.
pub async fn delete_secret_audited(
    db: &PgPool,
    secret_id: Uuid,
    expected_version: i32,
    actor: &str,
) -> anyhow::Result<DeleteSecretOutcome> {
    let mut tx = db.begin().await?;
    // Serializes against every path that inserts a stored-backed grant for this
    // name ([`crate::db::take_secret_shared_lock`]). Without it an approval
    // committing just after the revocation `UPDATE` below takes its snapshot
    // would leave a live grant pointing at ciphertext this transaction is about
    // to destroy. Taken on the NAME, before the row is read, because the name
    // is what a grant carries.
    //
    // The name is looked up first (not under the lock) purely to key it; the
    // authoritative check is the `DELETE ... AND current_version = $2` below,
    // which runs under the lock and decides whether anything happens at all.
    let Some(name): Option<String> = sqlx::query_scalar("SELECT name FROM secrets WHERE id = $1")
        .bind(secret_id)
        .fetch_optional(&mut *tx)
        .await?
    else {
        tx.rollback().await?;
        return Ok(DeleteSecretOutcome::Stale);
    };
    crate::db::take_secret_exclusive_lock(&mut tx, &name).await?;
    // Counted before the delete, inside the same transaction, so the audit row
    // records how many version rows actually went with it.
    let versions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM secret_versions WHERE secret_id = $1")
            .bind(secret_id)
            .fetch_one(&mut *tx)
            .await?;
    let deleted = sqlx::query("DELETE FROM secrets WHERE id = $1 AND current_version = $2")
        .bind(secret_id)
        .bind(expected_version)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if deleted == 0 {
        tx.rollback().await?;
        return Ok(DeleteSecretOutcome::Stale);
    }
    // Same shape as `grants::revoke_grant`, in bulk: a revoked grant also
    // loses any passthrough payload. `NOT passthrough_ephemeral` keeps this to
    // the grants that were actually backed by these bytes.
    let revoked: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
        "UPDATE grants SET revoked = true, \
             passthrough_ciphertext = NULL, passthrough_nonce = NULL, \
             passthrough_wrapped_dek = NULL \
         WHERE secret_name = $1 AND NOT revoked AND now() < not_after \
           AND NOT passthrough_ephemeral \
         RETURNING id, request_id, client_name",
    )
    .bind(&name)
    .fetch_all(&mut *tx)
    .await?;
    for (grant_id, request_id, client_name) in &revoked {
        insert_audit(
            &mut *tx,
            &AuditEvent {
                kind: kinds::GRANT_REVOKED,
                request_id: Some(*request_id),
                grant_id: Some(*grant_id),
                client_name: Some(client_name.clone()),
                secret_name: Some(name.clone()),
                actor: Some(actor.to_owned()),
                // Server vocabulary: why the revocation happened, so the log
                // distinguishes these from an operator revoking one grant.
                detail: Some(serde_json::json!({"reason": "secret-deleted"})),
                ..Default::default()
            },
        )
        .await?;
    }
    insert_audit(
        &mut *tx,
        &AuditEvent {
            kind: kinds::SECRET_DELETED,
            secret_name: Some(name.clone()),
            actor: Some(actor.to_owned()),
            detail: Some(serde_json::json!({
                "current_version": expected_version,
                "versions_deleted": versions,
                "grants_revoked": revoked.len(),
            })),
            ..Default::default()
        },
    )
    .await?;
    tx.commit().await?;
    Ok(DeleteSecretOutcome::Deleted {
        grants_revoked: revoked.len() as u64,
    })
}

/// Grants that can still release a credential: not revoked, not past
/// `not_after`, and either with uses remaining (the fresh-use predicate
/// `begin_grant_use` increments under) OR still inside a replay window.
///
/// The replay clause matters for revocation: an exhausted grant keeps
/// re-releasing the same plaintext to a same-key retry until its window
/// closes, and revoking is the ONLY thing that stops that (it makes replay
/// return `ExpiredOrRevoked` and nulls the passthrough ciphertext). Hiding
/// such a grant from the operator would remove the revoke button during
/// precisely the window where it still does something.
/// What "active" means, shared by the list and the overview's count so the
/// two can never disagree. `$1` is the replay window in seconds.
const ACTIVE_GRANTS_PREDICATE: &str = "NOT g.revoked AND now() < g.not_after \
     AND ((g.max_uses IS NULL OR g.use_count < g.max_uses) \
          OR EXISTS (SELECT 1 FROM grant_reads r \
                     WHERE r.grant_id = g.id \
                       AND r.first_read_at > now() - make_interval(secs => $1::double precision)))";

pub async fn list_active_grants(
    db: &PgPool,
    replay_window_seconds: i64,
) -> anyhow::Result<Vec<GrantRow>> {
    let sql = format!(
        "SELECT * FROM grants g WHERE {ACTIVE_GRANTS_PREDICATE} ORDER BY g.created_at DESC"
    );
    Ok(sqlx::query_as::<_, GrantRow>(&sql)
        .bind(replay_window_seconds as f64)
        .fetch_all(db)
        .await?)
}

/// Active grants — the count only, for the overview page. Same reasoning as
/// [`crate::db::count_pending`]: `GrantRow` can carry a passthrough payload,
/// which a count has no business loading.
pub async fn count_active_grants(db: &PgPool, replay_window_seconds: i64) -> anyhow::Result<i64> {
    let sql = format!("SELECT count(*) FROM grants g WHERE {ACTIVE_GRANTS_PREDICATE}");
    Ok(sqlx::query_scalar(&sql)
        .bind(replay_window_seconds as f64)
        .fetch_one(db)
        .await?)
}

/// Filter for the past-requests view on `/ui/requests`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PastRequestFilter {
    /// Every request that is no longer pending (`approved`, `denied`, `expired`,
    /// or `pending` past `expires_at`).
    All,
    Approved,
    Denied,
    Expired,
}

/// Summary of a non-pending access request for the `/ui/requests` history list.
///
/// Projected columns instead of [`AccessRequestRow`] for the same reason
/// [`crate::db::count_pending`] avoids listing: `access_requests` carries
/// encrypted client context blobs (`context_ciphertext`, etc.), which a list
/// view has no business transferring or allocating.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PastRequestRow {
    pub id: Uuid,
    pub client_name: String,
    /// The secret name the client asked for.
    pub secret_name: String,
    /// The secret name actually released on the grant, when approved. Differs
    /// from `secret_name` when the operator substituted a different stored
    /// secret at approval time.
    pub released_secret_name: Option<String>,
    pub mechanism: String,
    /// Effective terminal state (`approved`, `denied`, or `expired`). A row
    /// whose stored `state` is still `'pending'` because the sweeper has not
    /// caught up yet, but whose `expires_at <= now()`, is surfaced as
    /// `'expired'` — matching `count_pending`, `/ui/requests`, and the detail
    /// page.
    pub state: String,
    pub resolved_by: Option<String>,
    pub deny_reason: Option<String>,
    /// Effective resolution instant: `resolved_at` when set, otherwise
    /// `expires_at` (for unswept expired rows).
    pub resolved_at: DateTime<Utc>,
    pub notify_only: bool,
}

/// Non-pending access requests, newest resolution first, paginated.
///
/// The partition against pending requests (`state <> 'pending' OR expires_at <=
/// now()`) uses the database clock, matching [`crate::db::count_pending`], the
/// pending list on `/ui/requests`, and the approve/deny transitions so every
/// request appears in either Pending or Past — never both, never neither.
pub async fn list_past_requests(
    db: &PgPool,
    filter: PastRequestFilter,
    limit: i64,
    offset: i64,
) -> anyhow::Result<Vec<PastRequestRow>> {
    let predicate = match filter {
        PastRequestFilter::All => "r.state <> 'pending' OR r.expires_at <= now()",
        PastRequestFilter::Approved => "r.state = 'approved'",
        PastRequestFilter::Denied => "r.state = 'denied'",
        PastRequestFilter::Expired => {
            "r.state = 'expired' OR (r.state = 'pending' AND r.expires_at <= now())"
        }
    };
    let sql = format!(
        "SELECT r.id, r.client_name, r.secret_name, \
                g.secret_name AS released_secret_name, \
                r.mechanism, \
                CASE WHEN r.state = 'pending' THEN 'expired' ELSE r.state END AS state, \
                r.resolved_by, r.deny_reason, \
                COALESCE(r.resolved_at, r.expires_at) AS resolved_at, \
                r.notify_only \
         FROM access_requests r \
         LEFT JOIN grants g ON g.request_id = r.id \
         WHERE {predicate} \
         ORDER BY COALESCE(r.resolved_at, r.expires_at) DESC, r.created_at DESC, r.id DESC \
         LIMIT $1 OFFSET $2"
    );
    Ok(sqlx::query_as::<_, PastRequestRow>(&sql)
        .bind(limit)
        .bind(offset)
        .fetch_all(db)
        .await?)
}

/// Push dedup (addendum #10): true when another pending request with the same
/// dedup key (client + secret + mechanism + normalized-constraints jsonb) had
/// a push ACTUALLY SENT after `since`.
///
/// `push_attempts > 0` is the "actually sent" part and it is load-bearing: a
/// deduped row is itself marked delivered (so the sweeper stops reselecting
/// it) WITHOUT a push being sent, and without this predicate that row would
/// become the next arrival's dedup target. A client re-submitting an
/// identical request just inside the window would then chain dedups
/// indefinitely and the operator would be notified exactly once, ever, while
/// requests piled up unattended. Only rows that really pushed can suppress.
pub async fn recent_duplicate_push(
    db: &PgPool,
    row: &AccessRequestRow,
    since: DateTime<Utc>,
) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM access_requests \
         WHERE id <> $1 AND client_name = $2 AND secret_name = $3 AND mechanism = $4 \
           AND constraints = $5 AND state = 'pending' AND push_delivered_at > $6 \
           AND push_attempts > 0)",
    )
    .bind(row.id)
    .bind(&row.client_name)
    .bind(&row.secret_name)
    .bind(&row.mechanism)
    .bind(&row.constraints)
    .bind(since)
    .fetch_one(db)
    .await?)
}

/// Purge lifecycle (addendum #11d): drop the secret_versions pin of replay
/// rows whose window has closed. The row itself is KEPT as a tombstone:
/// deleting it would let the same idempotency key — which
/// [`crate::db::grants::begin_grant_use`] already reported as `Exhausted` —
/// silently burn a fresh use on a multi-use grant after the next sweep, and
/// release a newer secret version under a key the caller believes is spent.
/// Tombstones die with their grant (`ON DELETE CASCADE`).
///
/// The window is evaluated on the DATABASE clock, matching the replay
/// predicate in [`crate::db::grants::begin_grant_use`]: a cutoff from the
/// process clock could drop a pin that an in-window replay still needs.
pub async fn unpin_stale_grant_reads(
    db: &PgPool,
    replay_window_seconds: i64,
) -> anyhow::Result<u64> {
    let res = sqlx::query(
        "UPDATE grant_reads SET secret_version_id = NULL \
         WHERE first_read_at < now() - make_interval(secs => $1::double precision) \
           AND secret_version_id IS NOT NULL",
    )
    .bind(replay_window_seconds as f64)
    .execute(db)
    .await?;
    Ok(res.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{AadContext, EphemeralKek, Keyset};
    use crate::db::requests::PassthroughPayload;
    use chrono::Duration;
    use secrecy::SecretBox;

    struct TestDb {
        pool: PgPool,
        admin_url: String,
        name: String,
    }

    /// Fresh randomly-named database + migrations, gated on KEYCHUTE_TEST_DB
    /// (same pattern as `db::tests`).
    async fn setup() -> anyhow::Result<Option<TestDb>> {
        let Ok(admin_url) = std::env::var("KEYCHUTE_TEST_DB") else {
            println!("skipped: KEYCHUTE_TEST_DB unset");
            return Ok(None);
        };
        let admin = PgPool::connect(&admin_url).await?;
        let name = format!("keychute_uiext_{:08x}", rand::random::<u32>());
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&admin)
            .await?;
        admin.close().await;
        let base = admin_url
            .rsplit_once('/')
            .map(|(b, _)| b.to_owned())
            .ok_or_else(|| anyhow::anyhow!("KEYCHUTE_TEST_DB must include a database path"))?;
        let pool = PgPool::connect(&format!("{base}/{name}")).await?;
        sqlx::migrate!("../migrations").run(&pool).await?;
        Ok(Some(TestDb {
            pool,
            admin_url,
            name,
        }))
    }

    impl TestDb {
        async fn teardown(self) {
            self.pool.close().await;
            if let Ok(admin) = PgPool::connect(&self.admin_url).await {
                let _ = sqlx::query(&format!("DROP DATABASE {} WITH (FORCE)", self.name))
                    .execute(&admin)
                    .await;
                admin.close().await;
            }
        }
    }

    fn test_keyset() -> Keyset {
        use base64::Engine;
        let dir = std::env::temp_dir().join(format!("keychute-uiext-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("keyset.json");
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        std::fs::write(
            &path,
            serde_json::json!({
                "active": "k0",
                "keys": {"k0": b64(&[1u8; 32])},
                "mac_key": b64(&[9u8; 32]),
            })
            .to_string(),
        )
        .unwrap();
        let ks = Keyset::load(&path).unwrap();
        std::fs::remove_dir_all(&dir).ok();
        ks
    }

    async fn insert_pending(
        db: &PgPool,
        secret_name: &str,
        idem: &str,
        expires_at: DateTime<Utc>,
    ) -> anyhow::Result<AccessRequestRow> {
        let req = crate::db::requests::NewAccessRequest {
            client_name: "test-client".into(),
            secret_name: secret_name.into(),
            mechanism: "cli-read".into(),
            constraints: serde_json::json!({"ttl_seconds": 600}),
            expires_at,
            policy_not_after: None,
            assessment_state: None,
            idem_client: "test-client".into(),
            idem_key: idem.into(),
            idem_mac: vec![0u8; 32],
        };
        Ok(crate::db::requests::insert_access_request(db, &req, None)
            .await?
            .row)
    }

    /// A bare `secrets` row (no version). A payload-less grant releases the
    /// STORED secret, and the approve paths refuse to mint one when that row is
    /// absent — so fixtures approving such a grant have to create it.
    async fn seed_secret_row(db: &PgPool, name: &str) -> anyhow::Result<Uuid> {
        Ok(crate::db::create_secret(db, name, "", 2, "bearer", None)
            .await?
            .id)
    }

    /// `secret_id` is the stored row the grant releases — required for a
    /// payload-less grant, since approval verifies that exact incarnation
    /// ([`GrantParams::secret_id`]). `None` alongside a passthrough payload,
    /// or when the approval creates the row itself.
    fn grant_params(
        secret_id: Option<Uuid>,
        passthrough: Option<PassthroughPayload>,
    ) -> GrantParams {
        GrantParams {
            client_name: "test-client".into(),
            secret_name: "s1".into(),
            secret_id,
            mechanism: "cli-read".into(),
            constraints: serde_json::json!({"ttl_seconds": 600}),
            not_after: Utc::now() + Duration::seconds(600),
            max_uses: Some(1),
            passthrough,
        }
    }

    #[tokio::test]
    async fn approve_refuses_an_already_elapsed_grant_deadline() -> anyhow::Result<()> {
        let Some(t) = setup().await? else {
            return Ok(());
        };
        let db = &t.pool;
        // The handler computed the deadline before the transaction; if it has
        // already passed (short TTL, expired policy cap), approving would mint
        // a grant that can only ever return grant-expired.
        let s1_id = Some(seed_secret_row(db, "s1").await?);
        let row =
            insert_pending(db, "s-late", "late-1", Utc::now() + Duration::seconds(600)).await?;
        let mut params = grant_params(s1_id, None);
        params.not_after = Utc::now() - Duration::seconds(1);
        let got = approve_request(db, row.id, "andrew", Uuid::new_v4(), &params, None).await?;
        assert_eq!(got, ApproveOutcome::NotApprovable);
        // Nothing was written: the request is still pending and approvable.
        let r = crate::db::get_request(db, row.id).await?.unwrap();
        assert_eq!(r.state, "pending");
        Ok(())
    }

    #[tokio::test]
    async fn approve_with_store_and_with_passthrough() -> anyhow::Result<()> {
        let Some(t) = setup().await? else {
            return Ok(());
        };
        let db = &t.pool;
        let keyset = test_keyset();
        let ephemeral = EphemeralKek::generate();

        // Store path: approval creates the secret + version 1 + grant.
        let row = insert_pending(db, "s1", "k1", Utc::now() + Duration::seconds(600)).await?;
        let secret_id = Uuid::new_v4();
        let store = StoreSecretParams {
            secret_id,
            name: "s1".into(),
            description: "test".into(),
            max_tier: 2,
            injection_kind: "bearer".into(),
            injection_header: None,
            injection_username: None,
            seal: Box::new(|| {
                keyset.seal(
                    &SecretBox::new(b"hunter2".as_slice().into()),
                    AadContext::SecretVersion {
                        secret_id,
                        version: 1,
                    },
                )
            }),
        };
        let grant_id = Uuid::new_v4();
        let got = approve_request(
            db,
            row.id,
            "andrew",
            grant_id,
            &grant_params(Some(secret_id), None),
            Some(store),
        )
        .await?;
        assert_eq!(got, ApproveOutcome::Approved(grant_id));
        let secret = crate::db::get_secret_by_name(db, "s1").await?.unwrap();
        assert_eq!(secret.current_version, 1);
        let version = crate::db::get_secret_version(db, secret.id, 1)
            .await?
            .unwrap();
        assert_eq!(version.created_by_request, Some(row.id));
        let grant = crate::db::get_grant(db, grant_id).await?.unwrap();
        assert!(!grant.passthrough_ephemeral);
        assert!(grant.passthrough_ciphertext.is_none());
        // Re-approving the same request writes nothing.
        assert_eq!(
            approve_request(
                db,
                row.id,
                "andrew",
                Uuid::new_v4(),
                &grant_params(Some(secret_id), None),
                None
            )
            .await?,
            ApproveOutcome::NotApprovable
        );

        // Passthrough path.
        let row2 = insert_pending(db, "s2", "k2", Utc::now() + Duration::seconds(600)).await?;
        let g2 = Uuid::new_v4();
        let pt =
            PassthroughPayload::seal(&ephemeral, g2, &SecretBox::new(b"once".as_slice().into()))
                .unwrap();
        let got = approve_request(
            db,
            row2.id,
            "andrew",
            g2,
            &grant_params(None, Some(pt)),
            None,
        )
        .await?;
        assert_eq!(got, ApproveOutcome::Approved(g2));
        let grant = crate::db::get_grant(db, g2).await?.unwrap();
        assert!(grant.passthrough_ephemeral);
        let opened = ephemeral
            .open(
                grant.passthrough_ciphertext.as_deref().unwrap(),
                grant.passthrough_nonce.as_deref().unwrap(),
                grant.passthrough_wrapped_dek.as_deref().unwrap(),
                AadContext::GrantPassthrough { grant_id: g2 },
            )
            .unwrap();
        use secrecy::ExposeSecret;
        assert_eq!(opened.expose_secret(), b"once");

        // Expired-but-still-pending request cannot be approved (addendum #8).
        let row3 = insert_pending(db, "s3", "k3", Utc::now() - Duration::seconds(5)).await?;
        assert_eq!(
            approve_request(
                db,
                row3.id,
                "andrew",
                Uuid::new_v4(),
                &grant_params(Some(secret_id), None),
                None
            )
            .await?,
            ApproveOutcome::NotApprovable
        );

        t.teardown().await;
        Ok(())
    }

    /// A client deposit can claim the name between the approval page rendering
    /// and the approve transaction. That must roll the whole approval back —
    /// no grant, request still pending — rather than fail on a unique
    /// violation (a 500 for the operator) or touch the winner's bytes.
    #[tokio::test]
    async fn approve_with_store_loses_a_name_race_cleanly() -> anyhow::Result<()> {
        let Some(t) = setup().await? else {
            return Ok(());
        };
        let db = &t.pool;
        let keyset = test_keyset();

        // The client's deposit lands first.
        let deposited_id = Uuid::new_v4();
        crate::db::create_secret_from_client(
            db,
            StoreSecretParams {
                secret_id: deposited_id,
                name: "contested".into(),
                description: "from the client".into(),
                max_tier: 0,
                injection_kind: "bearer".into(),
                injection_header: None,
                injection_username: None,
                seal: Box::new(|| {
                    keyset.seal(
                        &SecretBox::new(b"client-value".as_slice().into()),
                        AadContext::SecretVersion {
                            secret_id: deposited_id,
                            version: 1,
                        },
                    )
                }),
            },
            "k8s-agent",
            crate::db::DepositRate {
                max_per_window: 10,
                window_hours: 1,
            },
        )
        .await?;

        // The operator approves with "also store this", against a page that
        // rendered before the deposit existed.
        let row = insert_pending(
            db,
            "contested",
            "k-race",
            Utc::now() + Duration::seconds(600),
        )
        .await?;
        let secret_id = Uuid::new_v4();
        let got = approve_request(
            db,
            row.id,
            "andrew",
            Uuid::new_v4(),
            &grant_params(Some(secret_id), None),
            Some(StoreSecretParams {
                secret_id,
                name: "contested".into(),
                description: "from the operator".into(),
                max_tier: 2,
                injection_kind: "bearer".into(),
                injection_header: None,
                injection_username: None,
                seal: Box::new(|| {
                    keyset.seal(
                        &SecretBox::new(b"operator-value".as_slice().into()),
                        AadContext::SecretVersion {
                            secret_id,
                            version: 1,
                        },
                    )
                }),
            }),
        )
        .await?;
        assert_eq!(got, ApproveOutcome::SecretNameTaken);

        // Nothing was written: the request is still pending and approvable,
        // and the deposited row is untouched.
        let r = crate::db::get_request(db, row.id).await?.unwrap();
        assert_eq!(r.state, "pending");
        let secret = crate::db::get_secret_by_name(db, "contested")
            .await?
            .unwrap();
        assert_eq!(secret.id, deposited_id);
        assert_eq!(secret.description, "from the client");
        assert_eq!(secret.current_version, 1);

        t.teardown().await;
        Ok(())
    }

    #[tokio::test]
    async fn dedup_active_grants_and_grant_read_purge() -> anyhow::Result<()> {
        let Some(t) = setup().await? else {
            return Ok(());
        };
        let db = &t.pool;
        let now = Utc::now();

        let a = insert_pending(db, "dup", "d1", now + Duration::seconds(600)).await?;
        let b = insert_pending(db, "dup", "d2", now + Duration::seconds(600)).await?;
        // No delivery recorded anywhere: no dedup.
        assert!(!recent_duplicate_push(db, &b, now - Duration::seconds(60)).await?);
        // A real send claims the row (bumping push_attempts) and then marks
        // it delivered — that is what makes it a valid dedup target.
        assert!(crate::notify::claim_for_push(db, a.id).await?);
        crate::db::mark_push_delivered(db, a.id).await?;
        // Twin (same client/secret/mechanism/constraints) delivered just now.
        assert!(recent_duplicate_push(db, &b, now - Duration::seconds(60)).await?);
        // Outside the window: no dedup.
        assert!(!recent_duplicate_push(db, &b, now + Duration::seconds(60)).await?);
        // A row never dedups against itself.
        assert!(!recent_duplicate_push(db, &a, now - Duration::seconds(60)).await?);

        // Dedup must NOT chain: `b` is now marked delivered without ever
        // having pushed (that is what the dedup branch does), so a third
        // identical arrival must not dedup against `b` once `a` ages out —
        // otherwise a client re-submitting inside the window suppresses the
        // operator's notifications forever.
        crate::db::mark_push_delivered(db, b.id).await?;
        let c = insert_pending(db, "dup", "d3", now + Duration::seconds(600)).await?;
        // Window that excludes `a`'s real push but would include `b`'s
        // dedup-marked "delivery".
        let after_a: Vec<(chrono::DateTime<Utc>,)> =
            sqlx::query_as("SELECT push_delivered_at FROM access_requests WHERE id = $1")
                .bind(a.id)
                .fetch_all(db)
                .await?;
        let since = after_a[0].0 + Duration::milliseconds(1);
        assert!(!recent_duplicate_push(db, &c, since).await?);

        // Active-grant listing excludes revoked/expired. The grants below carry
        // no payload of their own, so the stored secret they name has to exist.
        let s1_id = Some(seed_secret_row(db, "s1").await?);
        let g_live = Uuid::new_v4();
        approve_request(db, a.id, "andrew", g_live, &grant_params(s1_id, None), None).await?;
        let g_dead = Uuid::new_v4();
        approve_request(db, b.id, "andrew", g_dead, &grant_params(s1_id, None), None).await?;
        crate::db::revoke_grant(db, g_dead, "andrew").await?;
        let active: Vec<Uuid> = list_active_grants(db, 60)
            .await?
            .iter()
            .map(|g| g.id)
            .collect();
        assert!(active.contains(&g_live));
        assert!(!active.contains(&g_dead));

        // grant_reads unpin honors the cutoff, and keeps the burned rows.
        sqlx::query(
            "INSERT INTO grant_reads (grant_id, idem_key, secret_version_id, first_read_at) \
             VALUES ($1, 'old', $2, $3)",
        )
        .bind(g_live)
        .bind(Uuid::new_v4())
        .bind(now - Duration::seconds(300))
        .execute(db)
        .await?;
        sqlx::query(
            "INSERT INTO grant_reads (grant_id, idem_key, secret_version_id, first_read_at) \
             VALUES ($1, 'new', $2, $3)",
        )
        .bind(g_live)
        .bind(Uuid::new_v4())
        .bind(now)
        .execute(db)
        .await?;
        let unpinned = unpin_stale_grant_reads(db, 60).await?;
        assert_eq!(unpinned, 1);
        // A second sweep touches nothing (tombstones are not rewritten).
        assert_eq!(unpin_stale_grant_reads(db, 60).await?, 0);
        // The stale row survives as a tombstone (key stays burned) with its
        // version pin dropped; the in-window row keeps its pin.
        let rows: Vec<(String, Option<Uuid>)> = sqlx::query_as(
            "SELECT idem_key, secret_version_id FROM grant_reads WHERE grant_id = $1 \
             ORDER BY idem_key",
        )
        .bind(g_live)
        .fetch_all(db)
        .await?;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].0, "old");
        assert!(rows[1].1.is_none());
        assert_eq!(rows[0].0, "new");
        assert!(rows[0].1.is_some());

        // The property the tombstone exists for: the unpinned key is still
        // burned as far as `begin_grant_use` is concerned — never a fresh use.
        let burned = crate::db::begin_grant_use(
            db,
            g_live,
            Some("old"),
            None,
            kinds::RELEASE_ATTEMPT,
            60,
            None,
        )
        .await?;
        assert!(
            matches!(burned, crate::db::GrantUse::Exhausted),
            "unpinned tombstone must stay exhausted, got {burned:?}"
        );
        // ...and that verdict came from the key, not from a spent grant: an
        // unseen key on the same grant is still a first use.
        let fresh = crate::db::begin_grant_use(
            db,
            g_live,
            Some("fresh"),
            None,
            kinds::RELEASE_ATTEMPT,
            60,
            None,
        )
        .await?;
        assert!(
            matches!(fresh, crate::db::GrantUse::FirstUse { .. }),
            "grant should still have its use left, got {fresh:?}"
        );

        t.teardown().await;
        Ok(())
    }

    #[tokio::test]
    async fn create_and_rotate_secret() -> anyhow::Result<()> {
        let Some(t) = setup().await? else {
            return Ok(());
        };
        let db = &t.pool;
        let keyset = test_keyset();

        let secret_id = Uuid::new_v4();
        create_secret_with_version(
            db,
            StoreSecretParams {
                secret_id,
                name: "rot".into(),
                description: String::new(),
                max_tier: 0,
                injection_kind: "header".into(),
                injection_header: Some("X-Api-Key".into()),
                injection_username: None,
                seal: Box::new(|| {
                    keyset.seal(
                        &SecretBox::new(b"v1".as_slice().into()),
                        AadContext::SecretVersion {
                            secret_id,
                            version: 1,
                        },
                    )
                }),
            },
            "andrew",
        )
        .await?;

        // Pretend this row arrived as a client deposit: rotating in the
        // operator's own value must clear the unvetted flag, or the clamp
        // would keep forcing approval for a credential they just typed.
        sqlx::query("UPDATE secrets SET operator_vetted = false WHERE id = $1")
            .bind(secret_id)
            .execute(db)
            .await?;

        let row = rotate_secret_version(db, secret_id, "rot", "andrew", |version| {
            assert_eq!(version, 2);
            keyset.seal(
                &SecretBox::new(b"v2".as_slice().into()),
                AadContext::SecretVersion { secret_id, version },
            )
        })
        .await?
        .expect("the secret still exists");
        assert_eq!(row.version, 2);
        let secret = crate::db::get_secret_by_name(db, "rot").await?.unwrap();
        assert_eq!(secret.current_version, 2);
        assert!(
            secret.operator_vetted,
            "an operator rotation vets the secret"
        );
        // Rotated payload opens with the version-bound AAD.
        use secrecy::ExposeSecret;
        let opened = keyset
            .open(
                &row.ciphertext,
                &row.nonce,
                &row.wrapped_dek,
                &row.kek_id,
                AadContext::SecretVersion {
                    secret_id,
                    version: 2,
                },
            )
            .unwrap();
        assert_eq!(opened.expose_secret(), b"v2");
        // Audit rows exist for create + rotate.
        let kinds: Vec<String> =
            sqlx::query_scalar("SELECT kind FROM audit_log WHERE secret_name = 'rot' ORDER BY id")
                .fetch_all(db)
                .await?;
        assert_eq!(kinds, vec!["secret-created", "secret-rotated"]);

        t.teardown().await;
        Ok(())
    }

    /// Addendum #19 ordering: a writer must not read the active KEK (seal)
    /// until it holds the shared advisory lock. With the exclusive side held —
    /// what `db::verify_no_references` does while it proves a KEK is
    /// unreferenced — the writer must still be parked, having sealed nothing.
    #[tokio::test]
    async fn sealing_waits_for_the_kek_advisory_lock() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let Some(t) = setup().await? else {
            return Ok(());
        };
        let db = &t.pool;

        // Stand-in for the retirement path: hold the exclusive lock.
        let mut retiring = db.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('keychute-kek'))")
            .execute(&mut *retiring)
            .await?;

        let sealed = Arc::new(AtomicBool::new(false));
        let flag = sealed.clone();
        let pool = db.clone();
        let keyset = test_keyset();
        let secret_id = Uuid::new_v4();
        let writer = tokio::spawn(async move {
            create_secret_with_version(
                &pool,
                StoreSecretParams {
                    secret_id,
                    name: "locked".into(),
                    description: String::new(),
                    max_tier: 0,
                    injection_kind: "bearer".into(),
                    injection_header: None,
                    injection_username: None,
                    seal: Box::new(move || {
                        flag.store(true, Ordering::SeqCst);
                        keyset.seal(
                            &SecretBox::new(b"v1".as_slice().into()),
                            AadContext::SecretVersion {
                                secret_id,
                                version: 1,
                            },
                        )
                    }),
                },
                "andrew",
            )
            .await
        });

        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !sealed.load(Ordering::SeqCst),
            "sealed before taking the KEK shared lock"
        );
        // Retirement finishes; the writer proceeds and seals under the lock.
        retiring.rollback().await?;
        writer.await??;
        assert!(sealed.load(Ordering::SeqCst));
        assert!(crate::db::get_secret_by_name(db, "locked").await?.is_some());

        t.teardown().await;
        Ok(())
    }

    /// Deleting a secret takes its versions and tags with it, revokes the live
    /// grants that were backed by it (with an audit row each), leaves a
    /// passthrough grant of the same name alone, and refuses outright once the
    /// secret has been rotated past the version the operator confirmed.
    #[tokio::test]
    async fn delete_secret_revokes_dependent_grants_and_binds_the_version() -> anyhow::Result<()> {
        let Some(t) = setup().await? else {
            return Ok(());
        };
        let db = &t.pool;
        let keyset = test_keyset();
        let ephemeral = EphemeralKek::generate();

        let secret_id = Uuid::new_v4();
        assert!(
            create_secret_with_version(
                db,
                StoreSecretParams {
                    secret_id,
                    name: "s1".into(),
                    description: String::new(),
                    max_tier: 2,
                    injection_kind: "bearer".into(),
                    injection_header: None,
                    injection_username: None,
                    seal: Box::new(|| keyset.seal(
                        &SecretBox::new(b"v1".as_slice().into()),
                        AadContext::SecretVersion {
                            secret_id,
                            version: 1,
                        },
                    )),
                },
                "andrew",
            )
            .await?
        );
        crate::db::set_secret_tags(db, secret_id, &["prod".to_owned()]).await?;

        // A stored-backed grant and a passthrough grant, both naming "s1".
        let stored_req =
            insert_pending(db, "s1", "d1", Utc::now() + Duration::seconds(600)).await?;
        let stored_grant = Uuid::new_v4();
        approve_request(
            db,
            stored_req.id,
            "andrew",
            stored_grant,
            &grant_params(Some(secret_id), None),
            None,
        )
        .await?;
        let pt_req = insert_pending(db, "s1", "d2", Utc::now() + Duration::seconds(600)).await?;
        let pt_grant = Uuid::new_v4();
        let pt = PassthroughPayload::seal(
            &ephemeral,
            pt_grant,
            &SecretBox::new(b"typed-in".as_slice().into()),
        )
        .unwrap();
        approve_request(
            db,
            pt_req.id,
            "andrew",
            pt_grant,
            &grant_params(None, Some(pt)),
            None,
        )
        .await?;

        // Confirming against a version that is no longer current writes
        // nothing at all.
        assert_eq!(
            delete_secret_audited(db, secret_id, 7, "andrew").await?,
            DeleteSecretOutcome::Stale
        );
        assert!(crate::db::get_secret_by_name(db, "s1").await?.is_some());
        assert!(
            !crate::db::get_grant(db, stored_grant)
                .await?
                .unwrap()
                .revoked
        );

        assert_eq!(
            delete_secret_audited(db, secret_id, 1, "andrew").await?,
            DeleteSecretOutcome::Deleted { grants_revoked: 1 }
        );
        assert!(crate::db::get_secret_by_name(db, "s1").await?.is_none());
        // Versions and tags cascade with the row.
        let versions: i64 =
            sqlx::query_scalar("SELECT count(*) FROM secret_versions WHERE secret_id = $1")
                .bind(secret_id)
                .fetch_one(db)
                .await?;
        assert_eq!(versions, 0);
        let tags: i64 = sqlx::query_scalar("SELECT count(*) FROM secret_tags WHERE secret_id = $1")
            .bind(secret_id)
            .fetch_one(db)
            .await?;
        assert_eq!(tags, 0);
        // The grant that could only have released these bytes is revoked; the
        // one carrying its own payload is untouched.
        assert!(
            crate::db::get_grant(db, stored_grant)
                .await?
                .unwrap()
                .revoked
        );
        let pt_row = crate::db::get_grant(db, pt_grant).await?.unwrap();
        assert!(!pt_row.revoked);
        assert!(pt_row.passthrough_ciphertext.is_some());
        // Audit: the deletion and the revocation it caused.
        let kinds: Vec<String> =
            sqlx::query_scalar("SELECT kind FROM audit_log WHERE secret_name = 's1' ORDER BY id")
                .fetch_all(db)
                .await?;
        assert!(
            kinds.contains(&kinds::SECRET_DELETED.to_owned()),
            "{kinds:?}"
        );
        assert!(
            kinds.contains(&kinds::GRANT_REVOKED.to_owned()),
            "{kinds:?}"
        );

        // Deleting again is a no-op, not an error.
        assert_eq!(
            delete_secret_audited(db, secret_id, 1, "andrew").await?,
            DeleteSecretOutcome::Stale
        );

        t.teardown().await;
        Ok(())
    }

    /// The other side of the deletion race (the lock covers the ordering where
    /// the approval gets there first; this is the ordering where the deletion
    /// already committed). An approval that would mint a stored-backed grant
    /// for a deleted secret must write NOTHING: such a grant could only ever
    /// return `payload-lost`, and it would sit on the grants page looking live.
    /// A passthrough approval for the same name is unaffected — its payload
    /// never came from the deleted row.
    #[tokio::test]
    async fn approving_after_the_secret_is_deleted_writes_nothing() -> anyhow::Result<()> {
        let Some(t) = setup().await? else {
            return Ok(());
        };
        let db = &t.pool;
        let keyset = test_keyset();
        let ephemeral = EphemeralKek::generate();

        let secret_id = Uuid::new_v4();
        assert!(
            create_secret_with_version(
                db,
                StoreSecretParams {
                    secret_id,
                    name: "s1".into(),
                    description: String::new(),
                    max_tier: 2,
                    injection_kind: "bearer".into(),
                    injection_header: None,
                    injection_username: None,
                    seal: Box::new(|| keyset.seal(
                        &SecretBox::new(b"v1".as_slice().into()),
                        AadContext::SecretVersion {
                            secret_id,
                            version: 1,
                        },
                    )),
                },
                "andrew",
            )
            .await?
        );
        let row = insert_pending(db, "s1", "race-1", Utc::now() + Duration::seconds(600)).await?;
        assert_eq!(
            delete_secret_audited(db, secret_id, 1, "andrew").await?,
            DeleteSecretOutcome::Deleted { grants_revoked: 0 }
        );

        // Stored-backed: refused, and the request stays pending so the operator
        // can decide again.
        assert_eq!(
            approve_request(
                db,
                row.id,
                "andrew",
                Uuid::new_v4(),
                &grant_params(Some(secret_id), None),
                None
            )
            .await?,
            ApproveOutcome::SecretGone
        );
        assert_eq!(
            crate::db::get_request(db, row.id).await?.unwrap().state,
            "pending"
        );

        // A REPLACEMENT under the same name does not resurrect the approval:
        // the decision was taken about bytes that no longer exist, and a client
        // deposit can claim a freed name (unvetted, at that). The check is on
        // the row's identity, not on "something called s1 exists".
        let replacement_id = Uuid::new_v4();
        assert!(
            create_secret_with_version(
                db,
                StoreSecretParams {
                    secret_id: replacement_id,
                    name: "s1".into(),
                    description: String::new(),
                    max_tier: 2,
                    injection_kind: "bearer".into(),
                    injection_header: None,
                    injection_username: None,
                    seal: Box::new(|| keyset.seal(
                        &SecretBox::new(b"someone-elses".as_slice().into()),
                        AadContext::SecretVersion {
                            secret_id: replacement_id,
                            version: 1,
                        },
                    )),
                },
                "someone-else",
            )
            .await?
        );
        assert_eq!(
            approve_request(
                db,
                row.id,
                "andrew",
                Uuid::new_v4(),
                &grant_params(Some(secret_id), None),
                None
            )
            .await?,
            ApproveOutcome::SecretGone
        );
        // A grant with no identity at all is refused too, rather than falling
        // back to "the name exists" — which the replacement now satisfies.
        assert_eq!(
            approve_request(
                db,
                row.id,
                "andrew",
                Uuid::new_v4(),
                &grant_params(None, None),
                None
            )
            .await?,
            ApproveOutcome::SecretGone
        );

        // Passthrough for the same name still works: it carries its own bytes.
        let g = Uuid::new_v4();
        let pt = PassthroughPayload::seal(
            &ephemeral,
            g,
            &SecretBox::new(b"typed-in".as_slice().into()),
        )
        .unwrap();
        assert_eq!(
            approve_request(db, row.id, "andrew", g, &grant_params(None, Some(pt)), None).await?,
            ApproveOutcome::Approved(g)
        );

        // A rotation that loses to the deletion reports it rather than raising
        // an internal error (the UI turns this into a 409).
        let rotated = rotate_secret_version(db, secret_id, "s1", "andrew", |version| {
            keyset.seal(
                &SecretBox::new(b"v2".as_slice().into()),
                AadContext::SecretVersion { secret_id, version },
            )
        })
        .await?;
        assert!(rotated.is_none());

        t.teardown().await;
        Ok(())
    }

    #[tokio::test]
    async fn list_past_requests_filters_orders_and_paginates() -> anyhow::Result<()> {
        let Some(t) = setup().await? else {
            return Ok(());
        };
        let db = &t.pool;
        let ephemeral = EphemeralKek::generate();
        let future = Utc::now() + Duration::seconds(600);

        // Live pending: must NEVER appear in any past-request query.
        let pending = insert_pending(db, "live-secret", "p-live", future).await?;

        // Swept expired (oldest resolution).
        let swept = insert_pending(
            db,
            "swept-secret",
            "p-swept",
            Utc::now() - Duration::seconds(120),
        )
        .await?;
        assert_eq!(crate::db::expire_stale(db).await?, 1);
        sqlx::query(
            "UPDATE access_requests SET resolved_at = now() - interval '30 minutes' WHERE id = $1",
        )
        .bind(swept.id)
        .execute(db)
        .await?;

        // Unswept expired: state is still 'pending' in DB, expires_at <= now().
        let unswept = insert_pending(
            db,
            "unswept-secret",
            "p-unswept",
            Utc::now() - Duration::minutes(20),
        )
        .await?;

        // Denied.
        let denied = insert_pending(db, "denied-secret", "p-denied", future).await?;
        assert!(crate::db::resolve_deny(db, denied.id, "andrew", "nope").await?);
        sqlx::query(
            "UPDATE access_requests SET resolved_at = now() - interval '10 minutes' WHERE id = $1",
        )
        .bind(denied.id)
        .execute(db)
        .await?;

        // Approved with substitution (requested "guessed-name", released "actual-secret").
        let approved = insert_pending(db, "guessed-name", "p-approved", future).await?;
        let g = Uuid::new_v4();
        let pt = PassthroughPayload::seal(&ephemeral, g, &SecretBox::new(b"val".as_slice().into()))
            .unwrap();
        let mut gp = grant_params(None, Some(pt));
        gp.secret_name = "actual-secret".into();
        assert_eq!(
            approve_request(db, approved.id, "andrew", g, &gp, None).await?,
            ApproveOutcome::Approved(g)
        );
        sqlx::query(
            "UPDATE access_requests SET resolved_at = now() - interval '1 minute' WHERE id = $1",
        )
        .bind(approved.id)
        .execute(db)
        .await?;

        // All past: newest first, excluding live pending.
        let all = list_past_requests(db, PastRequestFilter::All, 50, 0).await?;
        let all_ids: Vec<Uuid> = all.iter().map(|r| r.id).collect();
        assert_eq!(all_ids, vec![approved.id, denied.id, unswept.id, swept.id]);
        assert!(!all_ids.contains(&pending.id));

        // Approved carries both requested and substituted secret names.
        assert_eq!(all[0].state, "approved");
        assert_eq!(all[0].secret_name, "guessed-name");
        assert_eq!(
            all[0].released_secret_name.as_deref(),
            Some("actual-secret")
        );
        assert_eq!(all[0].resolved_by.as_deref(), Some("andrew"));

        // Denied carries deny_reason and no grant.
        assert_eq!(all[1].state, "denied");
        assert_eq!(all[1].deny_reason.as_deref(), Some("nope"));
        assert!(all[1].released_secret_name.is_none());

        // Unswept pending past expires_at is surfaced as 'expired' with
        // resolved_at = expires_at.
        assert_eq!(all[2].state, "expired");
        assert_eq!(all[2].resolved_at, unswept.expires_at);
        assert!(all[2].resolved_by.is_none());

        // Per-state filters.
        let only_approved = list_past_requests(db, PastRequestFilter::Approved, 50, 0).await?;
        assert_eq!(
            only_approved.iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![approved.id]
        );
        let only_denied = list_past_requests(db, PastRequestFilter::Denied, 50, 0).await?;
        assert_eq!(
            only_denied.iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![denied.id]
        );
        let only_expired = list_past_requests(db, PastRequestFilter::Expired, 50, 0).await?;
        assert_eq!(
            only_expired.iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![unswept.id, swept.id]
        );

        // Pagination via limit + offset.
        let page1 = list_past_requests(db, PastRequestFilter::All, 2, 0).await?;
        let page2 = list_past_requests(db, PastRequestFilter::All, 2, 2).await?;
        let page3 = list_past_requests(db, PastRequestFilter::All, 2, 4).await?;
        assert_eq!(
            page1.iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![approved.id, denied.id]
        );
        assert_eq!(
            page2.iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![unswept.id, swept.id]
        );
        assert!(page3.is_empty());

        t.teardown().await;
        Ok(())
    }

    #[tokio::test]
    async fn implicit_vetting_on_approval_and_tag_addition() -> anyhow::Result<()> {
        let Some(t) = setup().await? else {
            return Ok(());
        };
        let db = &t.pool;
        let keyset = test_keyset();
        let future = Utc::now() + Duration::seconds(600);

        let deposit = |name: &str| {
            let db = db.clone();
            let keyset = &keyset;
            let name = name.to_owned();
            async move {
                let id = Uuid::new_v4();
                let res = crate::db::create_secret_from_client(
                    &db,
                    StoreSecretParams {
                        secret_id: id,
                        name,
                        description: String::new(),
                        max_tier: 2,
                        injection_kind: "bearer".into(),
                        injection_header: None,
                        injection_username: None,
                        seal: Box::new(move || {
                            keyset.seal(
                                &SecretBox::new(b"deposited".as_slice().into()),
                                AadContext::SecretVersion {
                                    secret_id: id,
                                    version: 1,
                                },
                            )
                        }),
                    },
                    "k8s-agent",
                    crate::db::DepositRate {
                        max_per_window: 20,
                        window_hours: 1,
                    },
                )
                .await?;
                assert_eq!(res, crate::db::DepositOutcome::Created(id));
                Ok::<Uuid, anyhow::Error>(id)
            }
        };

        // 1. Approving a release of an unvetted stored secret vets it once.
        let s1 = deposit("dep-approve").await?;
        assert!(
            !crate::db::get_secret_by_name(db, "dep-approve")
                .await?
                .unwrap()
                .operator_vetted
        );

        let r1 = insert_pending(db, "dep-approve", "v-1", future).await?;
        let mut gp = grant_params(Some(s1), None);
        gp.secret_name = "dep-approve".into();
        let g1 = Uuid::new_v4();
        assert_eq!(
            approve_request(db, r1.id, "andrew", g1, &gp, None).await?,
            ApproveOutcome::Approved(g1)
        );
        assert!(
            crate::db::get_secret_by_name(db, "dep-approve")
                .await?
                .unwrap()
                .operator_vetted
        );

        // A second approval does not emit a second secret-vetted audit row.
        let r2 = insert_pending(db, "dep-approve", "v-2", future).await?;
        let g2 = Uuid::new_v4();
        assert_eq!(
            approve_request(db, r2.id, "andrew", g2, &gp, None).await?,
            ApproveOutcome::Approved(g2)
        );
        let vetted_rows: Vec<serde_json::Value> = sqlx::query_scalar(
            "SELECT detail FROM audit_log WHERE kind = $1 AND secret_name = 'dep-approve'",
        )
        .bind(kinds::SECRET_VETTED)
        .fetch_all(db)
        .await?;
        assert_eq!(vetted_rows.len(), 1);
        assert_eq!(vetted_rows[0]["via"], "approval");

        // 2. Editing settings without adding a tag keeps a deposit unvetted;
        // adding a tag vets it.
        let s2 = deposit("dep-tags").await?;
        assert_eq!(
            update_secret_settings_audited(
                db,
                s2,
                &SecretSettings {
                    description: "tightened".into(),
                    max_tier: 0,
                    injection_kind: "bearer".into(),
                    injection_header: None,
                    injection_username: None,
                    enabled: false,
                    tags: vec![],
                },
                "andrew",
            )
            .await?,
            UpdateSecretOutcome::Updated
        );
        assert!(
            !crate::db::get_secret_by_name(db, "dep-tags")
                .await?
                .unwrap()
                .operator_vetted,
            "disabling or editing without adding tags must not vet a deposit"
        );

        assert_eq!(
            update_secret_settings_audited(
                db,
                s2,
                &SecretSettings {
                    description: "tagged".into(),
                    max_tier: 2,
                    injection_kind: "bearer".into(),
                    injection_header: None,
                    injection_username: None,
                    enabled: true,
                    tags: vec!["prod".into()],
                },
                "andrew",
            )
            .await?,
            UpdateSecretOutcome::Updated
        );
        assert!(
            crate::db::get_secret_by_name(db, "dep-tags")
                .await?
                .unwrap()
                .operator_vetted
        );
        let tag_vetted: Vec<serde_json::Value> = sqlx::query_scalar(
            "SELECT detail FROM audit_log WHERE kind = $1 AND secret_name = 'dep-tags'",
        )
        .bind(kinds::SECRET_VETTED)
        .fetch_all(db)
        .await?;
        assert_eq!(tag_vetted.len(), 1);
        assert_eq!(tag_vetted[0]["via"], "tags");

        t.teardown().await;
        Ok(())
    }
}
