//! Past-request views on `/ui/requests`: operators can inspect approved,
//! denied, and expired requests, filter by outcome, page through history, and
//! open any resolved request's detail page without cluttering the pending
//! decision queue.

use keychute_e2e::*;
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread")]
async fn past_requests_lists_filters_and_links_non_pending_requests() {
    let env = TestEnv::spawn(SpawnOpts::default()).await.unwrap();

    // Empty install: pending links to all past filters, and past shows empty.
    let pending_page = env.ui_get("/ui/requests").await.unwrap();
    for href in [
        "/ui/requests?state=past",
        "/ui/requests?state=approved",
        "/ui/requests?state=denied",
        "/ui/requests?state=expired",
    ] {
        assert!(
            pending_page.contains(&format!("href=\"{href}\"")),
            "pending page missing filter link {href}: {pending_page}"
        );
    }
    let empty_past = env.ui_get("/ui/requests?state=past").await.unwrap();
    assert!(empty_past.contains("No past requests yet."), "{empty_past}");

    // Seed stored secrets for normal + substituted approval.
    env.seed_secret("example-api-token", "tok-abc", "brokered", "bearer", "")
        .await
        .unwrap();
    env.seed_secret(
        "real-ssh-key",
        "ssh-key-bytes",
        "cooperating-client",
        "bearer",
        "",
    )
    .await
    .unwrap();

    // 1. Live pending request: stays in Pending, absent from Past.
    let (status, body) = env
        .fa()
        .create_request(brokered_request(
            "past-ui-pending",
            "example-api-token",
            "localhost",
            env.upstream_port,
            &["GET"],
            &["/v1"],
            600,
        ))
        .await
        .unwrap();
    assert_eq!(status, 201, "{body}");
    let pending_id = body["request_id"].as_str().unwrap().to_owned();

    // 2. Approved request (with substitution: requested "guessed-key", released "real-ssh-key").
    let (status, body) = env
        .k8s()
        .create_request(cli_read_request(
            "past-ui-approved",
            "guessed-key",
            300,
            "need ssh key",
        ))
        .await
        .unwrap();
    assert_eq!(status, 201, "{body}");
    let approved_id = body["request_id"].as_str().unwrap().to_owned();
    let approve_page = env
        .ui_get(&format!("/ui/requests/{approved_id}"))
        .await
        .unwrap();
    let sub_val = extract_option_value(&approve_page, "real-ssh-key")
        .expect("substitute option for real-ssh-key");
    env.approve(&approved_id, &[("substitute_secret", &sub_val)])
        .await
        .unwrap();

    // 3. Denied request.
    let (status, body) = env
        .k8s()
        .create_request(cli_read_request(
            "past-ui-denied",
            "denied-target",
            300,
            "please deny me",
        ))
        .await
        .unwrap();
    assert_eq!(status, 201, "{body}");
    let denied_id = body["request_id"].as_str().unwrap().to_owned();
    env.deny(&denied_id).await.unwrap();

    // 4. Expired request (unswept: expires_at moved into the past while state is still 'pending').
    let (status, body) = env
        .k8s()
        .create_request(cli_read_request(
            "past-ui-expired",
            "expired-target",
            300,
            "timed out",
        ))
        .await
        .unwrap();
    assert_eq!(status, 201, "{body}");
    let expired_id = body["request_id"].as_str().unwrap().to_owned();
    sqlx::query(
        "UPDATE access_requests SET expires_at = now() - interval '5 minutes' WHERE id = $1",
    )
    .bind(expired_id.parse::<Uuid>().unwrap())
    .execute(&env.db)
    .await
    .unwrap();

    // Pending view ONLY lists the live pending request (keeps extract_request_ids clean too).
    let pending_page = env.ui_get("/ui/requests").await.unwrap();
    assert_eq!(extract_request_ids(&pending_page), vec![pending_id.clone()]);

    // All-past view lists approved, denied, and expired — NOT the live pending request.
    let past_page = env.ui_get("/ui/requests?state=past").await.unwrap();
    let past_ids = extract_request_ids(&past_page);
    assert!(past_ids.contains(&approved_id), "{past_page}");
    assert!(past_ids.contains(&denied_id), "{past_page}");
    assert!(past_ids.contains(&expired_id), "{past_page}");
    assert!(!past_ids.contains(&pending_id), "{past_page}");
    // Substituted approval shows what was actually released and what was requested.
    assert!(past_page.contains("real-ssh-key"), "{past_page}");
    assert!(past_page.contains("requested "), "{past_page}");
    assert!(past_page.contains("guessed-key"), "{past_page}");
    assert!(past_page.contains("by andrew"), "{past_page}");

    // Individual outcome filters.
    let approved_page = env.ui_get("/ui/requests?state=approved").await.unwrap();
    assert_eq!(
        extract_request_ids(&approved_page),
        vec![approved_id.clone()]
    );

    let denied_page = env.ui_get("/ui/requests?state=denied").await.unwrap();
    assert_eq!(extract_request_ids(&denied_page), vec![denied_id.clone()]);

    let expired_page = env.ui_get("/ui/requests?state=expired").await.unwrap();
    assert_eq!(extract_request_ids(&expired_page), vec![expired_id.clone()]);

    // Clicking through to a resolved request links back to past requests and
    // shows Expired at for an unswept expired row.
    let expired_detail = env
        .ui_get(&format!("/ui/requests/{expired_id}"))
        .await
        .unwrap();
    assert!(expired_detail.contains("Expired at"), "{expired_detail}");
    assert!(
        expired_detail.contains(r#"href="/ui/requests?state=past""#),
        "{expired_detail}"
    );
    assert!(
        expired_detail.contains("timed out"),
        "retained client context still visible on resolved detail: {expired_detail}"
    );

    // Invalid filter / page return 400 cleanly.
    for bad in [
        "/ui/requests?state=bogus",
        "/ui/requests?state=past&page=0",
        "/ui/requests?state=past&page=abc",
    ] {
        let resp = env.operator().get(bad).send().await.unwrap();
        assert_eq!(resp.status(), 400, "GET {bad}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn past_requests_paginates_newest_first() {
    let env = TestEnv::spawn(SpawnOpts::default()).await.unwrap();

    // Insert 55 resolved requests with strictly increasing resolved_at so
    // page 1 holds the newest 50 and page 2 holds the oldest 5.
    let mut ids = Vec::new();
    for i in 0..55i64 {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO access_requests \
             (id, client_name, secret_name, mechanism, constraints, state, resolved_by, \
              created_at, resolved_at, expires_at, idem_client, idem_key, idem_mac) \
             VALUES ($1, 'k8s-agent', $2, 'cli-read', '{\"ttl_seconds\": 60}'::jsonb, \
                     'denied', 'operator', \
                     now() - make_interval(mins => $3), \
                     now() - make_interval(mins => $3), \
                     now() + interval '1 hour', \
                     'k8s-agent', $4, $5)",
        )
        .bind(id)
        .bind(format!("secret-{i:02}"))
        .bind((60 - i) as i32)
        .bind(format!("page-idem-{i}"))
        .bind(vec![0u8; 32])
        .execute(&env.db)
        .await
        .unwrap();
        ids.push(id.to_string());
    }

    let page1 = env.ui_get("/ui/requests?state=past").await.unwrap();
    let page1_ids = extract_request_ids(&page1);
    assert_eq!(page1_ids.len(), 50);
    assert_eq!(page1_ids[0], ids[54], "newest first");
    assert_eq!(page1_ids[49], ids[5]);
    assert!(
        page1.contains("href=\"/ui/requests?state=past&amp;page=2\""),
        "{page1}"
    );
    assert!(!page1.contains("← Newer"), "{page1}");

    let page2 = env.ui_get("/ui/requests?state=past&page=2").await.unwrap();
    let page2_ids = extract_request_ids(&page2);
    assert_eq!(page2_ids.len(), 5);
    assert_eq!(page2_ids[0], ids[4]);
    assert_eq!(page2_ids[4], ids[0], "oldest last");
    assert!(
        page2.contains("href=\"/ui/requests?state=past\""),
        "{page2}"
    );
    assert!(!page2.contains("Older →"), "{page2}");

    // Out-of-range page renders a friendly empty state with a Newer link.
    let page3 = env.ui_get("/ui/requests?state=past&page=3").await.unwrap();
    assert!(
        page3.contains("No more past requests on this page."),
        "{page3}"
    );
    assert!(page3.contains("← Newer"), "{page3}");
}
