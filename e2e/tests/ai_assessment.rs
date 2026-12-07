//! End-to-end tests for optional AI permission assessments.

use keychute_e2e::*;
use std::sync::{Arc, Mutex};
use std::time::Duration;

async fn start_fake_openai(
    fail: bool,
) -> anyhow::Result<(u16, Arc<Mutex<Vec<serde_json::Value>>>)> {
    let calls: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let calls_w = calls.clone();
    let app = axum::Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
            let calls = calls_w.clone();
            async move {
                calls.lock().unwrap().push(body);
                if fail {
                    return (
                        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                        axum::Json(serde_json::json!({"error": {"message": "upstream failure"}})),
                    );
                }
                (
                    axum::http::StatusCode::OK,
                    axum::Json(serde_json::json!({
                        "choices": [{
                            "finish_reason": "stop",
                            "message": {
                                "role": "assistant",
                                "content": "{\"request\":\"read plaintext secret my-deploy-key once via the CLI for 10 minutes (claimed purpose: seal into cluster).\",\"effects\":[\"AGENT_READABLE\",\"RELEASES_SECRET\",\"NOT_YET_STORED\",\"BROAD_SCOPE\"]}"
                            }
                        }]
                    })),
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.ok();
    });
    Ok((port, calls))
}

#[tokio::test(flavor = "multi_thread")]
async fn ai_assessment_persists_encrypted_and_renders_on_approval_ui() {
    let (openai_port, openai_calls) = start_fake_openai(false).await.unwrap();
    let env = TestEnv::spawn(SpawnOpts {
        extra_yaml: Some(format!(
            "openai:\n  base_url: \"http://127.0.0.1:{openai_port}/v1\"\n  api_key: \"sk-e2e\"\n"
        )),
        ..SpawnOpts::default()
    })
    .await
    .unwrap();

    // Create a pending request requiring human approval.
    let (status, body) = env
        .k8s()
        .create_request(cli_read_request(
            "ai-req-1",
            "my-deploy-key",
            600,
            "seal into cluster",
        ))
        .await
        .unwrap();
    assert_eq!(status, 201, "{body}");
    let request_id = body["request_id"].as_str().unwrap().to_owned();
    let rid: uuid::Uuid = request_id.parse().unwrap();

    // Wait for background AI assessment generation to commit.
    let (state, ct, kek_id): (Option<String>, Option<Vec<u8>>, Option<String>) =
        poll_until("assessment generated", Duration::from_secs(10), || async {
            let row: (Option<String>, Option<Vec<u8>>, Option<String>) = sqlx::query_as(
                "SELECT assessment_state, assessment_ciphertext, assessment_kek_id \
                 FROM access_requests WHERE id = $1",
            )
            .bind(rid)
            .fetch_one(&env.db)
            .await
            .ok()?;
            (row.0.as_deref() == Some("generated")).then_some(row)
        })
        .await;
    assert_eq!(state.as_deref(), Some("generated"));
    let ct = ct.expect("encrypted assessment ciphertext stored");
    assert_eq!(kek_id.as_deref(), Some("k1"));
    // Ciphertext must not contain plaintext assessment text.
    assert!(
        !String::from_utf8_lossy(&ct).contains("my-deploy-key"),
        "assessment must be encrypted at rest"
    );

    // OpenAI received the configured default model and reasoning_effort.
    let calls = openai_calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0]["model"], "gpt-6.1-terra");
    assert_eq!(calls[0]["reasoning_effort"], "low");

    // Approval page displays the AI permission request, canonical effect pills,
    // and model metadata.
    let page = env
        .ui_get(&format!("/ui/requests/{request_id}"))
        .await
        .unwrap();
    assert!(page.contains("Permission requested"), "{page}");
    assert!(
        page.contains("read plaintext secret my-deploy-key once via the CLI for 10 minutes"),
        "{page}"
    );
    assert!(page.contains("RELEASES SECRET"), "{page}");
    assert!(page.contains("AGENT READABLE"), "{page}");
    assert!(page.contains("NOT YET STORED"), "{page}");
    assert!(page.contains("Model gpt-6.1-terra"), "{page}");

    // Pushover keeps its server-vocabulary-only invariant (never leaks the
    // AI summary or client context).
    let forms = env.pushover_forms.lock().unwrap().clone();
    assert!(!forms.is_empty());
    for f in &forms {
        let msg = f.get("message").cloned().unwrap_or_default();
        assert!(
            !msg.contains("seal into cluster"),
            "push must not carry client context or AI summary: {msg}"
        );
        assert!(
            !msg.contains("my-deploy-key"),
            "push must not name unstored secret: {msg}"
        );
    }

    // Approve the request; the resolved detail page continues to show the assessment.
    env.approve(&request_id, &[("secret_value", "secret-val")])
        .await
        .unwrap();
    let resolved_page = env
        .ui_get(&format!("/ui/requests/{request_id}"))
        .await
        .unwrap();
    assert!(
        resolved_page
            .contains("read plaintext secret my-deploy-key once via the CLI for 10 minutes"),
        "{resolved_page}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn ai_assessment_failure_does_not_block_approval() {
    let (openai_port, _) = start_fake_openai(true).await.unwrap();
    let env = TestEnv::spawn(SpawnOpts {
        extra_yaml: Some(format!(
            "openai:\n  base_url: \"http://127.0.0.1:{openai_port}/v1\"\n  api_key: \"sk-e2e\"\n"
        )),
        ..SpawnOpts::default()
    })
    .await
    .unwrap();

    let (status, body) = env
        .k8s()
        .create_request(cli_read_request(
            "ai-fail-1",
            "fallback-secret",
            300,
            "test",
        ))
        .await
        .unwrap();
    assert_eq!(status, 201, "{body}");
    let request_id = body["request_id"].as_str().unwrap().to_owned();
    let rid: uuid::Uuid = request_id.parse().unwrap();

    poll_until("assessment failed", Duration::from_secs(10), || async {
        let state: Option<String> =
            sqlx::query_scalar("SELECT assessment_state FROM access_requests WHERE id = $1")
                .bind(rid)
                .fetch_one(&env.db)
                .await
                .ok()?;
        (state.as_deref() == Some("failed")).then_some(())
    })
    .await;

    // Approval page renders cleanly without an AI block, and approval succeeds.
    let page = env
        .ui_get(&format!("/ui/requests/{request_id}"))
        .await
        .unwrap();
    assert!(
        !page.contains("<section class=\"assessment-block\">"),
        "{page}"
    );
    assert!(!page.contains("Permission requested"), "{page}");
    env.approve(&request_id, &[("secret_value", "ok-value")])
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn auto_approved_request_skips_ai_assessment() {
    let (openai_port, openai_calls) = start_fake_openai(false).await.unwrap();
    let env = TestEnv::spawn(SpawnOpts {
        extra_yaml: Some(format!(
            "openai:\n  base_url: \"http://127.0.0.1:{openai_port}/v1\"\n  api_key: \"sk-e2e\"\n"
        )),
        ..SpawnOpts::default()
    })
    .await
    .unwrap();

    env.seed_secret("auto-api-token", "tok-123", "brokered", "bearer", "")
        .await
        .unwrap();
    env.create_policy(&[
        ("client_name", "family-assistant"),
        ("secret_name", "auto-api-token"),
        ("mechanism", "brokered"),
        ("outcome", "auto-approve"),
        ("origins", &format!("localhost:{}", env.upstream_port)),
        ("methods", "GET"),
        ("path_prefixes", "/v1"),
    ])
    .await
    .unwrap();

    let (status, body) = env
        .fa()
        .create_request(brokered_request(
            "auto-ai-1",
            "auto-api-token",
            "localhost",
            env.upstream_port,
            &["GET"],
            &["/v1"],
            60,
        ))
        .await
        .unwrap();
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["state"], "approved");

    // Give any hypothetical background task a moment; none should have run.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        openai_calls.lock().unwrap().is_empty(),
        "auto-approved requests must not call OpenAI"
    );
    let rid: uuid::Uuid = body["request_id"].as_str().unwrap().parse().unwrap();
    let state: Option<String> =
        sqlx::query_scalar("SELECT assessment_state FROM access_requests WHERE id = $1")
            .bind(rid)
            .fetch_one(&env.db)
            .await
            .unwrap();
    assert!(state.is_none());
}
