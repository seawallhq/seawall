//! The check of the body of a call against the settings.

use model::Reason;
use model::chat::check_request_fields;
use model::config::LocalRoute;

fn check(body: &[u8]) -> Result<(), Reason> {
    let route = LocalRoute {
        url: "http://127.0.0.1:8080/v1".into(),
        model: "gpt-oss-120b".into(),
        model_sha256: "0".repeat(64),
        model_path: None,
        api_key_file: None,
        timeout_seconds: 600,
        max_output_tokens: 4096,
    };
    check_request_fields(body, &route)
}

#[test]
fn a_body_with_the_values_of_the_settings_passes() {
    for body in [
        r#"{"model":"gpt-oss-120b","max_tokens":4096}"#,
        r#" { "max_tokens" : 4096, "model" : "gpt-oss-120b" } "#,
        r#"{"model":"gpt-oss-120b","messages":[{"role":"user","content":"é"}],"max_tokens":4096,"temperature":0.0,"response_format":{"type":"json_schema","n":2}}"#,
    ] {
        assert_eq!(check(body.as_bytes()), Ok(()), "{body}");
    }
    let nested = "[".repeat(30_000) + &"]".repeat(30_000);
    let body = format!(r#"{{"model":"gpt-oss-120b","max_tokens":4096,"x":{nested}}}"#);
    assert_eq!(check(body.as_bytes()), Ok(()));
}

#[test]
fn any_other_body_is_refused() {
    for body in [
        // Another model or another output limit.
        r#"{"model":"other","max_tokens":4096}"#,
        r#"{"model":"GPT-OSS-120B","max_tokens":4096}"#,
        r#"{"model":null,"max_tokens":4096}"#,
        r#"{"model":["gpt-oss-120b"],"max_tokens":4096}"#,
        r#"{"max_tokens":4096}"#,
        r#"{"model":"gpt-oss-120b","max_tokens":4095}"#,
        r#"{"model":"gpt-oss-120b","max_tokens":4097}"#,
        r#"{"model":"gpt-oss-120b","max_tokens":-1}"#,
        r#"{"model":"gpt-oss-120b","max_tokens":4096.0}"#,
        r#"{"model":"gpt-oss-120b","max_tokens":"4096"}"#,
        r#"{"model":"gpt-oss-120b","max_tokens":null}"#,
        r#"{"model":"gpt-oss-120b"}"#,
        // A key twice.
        r#"{"model":"other","model":"gpt-oss-120b","max_tokens":4096}"#,
        r#"{"model":"gpt-oss-120b","max_tokens":9999,"max_tokens":4096}"#,
        r#"{"model":"gpt-oss-120b","max_tokens":4096,"max_\u0074okens":9999}"#,
        // Other names of the limit, and a number of answers.
        r#"{"model":"gpt-oss-120b","max_tokens":4096,"max_completion_tokens":4096}"#,
        r#"{"model":"gpt-oss-120b","max_tokens":4096,"n_predict":-1}"#,
        r#"{"model":"gpt-oss-120b","max_tokens":4096,"n_cmpl":2}"#,
        r#"{"model":"gpt-oss-120b","max_tokens":4096,"n":2}"#,
        r#"{"model":"gpt-oss-120b","max_tokens":4096,"n":1}"#,
        r#"{"model":"gpt-oss-120b","max_tokens":4096,"max_completion_tokens":null}"#,
        r#"{"model":"gpt-oss-120b","max_tokens":4096,"n_predict":null}"#,
        r#"{"model":"gpt-oss-120b","max_tokens":4096,"n_cmpl":null}"#,
        r#"{"model":"gpt-oss-120b","max_tokens":4096,"n":null}"#,
        r#"{"model":"gpt-oss-120b","max_tokens":4096,"\u006e":2}"#,
        r#"{"model":"gpt-oss-120b","max_tokens":4096,"n_\u0070redict":9999}"#,
        // Not one JSON object.
        "",
        "null",
        "{",
        r#"["gpt-oss-120b",4096]"#,
        r#"["gpt-oss-120b",4096,false,false,false,false]"#,
        r#"{"model":"gpt-oss-120b","max_tokens":4096"#,
        r#"{"model":"gpt-oss-120b","max_tokens":4096} {}"#,
        r#"{"model":"gpt-oss-120b","max_tokens":4096}x"#,
        // An object that a `serde_json::Value` can read as its own content.
        r#"{"$serde_json::private::RawValue":"{\"model\":\"gpt-oss-120b\",\"max_tokens\":4096}"}"#,
    ] {
        assert_eq!(
            check(body.as_bytes()),
            Err(Reason::RequestFieldsInvalid),
            "{body}"
        );
    }
    let body = b"{\"model\":\"gpt-oss-120b\",\"max_tokens\":4096,\"x\":\"\xff\"}";
    assert_eq!(check(body), Err(Reason::RequestFieldsInvalid));
}
