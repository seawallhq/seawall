//! The body of a call, its check against the settings, and the reading of the answer.

use checks::draft::Triple;
use model::chat::{Answer, Inputs, build, check_request_fields, parse};
use model::config::LocalRoute;
use model::filter::{ScopeValues, check as filter};
use model::pseudonym::Pseudonyms;
use model::schema::BadOutput;
use model::wire::MAX_PROMPT;
use model::{Reason, Route};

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

/// The advisory of `fixtures/draft_check_body.json`.
const ADVISORY: &str = "A \"crafted\" file in C:\\dir\tstops the café parser.\nFixed in 1.2-3.";

fn body(advisory: &str, max_output_tokens: u32) -> Vec<u8> {
    build(&Inputs {
        model: "gpt-oss-120b",
        max_output_tokens,
        pseudonyms: &Pseudonyms::new(Route::Local, &[]),
        advisory: filter(advisory, &ScopeValues::default(), "").expect("a clean text"),
    })
}

/// The fixture is a literal file. No test writes it, so a change of the body needs a change there.
#[test]
fn a_built_body_has_its_exact_bytes() {
    let expected = include_str!("fixtures/draft_check_body.json");
    let built = body(ADVISORY, 4096);
    assert_eq!(std::str::from_utf8(&built), Ok(expected));
    assert_eq!(body(ADVISORY, 4096), built);
}

#[test]
fn a_built_body_passes_the_check_of_its_settings_only() {
    assert_eq!(check(&body(ADVISORY, 4096)), Ok(()));
    assert_eq!(
        check(&body(ADVISORY, 4095)),
        Err(Reason::RequestFieldsInvalid)
    );
}

/// 24 KiB is the largest advisory of the design. JSON writes each quote as two bytes.
#[test]
fn the_largest_advisory_fits_into_a_prompt() {
    let built = body(&"\"".repeat(24 * 1024), 16_384);
    assert!(built.len() > 48 * 1024);
    assert!(built.len() as u64 <= MAX_PROMPT, "{} bytes", built.len());
}

const ITEM: &str = r#"{"package":"curl","distribution":"debian 13","fixed_version":"8.14.1-2"}"#;

/// The content of an answer with `count` times the same entry.
fn list(count: usize) -> String {
    format!(r#"{{"packages":[{}]}}"#, vec![ITEM; count].join(","))
}

/// The key `choices` of a reply whose first choice has the content.
fn choices(content: &str) -> String {
    let content = serde_json::to_string(content).expect("a text");
    format!(r#""choices":[{{"index":0,"message":{{"role":"assistant","content":{content}}}}}]"#)
}

const USAGE: &str = r#""usage":{"prompt_tokens":44,"completion_tokens":48}"#;
const MODEL: &str = r#""model":"gpt-oss-120b""#;

fn read(members: &[&str]) -> Answer {
    parse(format!("{{{}}}", members.join(",")).as_bytes())
}

fn answer(
    count: Option<usize>,
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
    model: Option<&str>,
) -> Answer {
    let triple = Triple {
        package: "curl".into(),
        distribution: "debian 13".into(),
        fixed_version: "8.14.1-2".into(),
    };
    Answer {
        packages: count.map(|count| vec![triple; count]).ok_or(BadOutput),
        input_tokens,
        output_tokens,
        model: model.map(str::to_string),
    }
}

#[test]
fn a_reply_of_the_runtime_gives_its_packages_counts_and_model() {
    let reply = r#"{
        "choices": [{
            "finish_reason": "stop",
            "index": 0,
            "message": {
                "role": "assistant",
                "reasoning_content": "The notice names two versions.",
                "content": " {\"packages\": [{\"package\": \"b\", \"distribution\": \"ubuntu 24.04\", \"fixed_version\": \"2\"}, {\"fixed_version\": \"1\", \"package\": \"a\", \"distribution\": \"debian 12\"}]}\n"
            }
        }],
        "created": 1766000000,
        "model": "gpt-oss-120b",
        "object": "chat.completion",
        "usage": {"completion_tokens": 48, "prompt_tokens": 44, "total_tokens": 92},
        "timings": {"prompt_ms": 1.5}
    }"#;
    let triple = |package: &str, distribution: &str, fixed_version: &str| Triple {
        package: package.into(),
        distribution: distribution.into(),
        fixed_version: fixed_version.into(),
    };
    assert_eq!(
        parse(reply.as_bytes()),
        Answer {
            packages: Ok(vec![
                triple("b", "ubuntu 24.04", "2"),
                triple("a", "debian 12", "1"),
            ]),
            input_tokens: Some(44),
            output_tokens: Some(48),
            model: Some("gpt-oss-120b".into()),
        }
    );
}

#[test]
fn an_answer_has_1_to_20_packages() {
    for count in [1, 20] {
        assert_eq!(
            read(&[&choices(&list(count)), USAGE, MODEL]),
            answer(Some(count), Some(44), Some(48), Some("gpt-oss-120b"))
        );
    }
}

#[test]
fn an_answer_of_another_form_is_bad_output_and_keeps_the_rest() {
    let refused = answer(None, Some(44), Some(48), Some("gpt-oss-120b"));
    let good = list(1);
    let item = |text: &str| format!(r#"{{"packages":[{text}]}}"#);
    for content in [
        // Not one JSON object.
        "",
        "The fixed version is 8.14.1-2.",
        "null",
        &format!("```json\n{good}\n```"),
        &good[..good.len() - 1],
        &format!("{good} Done."),
        &format!("{good}{good}"),
        &format!("[{good}]"),
        // Another list.
        &list(0),
        &list(21),
        "{}",
        r#"{"packages":null}"#,
        &format!(r#"{{"packages":{ITEM}}}"#),
        &format!(r#"{{"packages":[{ITEM}],"note":"x"}}"#),
        &format!(r#"{{"packages":[{ITEM}],"packages":[{ITEM}]}}"#),
        &format!("[[{ITEM}]]"),
        // Another entry.
        &item(r#"["curl","debian 13","8.14.1-2"]"#),
        &item(r#"{"package":"curl","distribution":"debian 13"}"#),
        &item(r#"{"package":"curl","distribution":"debian 13","fixed_version":null}"#),
        &item(r#"{"package":"curl","distribution":"debian 13","fixed_version":8}"#),
        &item(r#"{"package":"curl","distribution":"debian 13","fixed_version":"8","note":"x"}"#),
        &item(
            r#"{"package":"curl","package":"curl","distribution":"debian 13","fixed_version":"8"}"#,
        ),
        &item(r#"{"package":"curl","distribution":"debian 11","fixed_version":"8"}"#),
        &item(r#"{"package":"curl","distribution":"Debian 13","fixed_version":"8"}"#),
    ] {
        assert_eq!(
            read(&[&choices(content), USAGE, MODEL]),
            refused,
            "{content}"
        );
    }
    let twice = [choices(&good), choices(&good)].join(",");
    for members in [
        r#""x":0"#,
        r#""choices":null"#,
        r#""choices":[]"#,
        r#""choices":{}"#,
        r#""choices":[null]"#,
        r#""choices":[{}]"#,
        r#""choices":[{"message":null}]"#,
        r#""choices":[{"message":{"content":null}}]"#,
        r#""choices":[{"message":{"reasoning_content":"x"}}]"#,
        &twice,
    ] {
        assert_eq!(read(&[members, USAGE, MODEL]), refused, "{members}");
    }
    assert_eq!(BadOutput.to_string(), "bad_output");
}

#[test]
fn a_bad_count_or_model_name_changes_no_other_value() {
    let good = choices(&list(1));
    let name = Some("gpt-oss-120b");
    let nested = "[".repeat(30_000) + &"]".repeat(30_000);

    for (count, value) in [
        ("missing", String::new()),
        ("negative", r#","prompt_tokens":-1"#.into()),
        ("a text", r#","prompt_tokens":"44""#.into()),
        ("out of range", r#","prompt_tokens":1e999"#.into()),
        (
            "doubled",
            r#","prompt_tokens":44,"prompt_tokens":44"#.into(),
        ),
        ("nested", format!(r#","prompt_tokens":{nested}"#)),
    ] {
        let usage = format!(r#""usage":{{"completion_tokens":48{value}}}"#);
        assert_eq!(
            read(&[&good, &usage, MODEL]),
            answer(Some(1), None, Some(48), name),
            "{count}"
        );
    }
    let usage = r#""usage":{"prompt_tokens":44,"completion_tokens":null}"#;
    assert_eq!(
        read(&[&good, usage, MODEL]),
        answer(Some(1), Some(44), None, name)
    );

    let deep = format!(r#""usage":{nested}"#);
    let twice = [USAGE, USAGE].join(",");
    for usage in [r#""usage":5"#, r#""usage":null"#, r#""x":0"#, &twice, &deep] {
        assert_eq!(
            read(&[&good, usage, MODEL]),
            answer(Some(1), None, None, name)
        );
    }

    let deep = format!(r#""model":{nested}"#);
    let long = format!(r#""model":"{}""#, "m".repeat(257));
    let twice = [MODEL, MODEL].join(",");
    for model in [
        r#""x":0"#,
        r#""model":null"#,
        r#""model":"""#,
        r#""model":"a\u001bb""#,
        &long,
        &twice,
        &deep,
    ] {
        assert_eq!(
            read(&[&good, USAGE, model]),
            answer(Some(1), Some(44), Some(48), None)
        );
    }
}

#[test]
fn a_reply_that_is_not_one_json_object_gives_nothing() {
    let nothing = answer(None, None, None, None);
    let whole = format!("{{{},{USAGE},{MODEL}}}", choices(&list(1)));
    for reply in [
        "",
        "null",
        "<html>",
        &whole[..whole.len() - 1],
        &format!("[{whole}]"),
        &format!("{whole}{whole}"),
    ] {
        assert_eq!(parse(reply.as_bytes()), nothing, "{reply}");
    }
    assert_eq!(
        parse(b"{\"model\":\"gpt-oss-120b\",\"x\":\"\xff\"}"),
        nothing
    );
}
