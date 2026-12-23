//! The messages between the gateway and the model service, and their limits.

use std::io::{self, BufRead, BufReader, Cursor, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;

use model::wire::{
    Called, LocalStatus, MAX_ANSWER, MAX_DETAIL, MAX_HEADER, MAX_PROMPT, ModelFile, ReadError,
    Refused, Request, Response, Status, parse_request, parse_response, peer_uid, read_body,
    read_header, write_request, write_response,
};
use model::{Reason, Route};
use nix::unistd::Uid;
use serde_json::{Value, json};

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const FILE: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

/// Every reason with its name in a message.
const REASONS: [(Reason, &str); 15] = [
    (Reason::NotGateway, "not_gateway"),
    (Reason::LineTooLong, "line_too_long"),
    (Reason::MalformedRequest, "malformed_request"),
    (Reason::UnknownOperation, "unknown_operation"),
    (Reason::ConfigInvalid, "config_invalid"),
    (Reason::ModelOff, "model_off"),
    (Reason::RouteOff, "route_off"),
    (Reason::ConfigChanged, "config_changed"),
    (Reason::BodyTooLarge, "body_too_large"),
    (Reason::RequestFieldsInvalid, "request_fields_invalid"),
    (Reason::Busy, "busy"),
    (Reason::ModelDigestMismatch, "model_digest_mismatch"),
    (Reason::Unreachable, "unreachable"),
    (Reason::Timeout, "timeout"),
    (Reason::BadResponse, "bad_response"),
];

fn call(route: Route, body_bytes: u64) -> Request {
    Request::Call {
        route,
        config_sha256: DIGEST.into(),
        body_bytes,
    }
}

fn status() -> Status {
    Status {
        config_sha256: DIGEST.into(),
        local: LocalStatus {
            url: "http://127.0.0.1:8080/v1".into(),
            model: "gpt-oss-120b".into(),
            model_sha256: FILE.into(),
            model_file: Some(ModelFile::Matched),
            max_output_tokens: 4096,
            timeout_seconds: 600,
            busy: false,
        },
    }
}

fn called(body_bytes: u64) -> Called {
    Called {
        http_status: 200,
        elapsed_ms: 41230,
        body_bytes,
        truncated: false,
        model_file: ModelFile::NotChecked,
    }
}

fn request_bytes(request: &Request, body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    write_request(&mut bytes, request, body).expect("a request");
    bytes
}

fn response_bytes(response: &Response, body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    write_response(&mut bytes, response, body).expect("a response");
    bytes
}

/// The JSON of the header of a response.
fn header(response: &Response, body: &[u8]) -> Value {
    let bytes = response_bytes(response, body);
    let line = bytes.split(|byte| *byte == b'\n').next().expect("a line");
    serde_json::from_slice(line).expect("JSON")
}

/// The good object, and then the object with each change of `refused` in turn.
fn each_change(good: &Value, refused: &[(&str, Value)], valid: impl Fn(&str) -> bool) {
    assert!(valid(&good.to_string()), "{good}");
    for (pointer, value) in refused {
        let mut json = good.clone();
        *json.pointer_mut(pointer).expect(pointer) = value.clone();
        assert!(!valid(&json.to_string()), "{json}");
    }
}

/// Every object of `good` with one key removed, one key added and one key twice.
fn each_key(good: &Value, valid: impl Fn(&str) -> bool) {
    let text = good.to_string();
    for (key, value) in good.as_object().expect("an object") {
        let mut json = good.clone();
        json.as_object_mut().expect("an object").remove(key);
        assert!(!valid(&json.to_string()), "{json}");
        let twice = text.replacen('{', &format!("{{{}:{value},", json!(key)), 1);
        assert!(!valid(&twice), "{twice}");
    }
    let extra = text.replacen('{', r#"{"extra":1,"#, 1);
    assert!(!valid(&extra), "{extra}");
}

#[test]
fn a_header_has_a_limit() {
    let mut bytes = vec![b'a'; MAX_HEADER - 1];
    bytes.push(b'\n');
    let line = read_header(&mut bytes.as_slice()).expect("a header at the limit");
    assert_eq!(line.len(), MAX_HEADER - 1);

    bytes.insert(0, b'a');
    let mut endless = BufReader::new(io::repeat(b'a'));
    for error in [
        read_header(&mut bytes.as_slice()).expect_err("over the limit"),
        read_header(&mut endless).expect_err("no line feed"),
    ] {
        assert!(matches!(error, ReadError::TooLong), "{error}");
        assert_eq!(error.reason(), Some(Reason::LineTooLong));
    }

    // The parsers hold the same limit.
    let mut line = br#"{"op":"status"}"#.to_vec();
    line.resize(MAX_HEADER - 1, b' ');
    assert_eq!(parse_request(&line), Ok(Request::Status));
    line.push(b' ');
    assert_eq!(parse_request(&line), Err(Reason::LineTooLong));
    let mut line = br#"{"ok":true,"mode":"off","config_sha256":null}"#.to_vec();
    line.resize(MAX_HEADER - 1, b' ');
    assert!(parse_response(&line, &Request::Status).is_ok());
    line.push(b' ');
    assert!(parse_response(&line, &Request::Status).is_err());
}

#[test]
fn a_header_leaves_the_body_in_the_reader() {
    let body = b"first\nsecond";
    let request = call(Route::Local, body.len() as u64);
    let mut bytes = request_bytes(&request, body);
    bytes.extend_from_slice(b"rest");
    let mut reader = BufReader::with_capacity(3, bytes.as_slice());
    let line = read_header(&mut reader).expect("a header");
    assert_eq!(parse_request(&line), Ok(request));
    let read = read_body(&mut reader, body.len() as u64, MAX_PROMPT).expect("a body");
    assert_eq!(read, body);
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).expect("the rest");
    assert_eq!(rest, b"rest");
}

#[test]
fn a_message_that_is_cut_short() {
    let error = read_header(&mut &b""[..]).expect_err("no byte");
    assert!(matches!(error, ReadError::Closed), "{error}");
    assert_eq!(error.reason(), None);

    for error in [
        read_header(&mut &br#"{"op":"status"}"#[..]).expect_err("no line feed"),
        read_body(&mut &b"four"[..], 5, MAX_PROMPT).expect_err("one byte short"),
        read_body(&mut &b""[..], 5, MAX_PROMPT).expect_err("no body"),
        // The length that a header claims.
        read_body(&mut &b""[..], MAX_ANSWER, MAX_ANSWER).expect_err("no body"),
    ] {
        assert!(matches!(error, ReadError::Cut), "{error}");
        assert_eq!(error.reason(), Some(Reason::MalformedRequest));
    }
}

/// A connection whose time limit ran out.
struct Broken;

impl Read for Broken {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(ErrorKind::TimedOut.into())
    }
}

impl BufRead for Broken {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        Err(ErrorKind::TimedOut.into())
    }

    fn consume(&mut self, _: usize) {}
}

impl Write for Broken {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(ErrorKind::TimedOut.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn an_error_of_the_connection_is_passed_on() {
    let mut after_some = Cursor::new(b"{\"op\"").chain(Broken);
    for error in [
        read_header(&mut Broken).expect_err("a header"),
        read_header(&mut after_some).expect_err("a header"),
        read_body(&mut Broken, 1, MAX_PROMPT).expect_err("a body"),
    ] {
        assert_eq!(error.reason(), None);
        assert!(matches!(error, ReadError::Io(error) if error.kind() == ErrorKind::TimedOut));
    }
    let error = write_request(&mut Broken, &Request::Status, b"").expect_err("a request");
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    let response = Response::refused(Reason::Busy, None);
    let error = write_response(&mut Broken, &response, b"").expect_err("a response");
    assert_eq!(error.kind(), ErrorKind::TimedOut);
}

/// The gateway's end of a connection to a service that refuses a call from its header. The service
/// answers and closes its end after the first write, before the body arrives.
struct RefusedEarly {
    gateway: UnixStream,
    service: Option<UnixStream>,
}

impl Write for RefusedEarly {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.gateway.write(bytes)?;
        if let Some(mut service) = self.service.take() {
            let line = read_header(&mut BufReader::new(&service)).expect("a header");
            assert_eq!(parse_request(&line), Ok(call(Route::Local, 4)));
            let response = Response::refused(Reason::ConfigChanged, None);
            write_response(&mut service, &response, b"").expect("a response");
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.gateway.flush()
    }
}

#[test]
fn a_refusal_before_the_body_can_still_be_read() {
    let (gateway, service) = UnixStream::pair().expect("a connection");
    let mut connection = RefusedEarly {
        gateway,
        service: Some(service),
    };
    let request = call(Route::Local, 4);
    let error = write_request(&mut connection, &request, b"body").expect_err("a closed connection");
    assert!(
        matches!(
            error.kind(),
            ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
        ),
        "{error}"
    );
    let line = read_header(&mut BufReader::new(&connection.gateway)).expect("a header");
    assert_eq!(
        parse_response(&line, &request),
        Ok(Response::refused(Reason::ConfigChanged, None))
    );
}

#[test]
fn a_body_has_a_limit() {
    assert_eq!((MAX_PROMPT, MAX_ANSWER), (65536, 262_144));
    for limit in [MAX_PROMPT, MAX_ANSWER] {
        let mut reader = io::repeat(b'a');
        let body = read_body(&mut reader, limit, limit).expect("a body at the limit");
        assert_eq!(body.len() as u64, limit);
        // The error is not the one of the connection, so nothing was read.
        let error = read_body(&mut Broken, limit + 1, limit).expect_err("over the limit");
        assert!(matches!(error, ReadError::TooLarge), "{error}");
        assert_eq!(error.reason(), Some(Reason::BodyTooLarge));
    }
}

#[test]
fn requests_have_one_form() {
    assert_eq!(
        request_bytes(&Request::Status, b""),
        b"{\"op\":\"status\"}\n"
    );
    let text = format!(
        "{{\"op\":\"call\",\"route\":\"local\",\"config_sha256\":\"{DIGEST}\",\"body_bytes\":4}}\nbody"
    );
    let request = call(Route::Local, 4);
    assert_eq!(request_bytes(&request, b"body"), text.as_bytes());
    // The service answers these two with a reason of its own, after it read its settings.
    for request in [call(Route::Hosted, 4), call(Route::Local, MAX_PROMPT + 1)] {
        let Request::Call {
            route, body_bytes, ..
        } = &request
        else {
            panic!("not a call");
        };
        let line = json!({"op": "call", "route": route, "config_sha256": DIGEST, "body_bytes": body_bytes});
        assert_eq!(parse_request(line.to_string().as_bytes()), Ok(request));
    }
}

#[test]
fn malformed_requests() {
    let malformed = |line: &[u8]| {
        let text = String::from_utf8_lossy(line);
        assert_eq!(parse_request(line), Err(Reason::MalformedRequest), "{text}");
    };
    for line in [
        "",
        "status",
        "null",
        "{",
        "{}",
        r#"["status"]"#,
        r#"["call","local"]"#,
        r#"{"op":1}"#,
        r#"{"op":null}"#,
        r#"{"op":["status"]}"#,
        r#"{"op":"status"} {}"#,
        r#"{"op":"status"}x"#,
        r#"{"op":"other","op":"status"}"#,
        r#"{"op":"other","op":"other"}"#,
    ] {
        malformed(line.as_bytes());
    }
    malformed(b"{\"op\":\"other\",\"x\":\"\xff\"}");
    for line in [
        r#"{"op":"other"}"#,
        r#"{"op":""}"#,
        r#"{"op":"Status"}"#,
        r#"{"op":"other","extra":1}"#,
    ] {
        assert_eq!(
            parse_request(line.as_bytes()),
            Err(Reason::UnknownOperation),
            "{line}"
        );
    }

    let valid = |line: &str| match parse_request(line.as_bytes()) {
        Ok(_) => true,
        Err(reason) => {
            assert_eq!(reason, Reason::MalformedRequest, "{line}");
            false
        }
    };
    each_key(&json!({"op": "status"}), valid);
    let good = json!({"op": "call", "route": "local", "config_sha256": DIGEST, "body_bytes": 1});
    each_key(&good, valid);
    let refused = [
        ("/route", json!("other")),
        ("/route", json!("Local")),
        ("/route", json!(null)),
        ("/route", json!({"local": null})),
        ("/config_sha256", json!(null)),
        ("/config_sha256", json!("")),
        ("/config_sha256", json!(DIGEST.to_uppercase())),
        ("/config_sha256", json!(&DIGEST[1..])),
        ("/body_bytes", json!(0)),
        ("/body_bytes", json!(-1)),
        ("/body_bytes", json!(1.0)),
        ("/body_bytes", json!("1")),
        ("/body_bytes", json!(null)),
    ];
    each_change(&good, &refused, valid);
    let line = good.to_string().replace(":1,", ":18446744073709551616,");
    assert!(line.contains("18446744073709551616"));
    malformed(line.as_bytes());
}

#[test]
fn responses_have_one_form() {
    let text = |response: &Response, body: &[u8]| {
        String::from_utf8(response_bytes(response, body)).expect("UTF-8")
    };
    let off = |config_sha256| Response::Off { config_sha256 };
    assert_eq!(
        text(&off(None), b""),
        "{\"ok\":true,\"mode\":\"off\",\"config_sha256\":null}\n"
    );
    assert_eq!(
        text(&off(Some(DIGEST.into())), b""),
        format!("{{\"ok\":true,\"mode\":\"off\",\"config_sha256\":\"{DIGEST}\"}}\n")
    );
    assert_eq!(
        text(&Response::Status(status()), b""),
        format!(
            "{{\"ok\":true,\"mode\":\"local\",\"default_route\":\"local\",\"config_sha256\":\"{DIGEST}\",\
             \"local\":{{\"url\":\"http://127.0.0.1:8080/v1\",\"model\":\"gpt-oss-120b\",\
             \"model_sha256\":\"{FILE}\",\"model_file\":\"matched\",\"max_output_tokens\":4096,\
             \"timeout_seconds\":600,\"busy\":false}},\"hosted\":null}}\n"
        )
    );
    assert_eq!(
        text(&Response::Called(called(2)), b"{}"),
        "{\"ok\":true,\"http_status\":200,\"elapsed_ms\":41230,\"body_bytes\":2,\"truncated\":false,\
         \"model_file\":\"not_checked\",\"cost_microusd\":0,\"cost_source\":\"none\"}\n{}"
    );
    assert_eq!(
        text(&Response::refused(Reason::NotGateway, None), b""),
        "{\"ok\":false,\"error\":\"not_gateway\",\"detail\":null}\n"
    );
    assert_eq!(
        text(
            &Response::refused(Reason::ConfigInvalid, Some("local.url")),
            b""
        ),
        "{\"ok\":false,\"error\":\"config_invalid\",\"detail\":\"local.url\"}\n"
    );
}

#[test]
fn responses_round_trip() {
    let ask = Request::Status;
    let send = call(Route::Local, 4);
    let mut unchecked = status();
    unchecked.local.model_file = None;
    unchecked.local.busy = true;
    let mut cut = called(MAX_ANSWER);
    cut.truncated = true;
    cut.model_file = ModelFile::Matched;
    let answer = vec![b'a'; MAX_ANSWER as usize];
    for (request, response, body) in [
        (
            &ask,
            Response::Off {
                config_sha256: None,
            },
            &[][..],
        ),
        (&ask, Response::Status(status()), &[]),
        (&ask, Response::Status(unchecked), &[]),
        (
            &ask,
            Response::refused(Reason::ConfigInvalid, Some("mode")),
            &[],
        ),
        (&send, Response::Called(called(0)), &[]),
        (&send, Response::Called(cut), &answer),
        (&send, Response::refused(Reason::Busy, None), &[]),
    ] {
        let bytes = response_bytes(&response, body);
        let mut reader = bytes.as_slice();
        let line = read_header(&mut reader).expect("a header");
        assert_eq!(parse_response(&line, request), Ok(response));
        assert_eq!(reader, body);
    }
}

#[test]
fn the_reasons_are_a_closed_list() {
    for (reason, name) in REASONS {
        let line = json!({"ok": false, "error": name, "detail": null}).to_string();
        let response = Response::refused(reason, None);
        assert_eq!(
            parse_response(line.as_bytes(), &Request::Status),
            Ok(response.clone())
        );
        assert_eq!(header(&response, b"")["error"], name);
    }
}

#[test]
fn refused_responses() {
    let ask = Request::Status;
    let send = call(Route::Local, 1);
    let valid = |request| move |line: &str| parse_response(line.as_bytes(), request).is_ok();

    let refusal = header(&Response::refused(Reason::Busy, None), b"");
    for request in [&ask, &send] {
        for line in ["", "null", "{}", "[true]", r#"{"ok":1}"#] {
            assert!(!valid(request)(line), "{line}");
        }
        let line = format!("{refusal} {{}}");
        assert!(!valid(request)(&line), "{line}");
        each_key(&refusal, valid(request));
        let refused = [
            ("/ok", json!(true)),
            ("/error", json!("no_spend_cap")),
            ("/error", json!(null)),
            ("/error", json!({"busy": null})),
            ("/detail", json!(1)),
            ("/detail", json!("a".repeat(MAX_DETAIL + 1))),
        ];
        each_change(&refusal, &refused, valid(request));
    }

    let off = json!({"ok": true, "mode": "off", "config_sha256": null});
    each_key(&off, valid(&ask));
    let refused = [
        ("/mode", json!("local")),
        ("/mode", json!("hosted-and-local")),
        ("/config_sha256", json!("0")),
    ];
    each_change(&off, &refused, valid(&ask));
    assert!(!valid(&send)(&off.to_string()));

    let good = header(&Response::Status(status()), b"");
    each_key(&good, valid(&ask));
    assert!(!valid(&send)(&good.to_string()));
    let refused = [
        ("/ok", json!(false)),
        ("/mode", json!("off")),
        ("/mode", json!("hosted-and-local")),
        ("/default_route", json!("hosted")),
        ("/default_route", json!(null)),
        ("/default_route", json!({"local": null})),
        ("/config_sha256", json!(null)),
        ("/config_sha256", json!(DIGEST.to_uppercase())),
        ("/hosted", json!({})),
        ("/hosted", json!([])),
        ("/hosted", json!(false)),
        ("/local", json!(null)),
        // The values of the table, by position.
        (
            "/local",
            json!(["http://127.0.0.1:8080/v1", "m", FILE, null, 1, 1, false]),
        ),
        ("/local/url", json!("http://localhost:8080/v1")),
        ("/local/url", json!("http://192.0.2.1:8080/v1")),
        ("/local/url", json!("https://127.0.0.1:8080/v1")),
        ("/local/model", json!("")),
        ("/local/model", json!("a\nb")),
        ("/local/model", json!("m".repeat(257))),
        ("/local/model_sha256", json!("0")),
        ("/local/model_file", json!("remote")),
        ("/local/model_file", json!({"matched": null})),
        ("/local/max_output_tokens", json!(0)),
        ("/local/max_output_tokens", json!(16385)),
        ("/local/max_output_tokens", json!(1.0)),
        ("/local/timeout_seconds", json!(0)),
        ("/local/timeout_seconds", json!(901)),
        ("/local/busy", json!(null)),
    ];
    each_change(&good, &refused, valid(&ask));
    each_key(&good["local"], |local| {
        let line = good.to_string();
        let line = line.replacen(&good["local"].to_string(), local, 1);
        valid(&ask)(&line)
    });

    let good = header(&Response::Called(called(1)), b"a");
    each_key(&good, valid(&send));
    assert!(!valid(&ask)(&good.to_string()));
    let refused = [
        ("/ok", json!(false)),
        ("/http_status", json!(99)),
        ("/http_status", json!(600)),
        ("/elapsed_ms", json!(-1)),
        ("/elapsed_ms", json!(1.5)),
        ("/body_bytes", json!(MAX_ANSWER + 1)),
        ("/body_bytes", json!(-1)),
        ("/truncated", json!("no")),
        ("/model_file", json!(null)),
        ("/model_file", json!("remote")),
        ("/cost_microusd", json!(1)),
        ("/cost_source", json!("reported")),
        ("/cost_source", json!(null)),
    ];
    each_change(&good, &refused, valid(&send));
}

#[test]
fn the_largest_messages_fit() {
    // JSON writes a quotation mark with two bytes.
    let mut largest = status();
    largest.local.url = format!("http://127.0.0.1/{}/v1", "a".repeat(256 - 20));
    largest.local.model = "\"".repeat(256);
    largest.local.model_file = Some(ModelFile::NotChecked);
    let mut last = called(MAX_ANSWER);
    last.elapsed_ms = u64::MAX;
    // JSON writes this character with six bytes, the most of any character.
    let detail = "\u{1}".repeat(MAX_DETAIL);
    let answer = vec![b'a'; MAX_ANSWER as usize];
    for (request, response, body) in [
        (Request::Status, Response::Status(largest), &[][..]),
        (call(Route::Local, 1), Response::Called(last), &answer),
        (
            Request::Status,
            Response::refused(Reason::ModelDigestMismatch, Some(&detail)),
            &[],
        ),
    ] {
        let bytes = response_bytes(&response, body);
        let line = read_header(&mut bytes.as_slice()).expect("a header");
        assert_eq!(parse_response(&line, &request), Ok(response));
    }
}

#[test]
fn a_long_detail_is_cut_at_a_character() {
    let long = "é".repeat(MAX_DETAIL + 1);
    let Response::Refused(refused) = Response::refused(Reason::Busy, Some(&long)) else {
        panic!("not a refusal");
    };
    assert_eq!(refused.detail, Some("é".repeat(MAX_DETAIL)));
}

#[test]
fn a_message_that_the_other_side_refuses_is_not_written() {
    let long = Response::Refused(Refused {
        reason: Reason::Busy,
        detail: Some("é".repeat(MAX_DETAIL + 1)),
    });
    let mut wide = status();
    wide.local.model = "a".repeat(MAX_HEADER);
    let with_digest = |config_sha256: &str| Request::Call {
        route: Route::Local,
        config_sha256: config_sha256.into(),
        body_bytes: 4,
    };
    let with_status = |http_status| {
        Response::Called(Called {
            http_status,
            ..called(4)
        })
    };
    let prompt = vec![b'a'; MAX_PROMPT as usize + 1];
    let answer = vec![b'a'; MAX_ANSWER as usize + 1];
    let requests = [
        (Request::Status, &b"body"[..]),
        (call(Route::Local, 5), b"body"),
        (call(Route::Local, 3), b"body"),
        (call(Route::Local, MAX_PROMPT + 1), &prompt),
        (call(Route::Local, 0), b""),
        (with_digest("x"), b"body"),
        (with_digest(&DIGEST.to_uppercase()), b"body"),
    ];
    let responses = [
        (long, &b""[..]),
        (Response::Status(wide), b""),
        (with_status(99), b"body"),
        (with_status(600), b"body"),
        (Response::Status(status()), b"body"),
        (Response::refused(Reason::Busy, None), b"body"),
        (Response::Called(called(5)), b"body"),
        (Response::Called(called(MAX_ANSWER + 1)), &answer),
    ];
    let mut out = Vec::new();
    let errors = requests
        .iter()
        .map(|(request, body)| write_request(&mut out, request, body))
        .collect::<Vec<_>>()
        .into_iter()
        .chain(
            responses
                .iter()
                .map(|(response, body)| write_response(&mut out, response, body)),
        )
        .collect::<Vec<_>>();
    for error in errors {
        assert_eq!(error.expect_err("refused").kind(), ErrorKind::InvalidInput);
    }
    assert!(out.is_empty());

    for http_status in [100, 599] {
        let response = with_status(http_status);
        let bytes = response_bytes(&response, b"body");
        let line = read_header(&mut bytes.as_slice()).expect("a header");
        assert_eq!(parse_response(&line, &call(Route::Local, 1)), Ok(response));
    }
}

#[test]
fn the_caller_is_the_user_at_the_other_end() {
    let (one, _other) = UnixStream::pair().expect("a pair of sockets");
    assert_eq!(peer_uid(&one).expect("a user"), Uid::current().as_raw());
}
