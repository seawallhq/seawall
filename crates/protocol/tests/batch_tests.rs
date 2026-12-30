//! The input rules and the output framing of `inspect batch` in `protocol::batch`: each
//! refusal of the input at its edge, and the round trip of the header framing for every status.

use protocol::batch::{
    BEFORE_SCAN_SECONDS, BatchError, DEADLINE_SECONDS, EntryStatus, FramingError, MAX_BYTES,
    MAX_LINES, check_input, header, line_reason, parse_output, split_lines, words,
};

fn lines(n: usize) -> Vec<u8> {
    "pending\n".repeat(n).into_bytes()
}

#[test]
fn the_limits() {
    assert_eq!(MAX_LINES, 512);
    assert_eq!(MAX_BYTES, 65_536);
    assert_eq!((DEADLINE_SECONDS, BEFORE_SCAN_SECONDS), (400, 120));
}

#[test]
fn the_line_count_at_its_edge() {
    assert_eq!(split_lines(&lines(512)).unwrap().len(), 512);
    assert_eq!(split_lines(&lines(513)), Err(BatchError::TooManyLines));
    // The last line without its line feed is still a line.
    let mut no_feed = lines(512);
    no_feed.extend_from_slice(b"pending");
    assert_eq!(split_lines(&no_feed), Err(BatchError::TooManyLines));
}

#[test]
fn the_size_at_its_edge() {
    // One line of 65,535 bytes and its line feed.
    let mut input = vec![b'a'; MAX_BYTES - 1];
    input.push(b'\n');
    assert_eq!(split_lines(&input).unwrap().len(), 1);
    input.push(b'a');
    assert_eq!(split_lines(&input), Err(BatchError::TooBig));
    // The size comes before UTF-8.
    let not_utf8 = vec![0xff; MAX_BYTES + 1];
    assert_eq!(split_lines(&not_utf8), Err(BatchError::TooBig));
}

#[test]
fn the_whole_input_refusals() {
    assert_eq!(split_lines(b""), Err(BatchError::Empty));
    assert_eq!(split_lines(b"pending\n\xff\n"), Err(BatchError::NotUtf8));
    // UTF-8 comes before the line count.
    let mut many = lines(600);
    many.push(0xff);
    assert_eq!(split_lines(&many), Err(BatchError::NotUtf8));
}

#[test]
fn a_last_line_with_or_without_its_line_feed() {
    let want = vec![vec!["os_release"], vec!["account_state", "root"]];
    assert_eq!(
        split_lines(b"os_release\naccount_state root\n").unwrap(),
        want
    );
    assert_eq!(
        split_lines(b"os_release\naccount_state root").unwrap(),
        want
    );
    assert_eq!(check_input(b"pending").unwrap(), ["pending"]);
}

#[test]
fn the_spacing_refusals() {
    let cases: [(&[u8], usize); 9] = [
        (b"\n", 1),
        (b"pending\n\n", 2),
        (b"pending\n\npending\n", 2),
        (b"account_state  root\n", 1),
        (b" pending\n", 1),
        (b"pending \n", 1),
        (b"pending\naccount_state\troot\n", 2),
        (b"pending\r\n", 1),
        (b"os_release\npending\nlistening 22\r", 3),
    ];
    for (input, line) in cases {
        assert_eq!(
            split_lines(input),
            Err(BatchError::Spacing { line }),
            "{input:?}"
        );
    }
    assert_eq!(words("listening 22", 4).unwrap(), ["listening", "22"]);
    assert_eq!(words("", 4), Err(BatchError::Spacing { line: 4 }));
}

#[test]
fn the_reasons() {
    let cases = [
        (BatchError::Unreadable, "the batch cannot be read"),
        (BatchError::TooBig, "the batch is over 65536 bytes"),
        (BatchError::NotUtf8, "the batch is not UTF-8"),
        (BatchError::Empty, "the batch is empty"),
        (BatchError::TooManyLines, "the batch is over 512 lines"),
        (
            BatchError::Spacing { line: 7 },
            "batch line 7: the line is not words separated by one space",
        ),
    ];
    for (error, want) in cases {
        assert_eq!(error.reason(), want);
    }
    assert_eq!(
        line_reason(2, "the port is not valid"),
        "batch line 2: the port is not valid"
    );
}

#[test]
fn the_header_line() {
    assert_eq!(header(1, EntryStatus::Ok, 9), "#seawall 1 0 9\n");
    assert_eq!(header(2, EntryStatus::Cannot, 40), "#seawall 2 1 40\n");
    assert_eq!(header(3, EntryStatus::Refused, 28), "#seawall 3 64 28\n");
    assert_eq!(
        header(512, EntryStatus::Skipped, 0),
        "#seawall 512 skipped 0\n"
    );
    let words: Vec<&str> = EntryStatus::ALL.iter().map(|s| s.word()).collect();
    assert_eq!(words, ["0", "1", "64", "skipped"]);
    for status in EntryStatus::ALL {
        assert_eq!(EntryStatus::from_word(status.word()), Some(status));
    }
    assert_eq!(EntryStatus::from_word("2"), None);
}

/// Writes the entries as the helper does: header, bytes, line feed.
fn frame(entries: &[(EntryStatus, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, (status, bytes)) in entries.iter().enumerate() {
        out.extend_from_slice(header(i + 1, *status, bytes.len()).as_bytes());
        out.extend_from_slice(bytes);
        out.push(b'\n');
    }
    out
}

#[test]
fn the_round_trip() {
    let entries: [(EntryStatus, &[u8]); 6] = [
        (EntryStatus::Ok, b"debian 13"),
        (
            EntryStatus::Cannot,
            b"seawall-helper: cannot read pending: systemctl list-units failed",
        ),
        (EntryStatus::Refused, b"seawall-helper: unknown fact"),
        (EntryStatus::Skipped, b""),
        // A multi-line value, and a value that holds a header line.
        (EntryStatus::Ok, b"p1\n#seawall 6 0 2\np2"),
        // A zero length with status 0.
        (EntryStatus::Ok, b""),
    ];
    let out = frame(&entries);
    let parsed = parse_output(&out).unwrap();
    assert_eq!(parsed.len(), entries.len());
    for (i, (entry, (status, bytes))) in parsed.iter().zip(&entries).enumerate() {
        assert_eq!(entry.index, i + 1);
        assert_eq!(entry.status, *status);
        assert_eq!(entry.bytes, *bytes);
    }
    assert_eq!(parse_output(b"").unwrap(), []);
}

#[test]
fn the_framing_refusals() {
    let good = frame(&[(EntryStatus::Ok, b"debian 13"), (EntryStatus::Ok, b"none")]);
    assert!(parse_output(&good).is_ok());
    let cases: [(&[u8], FramingError); 13] = [
        (
            b"#seawall 2 0 4\nnone\n",
            FramingError::IndexOrder { entry: 1 },
        ),
        (
            b"#seawall 1 0 4\nnone\n#seawall 1 0 4\nnone\n",
            FramingError::IndexOrder { entry: 2 },
        ),
        (
            b"#seawall 01 0 4\nnone\n",
            FramingError::IndexOrder { entry: 1 },
        ),
        (
            b"#seawall 1 2 4\nnone\n",
            FramingError::UnknownStatus { entry: 1 },
        ),
        (
            b"#seawall 1 Skipped 0\n\n",
            FramingError::UnknownStatus { entry: 1 },
        ),
        (
            b"#seawall 1 0 04\nnone\n",
            FramingError::BadLength { entry: 1 },
        ),
        (
            b"#seawall 1 0 +4\nnone\n",
            FramingError::BadLength { entry: 1 },
        ),
        (
            b"#seawall 1 skipped 4\nnone\n",
            FramingError::BadLength { entry: 1 },
        ),
        (
            b"#seawall 1 0 9\nnone\n",
            FramingError::PastEnd { entry: 1 },
        ),
        (
            b"#seawall 1 0 4\nnone",
            FramingError::MissingLineFeed { entry: 1 },
        ),
        (
            b"#seawall 1 0 3\nnone\n",
            FramingError::MissingLineFeed { entry: 1 },
        ),
        (b"#seawall 1 0 4", FramingError::BadHeader { entry: 1 }),
        (
            b"#seawall 1 0 4\nnone\nseawall 2 0 4\nnone\n",
            FramingError::BadHeader { entry: 2 },
        ),
    ];
    for (output, want) in cases {
        assert_eq!(
            parse_output(output),
            Err(want),
            "{:?}",
            String::from_utf8_lossy(output)
        );
    }
    for bad in [
        &b"#seawall 1 0\n\n"[..],
        b"#seawall 1 0 0 x\n\n",
        b"#seawall  1 0 0\n\n",
        b"#seawall 1 0 0 \n\n",
    ] {
        assert_eq!(
            parse_output(bad),
            Err(FramingError::BadHeader { entry: 1 }),
            "{bad:?}"
        );
    }
    assert_eq!(
        FramingError::PastEnd { entry: 3 }.to_string(),
        "batch entry 3: a length past the end"
    );
}
