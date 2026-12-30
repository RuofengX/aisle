use aisle_cache::protocol::{
    encode_reply, try_encode_reply, CommandDecoder, Limits, Proto, ProtocolError, Reply,
};
use bytes::{Buf, BytesMut};

fn decode_all(dec: &mut CommandDecoder, bytes: &[u8]) -> Vec<Vec<Vec<u8>>> {
    dec.feed(bytes).expect("feed");
    let mut out = Vec::new();
    while let Some(cmd) = dec.next_command().expect("next_command") {
        out.push(cmd);
    }
    out
}

fn cmd(args: &[&[u8]]) -> Vec<Vec<u8>> {
    args.iter().map(|a| a.to_vec()).collect()
}

#[test]
fn two_frames_in_one_feed_are_split() {
    let mut dec = CommandDecoder::default();
    let cmds = decode_all(
        &mut dec,
        b"*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n*3\r\n$3\r\nSET\r\n$3\r\nkey\r\n$3\r\nval\r\n",
    );
    assert_eq!(
        cmds,
        vec![
            cmd(&[b"GET", b"key"]),
            cmd(&[b"SET", b"key", b"val"]),
        ]
    );
    assert_eq!(dec.buffer_len(), 0);
    assert!(!dec.is_poisoned());
}

#[test]
fn half_frames_need_multiple_feeds() {
    let mut dec = CommandDecoder::default();
    let full = b"*2\r\n$3\r\nGET\r\n$5\r\nhello\r\n";
    let mut got = Vec::new();
    for chunk in full.chunks(3) {
        dec.feed(chunk).unwrap();
        if let Some(decoded) = dec.next_command().unwrap() {
            assert_eq!(decoded, cmd(&[b"GET", b"hello"]));
            got.push(decoded);
        }
    }
    assert_eq!(got.len(), 1);
    assert_eq!(dec.buffer_len(), 0);
    assert_eq!(dec.next_command().unwrap(), None);
}

#[test]
fn incomplete_frame_stays_buffered_and_consumes_nothing() {
    let mut dec = CommandDecoder::default();
    dec.feed(b"*1\r\n$4\r\nPI").unwrap();
    let buffered = dec.buffer_len();
    assert_eq!(dec.next_command().unwrap(), None);
    assert_eq!(dec.buffer_len(), buffered);
    dec.feed(b"NG\r\n").unwrap();
    assert_eq!(dec.next_command().unwrap(), Some(cmd(&[b"PING"])));
    assert_eq!(dec.buffer_len(), 0);
}

#[test]
fn inline_ping_and_blank_lines() {
    let mut dec = CommandDecoder::default();
    let cmds = decode_all(
        &mut dec,
        b"\r\n   \nPING\r\nSET key   value\n\nECHO  \"a b\"\r\n",
    );
    assert_eq!(
        cmds,
        vec![
            cmd(&[b"PING"]),
            cmd(&[b"SET", b"key", b"value"]),
            cmd(&[b"ECHO", b"\"a", b"b\""]),
        ]
    );
}

#[test]
fn inline_split_across_feeds() {
    let mut dec = CommandDecoder::default();
    assert_eq!(decode_all(&mut dec, b"PI"), Vec::<Vec<Vec<u8>>>::new());
    let cmds = decode_all(&mut dec, b"NG\r\n");
    assert_eq!(cmds, vec![cmd(&[b"PING"])]);
}

#[test]
fn non_utf8_bulk_arguments_keep_raw_bytes() {
    let mut dec = CommandDecoder::default();
    let key = [b'k', 0xff, 0xfe];
    let val = [0x00u8, 0x80, 0xc3];
    let mut frame = Vec::new();
    frame.extend_from_slice(b"*3\r\n$3\r\nSET\r\n");
    frame.extend_from_slice(format!("${}\r\n", key.len()).as_bytes());
    frame.extend_from_slice(&key);
    frame.extend_from_slice(b"\r\n");
    frame.extend_from_slice(format!("${}\r\n", val.len()).as_bytes());
    frame.extend_from_slice(&val);
    frame.extend_from_slice(b"\r\n");
    let cmds = decode_all(&mut dec, &frame);
    assert_eq!(cmds, vec![vec![b"SET".to_vec(), key.to_vec(), val.to_vec()]]);
}

#[test]
fn hello_map_encoding_differs_between_resp2_and_resp3() {
    let reply = Reply::Map(vec![(Reply::Bulk(b"server".to_vec()), Reply::Bulk(b"aisle".to_vec()))]);

    let resp3 = encode_reply(&reply, Proto::Resp3);
    assert_eq!(resp3, b"%1\r\n$6\r\nserver\r\n$5\r\naisle\r\n");

    let resp2 = encode_reply(&reply, Proto::Resp2);
    assert_eq!(resp2, b"*2\r\n$6\r\nserver\r\n$5\r\naisle\r\n");

    let nested = Reply::Array(vec![Reply::Map(vec![
        (Reply::Simple("k".into()), Reply::Integer(1)),
        (Reply::Simple("j".into()), Reply::Nil),
    ])]);
    assert_eq!(
        encode_reply(&nested, Proto::Resp2),
        b"*1\r\n*4\r\n+k\r\n:1\r\n+j\r\n$-1\r\n"
    );
    assert_eq!(
        encode_reply(&nested, Proto::Resp3),
        b"*1\r\n%2\r\n+k\r\n:1\r\n+j\r\n_\r\n"
    );
}

#[test]
fn nil_boolean_double_and_bulk_encodings() {
    assert_eq!(encode_reply(&Reply::Nil, Proto::Resp2), b"$-1\r\n");
    assert_eq!(encode_reply(&Reply::Nil, Proto::Resp3), b"_\r\n");

    assert_eq!(encode_reply(&Reply::Boolean(true), Proto::Resp2), b"$1\r\n1\r\n");
    assert_eq!(encode_reply(&Reply::Boolean(false), Proto::Resp2), b"$1\r\n0\r\n");
    assert_eq!(encode_reply(&Reply::Boolean(true), Proto::Resp3), b"#t\r\n");
    assert_eq!(encode_reply(&Reply::Boolean(false), Proto::Resp3), b"#f\r\n");

    assert_eq!(encode_reply(&Reply::Double(1.5), Proto::Resp2), b"$3\r\n1.5\r\n");
    assert_eq!(encode_reply(&Reply::Double(1.5), Proto::Resp3), b",1.5\r\n");
    assert_eq!(encode_reply(&Reply::Double(f64::INFINITY), Proto::Resp3), b",inf\r\n");

    let bulk = Reply::Bulk(b"a\r\nb\x00".to_vec());
    assert_eq!(encode_reply(&bulk, Proto::Resp2), b"$5\r\na\r\nb\x00\r\n");
    assert_eq!(encode_reply(&bulk, Proto::Resp3), b"$5\r\na\r\nb\x00\r\n");
}

#[test]
fn simple_and_error_prefixes_are_safe() {
    assert_eq!(encode_reply(&Reply::Simple("OK".into()), Proto::Resp2), b"+OK\r\n");
    assert_eq!(encode_reply(&Reply::Simple("+OK".into()), Proto::Resp2), b"+OK\r\n");

    let err = encode_reply(&Reply::Error("WRONGTYPE ...".into()), Proto::Resp2);
    assert_eq!(err, b"-WRONGTYPE ...\r\n");
    let err = encode_reply(&Reply::Error("-WRONGTYPE ...".into()), Proto::Resp3);
    assert_eq!(err, b"-WRONGTYPE ...\r\n");

    let injected = encode_reply(&Reply::Error("ERR bad\r\n+INJECT".into()), Proto::Resp3);
    assert_eq!(injected, b"-ERR bad  +INJECT\r\n");
    assert!(!injected.windows(4).any(|w| w == b"\r\n+"));
}

#[test]
fn array_frame_too_long_is_rejected() {
    let mut limits = Limits::default();
    limits.max_array_len = 1000;
    let err = decode_all_with_err(&mut limits, b"*2000\r\n$1\r\na\r\n");
    match err {
        ProtocolError::ArrayTooLong { len, limit } => {
            assert_eq!(len, 2000);
            assert_eq!(limit, 1000);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

fn decode_all_with_err(limits: &mut Limits, bytes: &[u8]) -> ProtocolError {
    let mut dec = CommandDecoder::new(std::mem::take(limits));
    dec.feed(bytes).unwrap();
    // 确保后续调用也被拒绝。
    dec.next_command().expect_err("must fail")
}

#[test]
fn zero_and_negative_lengths_are_rejected_and_poison() {
    for (frame, expect_negative) in [
        (&b"*0\r\n"[..], false),
        (&b"*1\r\n$-1\r\n"[..], true),
        (&b"*-1\r\n"[..], true),
        (&b"*1\r\n$4\r\nPINGxx\r\n"[..], false),
    ] {
        let mut dec = CommandDecoder::default();
        dec.feed(frame).unwrap();
        let err = dec.next_command().expect_err("must fail");
        match &err {
            ProtocolError::NegativeLength { .. } => assert!(expect_negative, "{err:?}"),
            ProtocolError::EmptyCommand => assert!(!expect_negative, "{err:?}"),
            ProtocolError::Malformed(_) => assert!(!expect_negative, "{err:?}"),
            other => panic!("unexpected error: {other:?}"),
        }
        assert!(dec.is_poisoned());
        // poisoned 之后不能再解析，即使喂入合法帧。
        assert!(matches!(
            dec.feed(b"*1\r\n$4\r\nPING\r\n"),
            Err(ProtocolError::Poisoned(_))
        ));
        assert!(matches!(
            dec.next_command(),
            Err(ProtocolError::Poisoned(_))
        ));
    }
}

#[test]
fn nested_array_argument_is_rejected_and_poisons() {
    let mut dec = CommandDecoder::default();
    dec.feed(b"*2\r\n$3\r\nDEL\r\n*1\r\n$3\r\nkey\r\n").unwrap();
    let err = dec.next_command().expect_err("must fail");
    assert!(
        matches!(err, ProtocolError::UnexpectedFrameType { .. }),
        "unexpected error: {err:?}"
    );
    assert!(dec.is_poisoned());
    assert!(matches!(
        dec.next_command(),
        Err(ProtocolError::Poisoned(_))
    ));
}

#[test]
fn malformed_length_prefix_is_rejected() {
    for frame in [
        &b"*x\r\n"[..],
        &b"*1\r\n$x\r\n"[..],
        &b"*1\r\n$4\r\nPING"[..],
    ] {
        let mut dec = CommandDecoder::default();
        dec.feed(frame).unwrap();
        // 第三种情况是合法但不完整的帧：需要更多字节。
        if frame == b"*1\r\n$4\r\nPING" {
            assert_eq!(dec.next_command().unwrap(), None);
            assert!(!dec.is_poisoned());
        } else {
            let err = dec.next_command().expect_err("must fail");
            assert!(matches!(err, ProtocolError::Malformed(_)), "{err:?}");
            assert!(dec.is_poisoned());
        }
    }
}

#[test]
fn frame_and_inline_limits_are_enforced() {
    let mut limits = Limits::default();
    limits.max_frame_len = 16;
    let mut dec = CommandDecoder::new(limits);
    dec.feed(b"*1\r\n$100\r\n").unwrap();
    assert!(matches!(
        dec.next_command(),
        Err(ProtocolError::FrameTooLong { .. })
    ));
    assert!(dec.is_poisoned());

    let mut limits = Limits::default();
    limits.max_inline_len = 8;
    let mut dec = CommandDecoder::new(limits);
    dec.feed(b"SET averylongkey value").unwrap();
    assert!(matches!(
        dec.next_command(),
        Err(ProtocolError::InlineTooLong { .. })
    ));
    assert!(dec.is_poisoned());

    let mut limits = Limits::default();
    limits.max_buffer_len = 32;
    let mut dec = CommandDecoder::new(limits);
    assert!(matches!(
        dec.feed(&[b'x'; 33]),
        Err(ProtocolError::BufferTooLong { .. })
    ));
    assert!(dec.is_poisoned());
}

#[test]
fn encode_then_decode_roundtrip() {
    let original = cmd(&[b"SET", b"k\xff", b"v\x00al"]);

    for proto in [Proto::Resp2, Proto::Resp3] {
        let reply = Reply::Array(
            original
                .iter()
                .map(|arg| Reply::Bulk(arg.clone()))
                .collect(),
        );
        let wire = encode_reply(&reply, proto);

        // 编码结果能被官方解码器读出，且能再被本模块的 CommandDecoder 当命令读出。
        let mut buf = BytesMut::from(&wire[..]);
        let (frame, amt) = redis_protocol::resp3::decode::complete::decode(&buf)
            .expect("resp3 decode")
            .expect("complete frame");
        assert_eq!(amt, wire.len());
        buf.advance(amt);
        assert!(buf.is_empty());
        assert!(matches!(
            frame,
            redis_protocol::resp3::types::OwnedFrame::Array { .. }
        ));

        let mut dec = CommandDecoder::default();
        let cmds = decode_all(&mut dec, &wire);
        assert_eq!(cmds, vec![original.clone()]);
        assert_eq!(dec.buffer_len(), 0);
    }
}

#[test]
fn reply_stream_from_various_types_is_valid_wire_format() {
    let replies = vec![
        Reply::Simple("OK".into()),
        Reply::Error("ERR nope".into()),
        Reply::Integer(-7),
        Reply::Bulk(vec![0xff, 0x00, b'h', b'i']),
        Reply::Nil,
        Reply::Boolean(true),
        Reply::Double(2.25),
        Reply::Map(vec![(Reply::Simple("a".into()), Reply::Integer(1))]),
    ];
    for proto in [Proto::Resp2, Proto::Resp3] {
        let mut wire = Vec::new();
        for reply in &replies {
            wire.extend_from_slice(&encode_reply(reply, proto));
        }
        // 用对应版本的 redis-protocol 解码器读完整个回复流。
        let mut buf = BytesMut::from(&wire[..]);
        let mut decoded = 0;
        while !buf.is_empty() {
            let amt = match proto {
                Proto::Resp2 => redis_protocol::resp2::decode::decode(&buf)
                    .expect("resp2 decode")
                    .expect("complete frame")
                    .1,
                Proto::Resp3 => redis_protocol::resp3::decode::complete::decode(&buf)
                    .expect("resp3 decode")
                    .expect("complete frame")
                    .1,
            };
            assert!(amt > 0);
            buf.advance(amt);
            decoded += 1;
        }
        assert_eq!(decoded, replies.len(), "proto {proto:?}");
    }
}

#[test]
fn encode_reply_rejects_too_deep_nesting_and_reports_errors() {
    let mut reply = Reply::Simple("leaf".into());
    for _ in 0..10 {
        reply = Reply::Array(vec![reply]);
    }
    let err = try_encode_reply(&reply, Proto::Resp3, &Limits::default()).expect_err("too deep");
    assert!(matches!(err, ProtocolError::NestingTooDeep { .. }));
    let wire = encode_reply(&reply, Proto::Resp3);
    assert!(wire.starts_with(b"-ERR "));
    assert!(wire.ends_with(b"\r\n"));
}
