//! 严格的 RESP2/RESP3 编解码。
//!
//! 设计取舍：
//!
//! - 值编码（`encode_reply`）把叶子帧交给 `redis-protocol` 的 [`BytesFrame`] 编码器
//!   （长度前缀、`f64` 文本形式与官方实现一致），聚合帧（`Array` / `Map`）自己写头部后递归，
//!   因为 `redis-protocol` 的 RESP3 `Map` 底层是 `HashMap`，无法表示重复键或不可哈希的键，
//!   也不适合作为服务端的回复构造器。
//! - 命令解码（[`CommandDecoder`]）先由本模块做严格、带边界的增量扫描（拒绝嵌套数组参数、
//!   `*0`、负数长度、过大长度、超长 inline），再交给 `redis-protocol` 的 RESP2 解码器做实际拆帧，
//!   这样帧边界与限制检查只有一处规则，字节解析不重造轮子。

use bytes::{Bytes, BytesMut};
use redis_protocol::{
    bytes_utils::Str,
    resp2::{
        decode::decode as resp2_decode,
        encode::extend_encode as resp2_extend_encode,
        types::{BytesFrame as Resp2Frame, OwnedFrame as Resp2OwnedFrame},
    },
    resp3::{
        encode::complete::extend_encode as resp3_extend_encode,
        types::BytesFrame as Resp3Frame,
    },
};
use thiserror::Error;

/// 客户端当前使用的协议版本。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Resp2,
    Resp3,
}

/// 解码与编码上界。默认值面向内嵌缓存服务：足够放下常规大 value，同时挡住内存放大攻击。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// 单条命令帧（含头部）的最大字节数。默认 8 MiB。
    pub max_frame_len: usize,
    /// 解码器内部缓冲的最大字节数。默认 16 MiB。
    pub max_buffer_len: usize,
    /// 嵌套聚合帧的最大深度（用于回复编码）。默认 8。
    pub max_nesting: usize,
    /// 单条命令/数组的最大元素数。默认 1 048 576。
    pub max_array_len: usize,
    /// 单条 inline 命令行（不含换行）的最大字节数。默认 64 KiB。
    pub max_inline_len: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_frame_len: 8 << 20,
            max_buffer_len: 16 << 20,
            max_nesting: 8,
            max_array_len: 1_048_576,
            max_inline_len: 64 << 10,
        }
    }
}

/// 协议层的所有失败。出现任意一个 `Err` 都会让 [`CommandDecoder`] 进入 poisoned 状态。
#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("frame too large: {declared} bytes exceeds limit {limit}")]
    FrameTooLong { declared: usize, limit: usize },
    #[error("decoder buffer limit exceeded: {limit} bytes")]
    BufferTooLong { limit: usize },
    #[error("reply nesting depth exceeds limit {limit}")]
    NestingTooDeep { limit: usize },
    #[error("array length {len} exceeds limit {limit}")]
    ArrayTooLong { len: usize, limit: usize },
    #[error("inline command length {len} exceeds limit {limit}")]
    InlineTooLong { len: usize, limit: usize },
    #[error("empty or zero-length command array")]
    EmptyCommand,
    #[error("negative {what}")]
    NegativeLength { what: &'static str },
    #[error("unexpected frame type in command: {found}")]
    UnexpectedFrameType { found: String },
    #[error("malformed RESP: {0}")]
    Malformed(String),
    #[error("decoder poisoned: {0}")]
    Poisoned(String),
    #[error("encode error: {0}")]
    Encode(String),
    #[error("invalid frame: {0}")]
    InvalidFrame(String),
    #[error("I/O error: {0}")]
    Io(String),
}

impl From<std::io::Error> for ProtocolError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

impl Reply {
    pub fn ok() -> Self {
        Self::Simple("OK".to_string())
    }

    pub fn bulk_string(value: impl AsRef<[u8]>) -> Self {
        Self::Bulk(value.as_ref().to_vec())
    }
}

/// 服务端回复值。字段与 RESP 类型一一对应，`Map` 保留插入顺序与重复键。
#[derive(Debug, Clone, PartialEq)]
pub enum Reply {
    Simple(String),
    Error(String),
    Bulk(Vec<u8>),
    Integer(i64),
    Array(Vec<Reply>),
    Map(Vec<(Reply, Reply)>),
    Nil,
    Boolean(bool),
    Double(f64),
}

/// 编码一条回复。
///
/// 使用默认 [`Limits`]；若回复过深或超过帧长上界，返回一条协议安全的 `-ERR` 回复而不是 panic。
/// 需要拿到错误值时请用 [`try_encode_reply`]。
///
/// 各类型在两种协议下的线格式：
///
/// | 值 | RESP2 | RESP3 |
/// |----|-------|-------|
/// | `Simple` | `+<text>\r\n` | `+<text>\r\n` |
/// | `Error` | `-<text>\r\n` | `-<text>\r\n` |
/// | `Bulk` | `$<len>\r\n<bytes>\r\n` | 同左 |
/// | `Integer` | `:<n>\r\n` | `:<n>\r\n` |
/// | `Array` | `*<n>\r\n...` | `*<n>\r\n...` |
/// | `Map` | 扁平 `*<2n>\r\n k v k v` | `%<n>\r\n k v ...` |
/// | `Nil` | `$-1\r\n` | `_\r\n` |
/// | `Boolean` | 兼容 bulk：`$1\r\n1\r\n` / `$1\r\n0\r\n` | `#t\r\n` / `#f\r\n` |
/// | `Double` | 兼容 bulk：文本形式 | `,<text>\r\n` |
///
/// `Simple` / `Error` 的文本会做两点清理：CR/LF 替换为空格（防止拆帧注入），且去掉开头多余的类型字节
/// （所以 `Error("WRONGTYPE ...")` 与 `Error("-WRONGTYPE ...")` 都输出 `-WRONGTYPE ...`）。
pub fn encode_reply(reply: &Reply, proto: Proto) -> Vec<u8> {
    match try_encode_reply(reply, proto, &Limits::default()) {
        Ok(buf) => buf,
        Err(e) => {
            let msg: String = e
                .to_string()
                .chars()
                .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
                .collect();
            format!("-ERR {msg}\r\n").into_bytes()
        }
    }
}

/// 与 [`encode_reply`] 相同，但把限制违反与编码错误返回给调用者。
pub fn try_encode_reply(
    reply: &Reply,
    proto: Proto,
    limits: &Limits,
) -> Result<Vec<u8>, ProtocolError> {
    let mut out = BytesMut::new();
    encode_into(reply, proto, limits, 0, &mut out)?;
    if out.len() > limits.max_frame_len {
        return Err(ProtocolError::FrameTooLong {
            declared: out.len(),
            limit: limits.max_frame_len,
        });
    }
    Ok(out.into())
}

fn encode_into(
    reply: &Reply,
    proto: Proto,
    limits: &Limits,
    depth: usize,
    out: &mut BytesMut,
) -> Result<(), ProtocolError> {
    if depth > limits.max_nesting {
        return Err(ProtocolError::NestingTooDeep {
            limit: limits.max_nesting,
        });
    }
    match reply {
        Reply::Simple(text) => {
            let payload = simple_payload(text, '+');
            match proto {
                Proto::Resp2 => leaf_resp2(
                    out,
                    Resp2Frame::SimpleString(Bytes::from(payload)),
                ),
                Proto::Resp3 => leaf_resp3(
                    out,
                    Resp3Frame::SimpleString {
                        data: Bytes::from(payload),
                        attributes: None,
                    },
                ),
            }
        }
        Reply::Error(text) => {
            let payload = simple_payload(text, '-');
            match proto {
                Proto::Resp2 => {
                    let data = utf8_str(payload)?;
                    leaf_resp2(out, Resp2Frame::Error(data))
                }
                Proto::Resp3 => {
                    let data = utf8_str(payload)?;
                    leaf_resp3(
                        out,
                        Resp3Frame::SimpleError {
                            data,
                            attributes: None,
                        },
                    )
                }
            }
        }
        Reply::Bulk(data) => {
            let bytes = Bytes::from(data.clone());
            match proto {
                Proto::Resp2 => leaf_resp2(out, Resp2Frame::BulkString(bytes)),
                Proto::Resp3 => leaf_resp3(
                    out,
                    Resp3Frame::BlobString {
                        data: bytes,
                        attributes: None,
                    },
                ),
            }
        }
        Reply::Integer(n) => match proto {
            Proto::Resp2 => leaf_resp2(out, Resp2Frame::Integer(*n)),
            Proto::Resp3 => leaf_resp3(
                out,
                Resp3Frame::Number {
                    data: *n,
                    attributes: None,
                },
            ),
        },
        Reply::Nil => match proto {
            Proto::Resp2 => leaf_resp2(out, Resp2Frame::Null),
            Proto::Resp3 => leaf_resp3(out, Resp3Frame::Null),
        },
        Reply::Boolean(value) => match proto {
            Proto::Resp2 => {
                let bytes = if *value {
                    Bytes::from_static(b"1")
                } else {
                    Bytes::from_static(b"0")
                };
                leaf_resp2(out, Resp2Frame::BulkString(bytes))
            }
            Proto::Resp3 => leaf_resp3(
                out,
                Resp3Frame::Boolean {
                    data: *value,
                    attributes: None,
                },
            ),
        },
        Reply::Double(value) => match proto {
            Proto::Resp2 => leaf_resp2(
                out,
                Resp2Frame::BulkString(Bytes::from(double_text(*value))),
            ),
            Proto::Resp3 => leaf_resp3(
                out,
                Resp3Frame::Double {
                    data: *value,
                    attributes: None,
                },
            ),
        },
        Reply::Array(items) => {
            if items.len() > limits.max_array_len {
                return Err(ProtocolError::ArrayTooLong {
                    len: items.len(),
                    limit: limits.max_array_len,
                });
            }
            write_header(out, b'*', items.len());
            for item in items {
                encode_into(item, proto, limits, depth + 1, out)?;
            }
            Ok(())
        }
        Reply::Map(pairs) => {
            let flat = pairs.len().saturating_mul(2);
            let header = match proto {
                Proto::Resp2 => (b'*', flat),
                Proto::Resp3 => (b'%', pairs.len()),
            };
            let len = header.1;
            if len > limits.max_array_len {
                return Err(ProtocolError::ArrayTooLong {
                    len,
                    limit: limits.max_array_len,
                });
            }
            write_header(out, header.0, len);
            for (key, value) in pairs {
                encode_into(key, proto, limits, depth + 1, out)?;
                encode_into(value, proto, limits, depth + 1, out)?;
            }
            Ok(())
        }
    }
}

fn write_header(out: &mut BytesMut, prefix: u8, len: usize) {
    out.extend_from_slice(&[prefix]);
    out.extend_from_slice(len.to_string().as_bytes());
    out.extend_from_slice(b"\r\n");
}

fn leaf_resp2(out: &mut BytesMut, frame: Resp2Frame) -> Result<(), ProtocolError> {
    resp2_extend_encode(out, &frame, false)
        .map(|_| ())
        .map_err(|e| ProtocolError::Encode(e.to_string()))
}

fn leaf_resp3(out: &mut BytesMut, frame: Resp3Frame) -> Result<(), ProtocolError> {
    resp3_extend_encode(out, &frame, false)
        .map(|_| ())
        .map_err(|e| ProtocolError::Encode(e.to_string()))
}

fn utf8_str(text: String) -> Result<Str, ProtocolError> {
    Str::from_inner(Bytes::from(text)).map_err(|e| ProtocolError::Encode(e.to_string()))
}

/// 清理简单文本载荷：替换 CR/LF，去掉开头冗余的一个类型字节。
fn simple_payload(payload: &str, type_byte: char) -> String {
    let cleaned: String = payload
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    cleaned.strip_prefix(type_byte).unwrap_or(&cleaned).to_owned()
}

/// `f64` 的 Redis 文本形式（`inf` / `-inf` / `nan` / 十进制）。
fn double_text(value: f64) -> String {
    if value.is_nan() {
        "nan".to_owned()
    } else if value.is_infinite() {
        if value.is_sign_negative() {
            "-inf".to_owned()
        } else {
            "inf".to_owned()
        }
    } else {
        value.to_string()
    }
}

/// 严格的增量命令解码器。
///
/// - 支持 RESP 数组命令（`*n` + `$len` bulk 参数）与 inline 命令（非 `*` 开头的行，按 ASCII 空白切词、忽略空行）。
/// - `next_command` 遇到不完整帧返回 `Ok(None)` 并保留缓冲；完整时恰好消费一帧。
/// - 任何限制违反或格式错误都会立即返回 `Err` 并 poison 该解码器，之后所有调用都返回 `Err(Poisoned)`。
#[derive(Debug, Clone)]
pub struct CommandDecoder {
    buf: Vec<u8>,
    limits: Limits,
    poisoned: Option<String>,
}

impl Default for CommandDecoder {
    fn default() -> Self {
        Self::new(Limits::default())
    }
}

enum Scan {
    NeedMore,
    Inline {
        tokens: Vec<Vec<u8>>,
        consumed: usize,
    },
    Frame {
        consumed: usize,
    },
}

impl CommandDecoder {
    pub fn new(limits: Limits) -> Self {
        Self {
            buf: Vec::new(),
            limits,
            poisoned: None,
        }
    }

    /// 解码器是否已因协议错误失效。
    pub fn is_poisoned(&self) -> bool {
        self.poisoned.is_some()
    }

    /// 当前缓冲中尚未消费的字节数。
    pub fn buffer_len(&self) -> usize {
        self.buf.len()
    }

    /// 追加收到的字节。超过 `max_buffer_len` 时立即失败并 poison。
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), ProtocolError> {
        if let Some(reason) = &self.poisoned {
            return Err(ProtocolError::Poisoned(reason.clone()));
        }
        if self.buf.len().saturating_add(bytes.len()) > self.limits.max_buffer_len {
            return Err(self.poison(ProtocolError::BufferTooLong {
                limit: self.limits.max_buffer_len,
            }));
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// 取出下一条命令；数据不足时返回 `Ok(None)`。
    pub fn next_command(&mut self) -> Result<Option<Vec<Vec<u8>>>, ProtocolError> {
        if let Some(reason) = &self.poisoned {
            return Err(ProtocolError::Poisoned(reason.clone()));
        }
        loop {
            match self.scan() {
                Ok(Scan::NeedMore) => return Ok(None),
                Err(e) => return Err(self.poison(e)),
                Ok(Scan::Inline { tokens, consumed }) => {
                    self.buf.drain(..consumed);
                    if tokens.is_empty() {
                        // 空行：忽略并继续看下一帧。
                        continue;
                    }
                    return Ok(Some(tokens));
                }
                Ok(Scan::Frame { consumed }) => {
                    let parsed = match self.decode_frame(consumed) {
                        Ok(Some(args)) => args,
                        Ok(None) => {
                            return Err(self.poison(ProtocolError::Malformed(
                                "frame became incomplete after limit scan".to_owned(),
                            )))
                        }
                        Err(e) => return Err(self.poison(e)),
                    };
                    return Ok(Some(parsed));
                }
            }
        }
    }

    /// 用 `redis-protocol` 拆出 `consumed` 字节内的帧，并转成严格允许的命令形状。
    fn decode_frame(
        &mut self,
        consumed: usize,
    ) -> Result<Option<Vec<Vec<u8>>>, ProtocolError> {
        let (frame, amt) = match resp2_decode(&self.buf[..consumed])
            .map_err(|e| ProtocolError::Malformed(e.to_string()))?
        {
            Some(v) => v,
            None => return Ok(None),
        };
        if amt != consumed {
            return Err(ProtocolError::Malformed(format!(
                "decoder consumed {amt} bytes, scanner expected {consumed}"
            )));
        }
        let items = match frame {
            Resp2OwnedFrame::Array(items) => items,
            other => {
                return Err(ProtocolError::UnexpectedFrameType {
                    found: owned_frame_kind(&other).to_owned(),
                })
            }
        };
        let mut args = Vec::with_capacity(items.len());
        for item in items {
            match item {
                Resp2OwnedFrame::BulkString(data) => args.push(data),
                other => {
                    return Err(ProtocolError::UnexpectedFrameType {
                        found: owned_frame_kind(&other).to_owned(),
                    })
                }
            }
        }
        self.buf.drain(..consumed);
        Ok(Some(args))
    }

    /// 只做边界检查与帧定位，不解析参数值。
    fn scan(&self) -> Result<Scan, ProtocolError> {
        let buf = self.buf.as_slice();
        if buf.is_empty() {
            return Ok(Scan::NeedMore);
        }
        if buf[0] != b'*' {
            return self.scan_inline(buf);
        }
        let max_frame = self.limits.max_frame_len;
        let (line, mut pos) = match read_crlf_line(buf, 1, max_frame)? {
            Some(v) => v,
            None => return Ok(Scan::NeedMore),
        };
        let declared = parse_length(line, "array length")?;
        if declared < 0 {
            return Err(ProtocolError::NegativeLength {
                what: "array length",
            });
        }
        let declared = declared as usize;
        if declared == 0 {
            return Err(ProtocolError::EmptyCommand);
        }
        if declared > self.limits.max_array_len {
            return Err(ProtocolError::ArrayTooLong {
                len: declared,
                limit: self.limits.max_array_len,
            });
        }
        for _ in 0..declared {
            let Some(&marker) = buf.get(pos) else {
                return Ok(Scan::NeedMore);
            };
            if marker != b'$' {
                return Err(ProtocolError::UnexpectedFrameType {
                    found: describe_byte(marker),
                });
            }
            let (len_line, after_len) = match read_crlf_line(buf, pos + 1, max_frame)? {
                Some(v) => v,
                None => return Ok(Scan::NeedMore),
            };
            let len = parse_length(len_line, "bulk length")?;
            if len < 0 {
                return Err(ProtocolError::NegativeLength {
                    what: "bulk length",
                });
            }
            let len = len as usize;
            if len > max_frame {
                return Err(ProtocolError::FrameTooLong {
                    declared: len,
                    limit: max_frame,
                });
            }
            let Some(end) = after_len.checked_add(len).and_then(|v| v.checked_add(2)) else {
                return Err(ProtocolError::FrameTooLong {
                    declared: usize::MAX,
                    limit: max_frame,
                });
            };
            if end > max_frame {
                return Err(ProtocolError::FrameTooLong {
                    declared: end,
                    limit: max_frame,
                });
            }
            if buf.len() < end {
                return Ok(Scan::NeedMore);
            }
            if &buf[after_len + len..end] != b"\r\n" {
                return Err(ProtocolError::Malformed(
                    "bulk payload is not terminated by CRLF".to_owned(),
                ));
            }
            pos = end;
        }
        Ok(Scan::Frame { consumed: pos })
    }

    fn scan_inline(&self, buf: &[u8]) -> Result<Scan, ProtocolError> {
        let max_inline = self.limits.max_inline_len;
        let max_frame = self.limits.max_frame_len;
        let newline = buf.iter().position(|&b| b == b'\n');
        let Some(newline) = newline else {
            if buf.len() > max_inline {
                return Err(ProtocolError::InlineTooLong {
                    len: buf.len(),
                    limit: max_inline,
                });
            }
            return Ok(Scan::NeedMore);
        };
        let mut line = &buf[..newline];
        if line.last() == Some(&b'\r') {
            line = &line[..line.len() - 1];
        }
        if line.len() > max_inline {
            return Err(ProtocolError::InlineTooLong {
                len: line.len(),
                limit: max_inline,
            });
        }
        let consumed = newline + 1;
        if consumed > max_frame {
            return Err(ProtocolError::FrameTooLong {
                declared: consumed,
                limit: max_frame,
            });
        }
        let tokens = line
            .split(|b| b.is_ascii_whitespace())
            .filter(|t| !t.is_empty())
            .map(|t| t.to_vec())
            .collect();
        Ok(Scan::Inline { tokens, consumed })
    }

    fn poison(&mut self, err: ProtocolError) -> ProtocolError {
        let reason = err.to_string();
        self.poisoned = Some(reason);
        self.buf.clear();
        err
    }
}

/// 在 `buf[start..]` 找 CRLF，返回行内容（不含 CRLF）与下一位置。
///
/// 找不到时：若剩余字节已超过帧长上界则报 `FrameTooLong`，否则视为数据不足。
fn read_crlf_line(
    buf: &[u8],
    start: usize,
    max_frame: usize,
) -> Result<Option<(&[u8], usize)>, ProtocolError> {
    let rest = &buf[start.min(buf.len())..];
    match rest.windows(2).position(|w| w == b"\r\n") {
        Some(offset) => Ok(Some((&rest[..offset], start + offset + 2))),
        None => {
            if buf.len() > max_frame {
                Err(ProtocolError::FrameTooLong {
                    declared: buf.len(),
                    limit: max_frame,
                })
            } else {
                Ok(None)
            }
        }
    }
}

/// 严格解析长度字段：只接受可选的 `-` 加十进制数字。
fn parse_length(line: &[u8], what: &'static str) -> Result<i64, ProtocolError> {
    let text = std::str::from_utf8(line)
        .map_err(|_| ProtocolError::Malformed(format!("non-UTF8 {what}")))?;
    if text.is_empty() {
        return Err(ProtocolError::Malformed(format!("empty {what}")));
    }
    let digits = text.strip_prefix('-').unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtocolError::Malformed(format!(
            "invalid {what}: {text:?}"
        )));
    }
    text.parse::<i64>()
        .map_err(|_| ProtocolError::Malformed(format!("invalid {what}: {text:?}")))
}

fn describe_byte(byte: u8) -> String {
    let printable = byte.is_ascii_graphic();
    let kind = match byte {
        b'*' => "array (nested aggregate is not a command argument)",
        b'+' => "simple string",
        b'-' => "error",
        b':' => "integer",
        b'_' => "null",
        b'%' => "map",
        b'#' => "boolean",
        b',' => "double",
        b'~' => "set",
        b'>' => "push",
        _ => "unknown",
    };
    if printable {
        format!("byte {:?} ({kind})", byte as char)
    } else {
        format!("byte 0x{byte:02x} ({kind})")
    }
}

fn owned_frame_kind(frame: &Resp2OwnedFrame) -> &'static str {
    match frame {
        Resp2OwnedFrame::SimpleString(_) => "simple string",
        Resp2OwnedFrame::Error(_) => "error",
        Resp2OwnedFrame::Integer(_) => "integer",
        Resp2OwnedFrame::BulkString(_) => "bulk string",
        Resp2OwnedFrame::Array(_) => "array",
        Resp2OwnedFrame::Null => "null",
    }
}

/// 供 `Framed` 使用的请求/回复编解码器。
#[derive(Debug)]
pub struct Codec {
    proto: Proto,
    limits: Limits,
}

impl Codec {
    pub fn new(proto: Proto, limits: Limits) -> Self {
        Self { proto, limits }
    }

    pub fn set_proto(&mut self, proto: Proto) {
        self.proto = proto;
    }
}

/// 从 `src` 尝试解码一条完整命令；不完整时保留 `src` 并返回 `Ok(None)`。
pub fn decode_command(
    src: &mut BytesMut,
    limits: &Limits,
) -> Result<Option<Vec<Bytes>>, ProtocolError> {
    let input_len = src.len();
    let mut decoder = CommandDecoder::new(limits.clone());
    decoder.feed(src.as_ref())?;
    match decoder.next_command()? {
        Some(args) => {
            let consumed = input_len.saturating_sub(decoder.buffer_len());
            use bytes::Buf;
            src.advance(consumed);
            Ok(Some(args.into_iter().map(Bytes::from).collect()))
        }
        None => Ok(None),
    }
}

impl tokio_util::codec::Decoder for Codec {
    type Item = Vec<Bytes>;
    type Error = ProtocolError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        decode_command(src, &self.limits)
    }
}

impl tokio_util::codec::Encoder<Reply> for Codec {
    type Error = ProtocolError;

    fn encode(&mut self, item: Reply, dst: &mut BytesMut) -> Result<(), Self::Error> {
        let bytes = try_encode_reply(&item, self.proto, &self.limits)?;
        dst.extend_from_slice(&bytes);
        Ok(())
    }
}

#[cfg(test)]
mod codec_tests {
    use super::*;
    use tokio_util::codec::{Decoder, Encoder};

    #[test]
    fn codec_handles_split_inline_and_pipelined() {
        let mut codec = Codec::new(Proto::Resp2, Limits::default());
        let mut buf = BytesMut::from("PIN");
        assert_eq!(codec.decode(&mut buf).unwrap(), None);
        assert_eq!(&buf[..], b"PIN");
        buf.extend_from_slice(b"G\r\nGET key\r\n");
        assert_eq!(codec.decode(&mut buf).unwrap().unwrap(), vec![Bytes::from_static(b"PING")]);
        assert_eq!(codec.decode(&mut buf).unwrap().unwrap(), vec![Bytes::from_static(b"GET"), Bytes::from_static(b"key")]);
        let mut out = BytesMut::new();
        codec.encode(Reply::ok(), &mut out).unwrap();
        assert_eq!(&out[..], b"+OK\r\n");
    }
}
