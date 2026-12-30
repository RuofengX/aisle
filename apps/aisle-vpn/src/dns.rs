//! Magic DNS 应答器（纯逻辑部分）：把成员设备的「设备名」解析到它的虚拟 IPv6。
//!
//! 范围与边界：
//! - 只做**权威应答**，不递归、不转发；监听地址由 `main.rs` 按
//!   `VPN_DNS_LISTEN`（默认 `127.0.0.1:5353`）绑定。它本身不碰系统 DNS 配置——
//!   按域注册到宿主解析器是 `system_dns.rs` 的职责（split DNS，只指该域）。
//! - 可答的记录：
//!   - `AAAA <name>` / `AAAA <name>.<domain>` → 成员虚拟 IPv6（TTL 30s，权威应答 AA=1）；
//!   - `PTR <反向 ip6.arpa>` → `<name>.<domain>.`（规范化名字，带末尾点）；
//!   - `A`（IPv4）→ NOERROR + 空答案（NODATA），绝不伪造 IPv4；
//!   - 其它类型（MX/TXT/SRV…）→ 同样 NODATA（名字存在但无该类型）。
//! - 不在成员表中的名字 → `NXDOMAIN`（仅对本域或裸名查询；域外名字也回 NXDOMAIN，
//!   因为本应答器不提供递归，不会把域外查询转出去）。
//! - 格式错误 → `FORMERR`；非 QUERY opcode（如 UPDATE/NOTIFY）→ `NOTIMP`；
//!   非 IN class → `REFUSED`（不做 CHAOS 等特殊类）。
//! - 所有名字匹配大小写不敏感，允许请求带尾点；域后缀可省略（`name` 或 `name.aisle`）。
//!   若配置了非空 `VPN_DNS_DOMAIN`，裸名与 `<name>.<domain>` 都能命中；`VPN_DNS_DOMAIN`
//!   为空时只接受裸名（不接受任何后缀）。
//! - 应答大小：UDP ≤ 512 字节（无 EDNS）或按 EDNS payload；超限则截短（TC=1，不带
//!   答案）由客户端重试 TCP；TCP 用 2 字节大端长度前缀。
//!
//! 名字表由 `main.rs` 从 `NetInfo.peers[].display_name`（核心已规范化并去重）构建；
//! 本模块只做确定性映射与报文编解码，方便单测。

use std::net::Ipv6Addr;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::rr::rdata::{AAAA, PTR};

/// 权威应答的 TTL（秒）：名称 → 虚拟 IPv6 映射随成员变更，取短 TTL。
/// （成员变化时 app 会立刻更新内存表，但已缓存旧值的客户端最多滞后 TTL 秒。）
pub const DNS_TTL_SECS: u32 = 30;
/// 未指定 `VPN_DNS_DOMAIN` 时的默认域后缀。
pub const DEFAULT_DNS_DOMAIN: &str = "aisle";
/// UDP 无 EDNS 时的最大响应字节数（RFC 1035）。
pub const DNS_UDP_MAX_BYTES: usize = 512;
/// 单次应答最多返回的 AAAA 记录数（名字唯一，正常只有 1 条；防异常输入膨胀）。
pub const DNS_MAX_ANSWERS: usize = 4;

/// 名称表中的一条记录：成员设备名 → 虚拟 IPv6。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsPeer {
    /// 规范化、去重后的设备名（DNS label，仅 `[a-z0-9-]`）。
    pub name: String,
    /// 该成员的虚拟 IPv6（字符串形式，已解析为 `Ipv6Addr`）。
    pub ipv6: Ipv6Addr,
    /// 成员 `EndpointId`（64 字符 hex，供 `/status` 与日志）。
    pub endpoint_id_hex: String,
}

/// Magic DNS 的只读名字表。
#[derive(Debug, Clone, Default)]
pub struct DnsRecords {
    /// 规范域后缀（小写，无首尾点）；空字符串表示只答裸名。
    pub domain: String,
    peers: Vec<DnsPeer>,
}

impl DnsRecords {
    /// 从 `(name, ipv6, endpoint_id_hex)` 构建；名字再做一次小写规范化以防御调用方。
    pub fn new(domain: &str, peers: Vec<DnsPeer>) -> Self {
        let domain = domain.trim().trim_matches('.').to_ascii_lowercase();
        let mut out = Vec::with_capacity(peers.len());
        for p in peers {
            let name = p.name.trim().trim_matches('.').to_ascii_lowercase();
            if name.is_empty() {
                continue;
            }
            out.push(DnsPeer { name, ..p });
        }
        // 确定性排序（便于日志与测试，不影响 DNS 语义）。
        out.sort_by(|a, b| (a.name.as_str(), a.endpoint_id_hex.as_str()).cmp(&(b.name.as_str(), b.endpoint_id_hex.as_str())));
        Self { domain, peers: out }
    }

    pub fn peers(&self) -> &[DnsPeer] {
        &self.peers
    }

    /// 名字的规范 FQDN（`<name>.<domain>.` 或 `<name>.`）。
    pub fn fqdn(&self, name: &str) -> String {
        if self.domain.is_empty() {
            format!("{name}.")
        } else {
            let mut s = String::with_capacity(name.len() + self.domain.len() + 2);
            s.push_str(name);
            s.push('.');
            s.push_str(&self.domain);
            s.push('.');
            s
        }
    }

    /// 把查询名（已小写、已去尾点）匹配到成员：接受裸名或 `<name>.<domain>`；
    /// 无域后缀时只接受裸名；不匹配或域外返回 `None`。
    fn match_name(&self, qname: &str) -> Option<&DnsPeer> {
        let qname = qname.trim_end_matches('.');
        if qname.is_empty() {
            return None;
        }
        let label = if self.domain.is_empty() {
            // 无域后缀：只接受裸名；带点则不可能命中设备名（label 里不能有点）。
            if qname.contains('.') {
                return None;
            }
            qname
        } else if let Some(rest) = qname.strip_suffix(&format!(".{}", self.domain)) {
            rest
        } else if !qname.contains('.') {
            qname
        } else {
            return None;
        };
        self.peers.iter().find(|p| p.name == label)
    }

    /// 按反向 `ip6.arpa` 名找成员（`...0.2.d.e.9.2.3.4.5.3.1.2.0.0.0.0...ip6.arpa.`）。
    fn match_reverse(&self, qname: &str) -> Option<&DnsPeer> {
        let addr = parse_ip6_arpa(qname)?;
        self.peers.iter().find(|p| p.ipv6 == addr)
    }

    /// 对一条解码后的 DNS 查询生成应答报文。
    ///
    /// 永远返回 `Message`（不返回 `Err`）：任何异常输入都映射为合法错误码，
    /// 不会 panic 也不会掉线。
    pub fn answer(&self, req: &Message) -> Message {
        let mut resp = Message::response(req.id, req.metadata.op_code);
        resp.metadata.recursion_desired = req.metadata.recursion_desired;
        resp.metadata.recursion_available = false;
        resp.metadata.authoritative = true;

        if req.metadata.message_type != MessageType::Query {
            resp.metadata.response_code = ResponseCode::FormErr;
            return resp;
        }
        if req.metadata.op_code != OpCode::Query {
            resp.metadata.response_code = ResponseCode::NotImp;
            return resp;
        }
        let Some(q) = req.queries.first() else {
            resp.metadata.response_code = ResponseCode::FormErr;
            return resp;
        };
        resp.add_query(q.clone());
        if q.query_class() != DNSClass::IN {
            resp.metadata.response_code = ResponseCode::Refused;
            return resp;
        }
        let qname = q.name().to_ascii().to_ascii_lowercase();
        let qname = qname.trim_end_matches('.').to_string();
        let qtype = q.query_type();
        let owner = std::sync::Arc::new(q.name().clone());

        match qtype {
            RecordType::AAAA => match self.match_name(&qname) {
                Some(peer) => {
                    let rec = Record::from_rdata(
                        (*owner).clone(),
                        DNS_TTL_SECS,
                        RData::AAAA(AAAA(peer.ipv6)),
                    );
                    resp.add_answer(rec);
                    resp.metadata.response_code = ResponseCode::NoError;
                }
                None => resp.metadata.response_code = ResponseCode::NXDomain,
            },
            RecordType::PTR => {
                // PTR 只对反向 ip6.arpa 名有意义；对普通设备名（存在但无 PTR）
                // 回 NOERROR/NODATA，不假装 NXDOMAIN。
                if let Some(peer) = self.match_reverse(&qname) {
                    if let Ok(target) = Name::from_ascii(self.fqdn(&peer.name)) {
                        let rec = Record::from_rdata(
                            (*owner).clone(),
                            DNS_TTL_SECS,
                            RData::PTR(PTR(target)),
                        );
                        resp.add_answer(rec);
                        resp.metadata.response_code = ResponseCode::NoError;
                    } else {
                        resp.metadata.response_code = ResponseCode::ServFail;
                    }
                } else if self.match_name(&qname).is_some() {
                    resp.metadata.response_code = ResponseCode::NoError;
                } else {
                    resp.metadata.response_code = ResponseCode::NXDomain;
                }
            }
            // 名字存在但无该类型 → NOERROR/NODATA；名字不存在 → NXDOMAIN。
            _ => {
                if self.match_name(&qname).is_some() || self.match_reverse(&qname).is_some() {
                    resp.metadata.response_code = ResponseCode::NoError;
                } else {
                    resp.metadata.response_code = ResponseCode::NXDomain;
                }
            }
        }
        resp
    }

    /// 编码应报文：响应超过 `max_bytes` 时丢弃答案并设 TC=1（让客户端重试 TCP）。
    ///
    /// `max_bytes` 应 ≥ 512（UDP 最小）；TCP 传一个很大值（如 65535）。
    pub fn encode_for_transport(&self, req: &Message, max_bytes: usize) -> Vec<u8> {
        let resp = self.answer(req);
        let bytes = match resp.to_vec() {
            Ok(b) => b,
            Err(_) => return fallback_formerr(req),
        };
        if bytes.len() <= max_bytes {
            return bytes;
        }
        // 截短：保留问题与 RCODE/AA 位，丢掉所有答案，置 TC=1。
        let mut cut = resp;
        cut.answers.clear();
        cut.additionals.clear();
        cut.metadata.truncation = true;
        cut.to_vec().unwrap_or_else(|_| fallback_formerr(req))
    }
}

/// 无法编码响应时的最后兑底：手写 12 字节 FORMERR 头（不依赖 hickory 编码器）。
fn fallback_formerr(req: &Message) -> Vec<u8> {
    let id = req.id.to_be_bytes();
    // QR=1, OPCODE=0, RCODE=1(FORMERR), 其余计数全 0。
    vec![id[0], id[1], 0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0]
}

/// 解析 `ip6.arpa` 反向名（nibble 展开）；不是合法反向名返回 `None`。
///
/// 形如 `0.2.d.e.9.2.3.4.5.3.1.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa`
/// （32 个 hex nibble 段 + `ip6.arpa`，大小写不敏感，可带尾点）。
pub fn parse_ip6_arpa(qname: &str) -> Option<Ipv6Addr> {
    let lower = qname.to_ascii_lowercase();
    let trimmed = lower.trim_end_matches('.');
    let mut labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() != 34 {
        return None;
    }
    if labels[32] != "ip6" || labels[33] != "arpa" {
        return None;
    }
    labels.truncate(32);
    let mut bytes = [0u8; 16];
    for (i, label) in labels.iter().enumerate() {
        if label.len() != 1 {
            return None;
        }
        let nibble = u8::from_str_radix(label, 16).ok()?;
        // labels 顺序是 low-nibble → high-nibble（与地址字节序相反）。
        let rev = 31 - i;
        let byte_idx = rev / 2;
        let is_high = rev % 2 == 0;
        if is_high {
            bytes[byte_idx] |= nibble << 4;
        } else {
            bytes[byte_idx] |= nibble;
        }
    }
    Some(Ipv6Addr::from(bytes))
}

/// 把 IPv6 地址展开成标准 `ip6.arpa` 名（无尾点；供测试与文档）。
pub fn ip6_arpa_name(addr: Ipv6Addr) -> String {
    let octets = addr.octets();
    let mut parts: Vec<String> = Vec::with_capacity(34);
    for byte in octets.iter().rev() {
        parts.push(format!("{:x}", byte & 0x0f));
        parts.push(format!("{:x}", byte >> 4));
    }
    parts.push("ip6".into());
    parts.push("arpa".into());
    parts.join(".")
}

/// 把原始 UDP/TCP 负载解成 `Message`；解析失败返回 `None`（调用方回 FORMERR，
/// 但不回显非法内容）。
pub fn decode_request(raw: &[u8]) -> Option<Message> {
    if raw.len() < 12 {
        return None;
    }
    // 只接受 QUERY/response=0（忽略 QR=1 的报文，避免应答环）。
    if raw[2] & 0x80 != 0 {
        return None;
    }
    Message::from_vec(raw).ok()
}

/// 把 `ip6.arpa` 名字拆成 nibble 后恢复 IPv6（`parse_ip6_arpa` 的别名，便于阅读）。
pub fn reverse_name_to_ipv6(qname: &str) -> Option<Ipv6Addr> {
    parse_ip6_arpa(qname)
}

/// 从任意报文头构造最小 FORMERR 应答（解码失败时用）：只抄 ID，保留 QR=1 与 OPCODE。
pub fn formerr_for_raw(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 3 {
        return None;
    }
    let id = [raw[0], raw[1]];
    let opcode = (raw[2] >> 3) & 0x0f;
    let flags_hi = 0x80 | (opcode << 3);
    Some(vec![id[0], id[1], flags_hi, 0x01, 0, 0, 0, 0, 0, 0, 0, 0])
}

/// 把一个 `DnsPeer` 列表转为查询响应（测试/方便调用的薄封装）。
///
/// `max_udp_bytes` 由调用方给（默认 512；可用 `VPN_DNS_MAX_UDP_BYTES` 压小以便测试
/// TCP 回退）。若请求带 EDNS，上限取 `max(max_udp_bytes, edns_payload)` 并封顶 4096。
pub fn query_udp_with_max(records: &DnsRecords, raw: &[u8], max_udp_bytes: usize) -> Option<Vec<u8>> {
    let Some(req) = decode_request(raw) else {
        return formerr_for_raw(raw);
    };
    let base = max_udp_bytes.clamp(16, 4096);
    let udp_max = req
        .edns
        .as_ref()
        .map(|e| (e.max_payload() as usize).max(base).min(4096))
        .unwrap_or(base);
    Some(records.encode_for_transport(&req, udp_max))
}

/// 默认上限 512 的 UDP 应答。
pub fn query_udp(records: &DnsRecords, raw: &[u8]) -> Option<Vec<u8>> {
    query_udp_with_max(records, raw, DNS_UDP_MAX_BYTES)
}

/// 构建一个查询报文（供测试与 `dig` 模拟用）。
pub fn build_query(id: u16, name: &str, qtype: RecordType) -> Vec<u8> {
    let mut msg = Message::query();
    msg.metadata.id = id;
    let fqdn = if name.ends_with('.') { name.to_string() } else { format!("{name}.") };
    let qname = Name::from_ascii(&fqdn).unwrap_or_else(|_| Name::root());
    let mut q = Query::new();
    q.set_name(qname);
    q.set_query_type(qtype);
    q.set_query_class(DNSClass::IN);
    msg.add_query(q);
    msg.to_vec().unwrap_or_default()
}

/// DNS 应答器运行计数器（原子，无锁；不记录查询内容）。
#[derive(Debug, Default)]
pub struct DnsCounters {
    pub queries: std::sync::atomic::AtomicU64,
    pub udp_responses: std::sync::atomic::AtomicU64,
    pub tcp_responses: std::sync::atomic::AtomicU64,
    pub errors: std::sync::atomic::AtomicU64,
}

impl DnsCounters {
    pub fn snapshot_json(&self) -> serde_json::Value {
        use std::sync::atomic::Ordering::Relaxed;
        serde_json::json!({
            "queries": self.queries.load(Relaxed),
            "udp_responses": self.udp_responses.load(Relaxed),
            "tcp_responses": self.tcp_responses.load(Relaxed),
            "errors": self.errors.load(Relaxed),
        })
    }

    pub fn summary(&self) -> String {
        use std::sync::atomic::Ordering::Relaxed;
        format!(
            "queries={} udp={} tcp={} errors={}",
            self.queries.load(Relaxed),
            self.udp_responses.load(Relaxed),
            self.tcp_responses.load(Relaxed),
            self.errors.load(Relaxed)
        )
    }
}

/// 名字表来源：每次查询时读取最新快照（`NetInfo` 更新后立即生效，无需重启）。
pub type RecordsSource = std::sync::Arc<dyn Fn() -> DnsRecords + Send + Sync>;

/// UDP 应答循环：每请求一个独立任务（并发），不阻塞接收。单包响应 ≤ `max_udp_bytes`
/// （默认 512；可用 `VPN_DNS_MAX_UDP_BYTES` 压小以便测试 TCP 回退）。
///
/// 绑定已由调用方完成（失败时把原因上报 `/_/ready`）；本函数永不自退。
pub async fn serve_udp_with_max(
    sock: std::sync::Arc<tokio::net::UdpSocket>,
    records: RecordsSource,
    counters: std::sync::Arc<DnsCounters>,
    max_udp_bytes: usize,
) {
    use std::sync::atomic::Ordering::Relaxed;
    let mut buf = vec![0u8; 4096];
    loop {
        let (len, peer) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                // 临时错误（如 ECONNREFUSED 对端不再监听 UDP）不退出；其他错误计数。
                if e.kind() != std::io::ErrorKind::ConnectionRefused {
                    counters.errors.fetch_add(1, Relaxed);
                }
                continue;
            }
        };
        let raw = buf[..len].to_vec();
        let recs = (records)();
        let sock = sock.clone();
        let ctr = counters.clone();
        tokio::spawn(async move {
            ctr.queries.fetch_add(1, Relaxed);
            match query_udp_with_max(&recs, &raw, max_udp_bytes) {
                Some(resp) if resp.len() <= 4096 => {
                    if let Err(_e) = sock.send_to(&resp, peer).await {
                        ctr.errors.fetch_add(1, Relaxed);
                    } else {
                        ctr.udp_responses.fetch_add(1, Relaxed);
                    }
                }
                _ => {
                    ctr.errors.fetch_add(1, Relaxed);
                }
            }
        });
    }
}

/// 默认上限（与 RFC 1035 UDP 一致）：`serve_udp_with_max(..., DNS_UDP_MAX_BYTES)`。
pub async fn serve_udp(sock: std::sync::Arc<tokio::net::UdpSocket>, records: RecordsSource, counters: std::sync::Arc<DnsCounters>) {
    serve_udp_with_max(sock, records, counters, DNS_UDP_MAX_BYTES).await
}

/// TCP 接收循环：每个连接一个独立任务（10s 总时长上限）。
pub async fn serve_tcp(listener: tokio::net::TcpListener, records: RecordsSource, counters: std::sync::Arc<DnsCounters>) {
    loop {
        let Ok((stream, _peer)) = listener.accept().await else {
            continue;
        };
        let recs = records.clone();
        let ctr = counters.clone();
        tokio::spawn(async move {
            let _ = handle_tcp_conn(stream, recs, ctr).await;
        });
    }
}

/// TCP DNS 连接处理：RFC 7766 的 2 字节大端长度前缀；一个连接可串行发多条查询。
async fn handle_tcp_conn(
    mut stream: tokio::net::TcpStream,
    records: RecordsSource,
    counters: std::sync::Arc<DnsCounters>,
) -> Result<(), String> {
    use std::sync::atomic::Ordering::Relaxed;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let res = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let mut len_buf = [0u8; 2];
            match stream.read_exact(&mut len_buf).await {
                Ok(_) => {}
                // 客户端正常关闭连接（读完响应后 EOF）：不算错误。
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    return Ok(());
                }
                Err(e) => return Err(format!("read tcp length: {e}")),
            }
            let len = u16::from_be_bytes(len_buf) as usize;
            if len == 0 || len > 4096 {
                return Err(format!("invalid tcp dns length {len}"));
            }
            let mut raw = vec![0u8; len];
            stream
                .read_exact(&mut raw)
                .await
                .map_err(|e| format!("read tcp payload: {e}"))?;
            counters.queries.fetch_add(1, Relaxed);
            let recs = (records)();
            let resp = match decode_request(&raw) {
                Some(req) => recs.encode_for_transport(&req, 65535),
                None => formerr_for_raw(&raw).unwrap_or_default(),
            };
            if resp.is_empty() {
                return Err("could not build dns response".into());
            }
            let mut framed = Vec::with_capacity(2 + resp.len());
            framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
            framed.extend_from_slice(&resp);
            stream
                .write_all(&framed)
                .await
                .map_err(|e| format!("write tcp response: {e}"))?;
            counters.tcp_responses.fetch_add(1, Relaxed);
        }
    })
    .await;
    match res {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => {
            counters.errors.fetch_add(1, Relaxed);
            Err(e)
        }
        Err(_) => {
            counters.errors.fetch_add(1, Relaxed);
            Err("tcp dns connection timed out".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> DnsRecords {
        DnsRecords::new(
            DEFAULT_DNS_DOMAIN,
            vec![
                DnsPeer {
                    name: "node-0".into(),
                    ipv6: "fdad:ef38:574:b711::1".parse().unwrap(),
                    endpoint_id_hex: "aa".repeat(32),
                },
                DnsPeer {
                    name: "node-0-2".into(),
                    ipv6: "fdad:ef38:574:b711::2".parse().unwrap(),
                    endpoint_id_hex: "bb".repeat(32),
                },
            ],
        )
    }

    fn answer_of(records: &DnsRecords, raw: &[u8]) -> Message {
        let req = decode_request(raw).expect("decode query");
        records.answer(&req)
    }

    #[test]
    fn aaaa_hits_bare_name_and_suffixed_name_case_insensitively() {
        let recs = sample();
        for qname in ["node-0", "node-0.", "NODE-0.aisle", "node-0.aisle."] {
            let raw = build_query(7, qname, RecordType::AAAA);
            let resp = answer_of(&recs, &raw);
            assert_eq!(resp.metadata.response_code, ResponseCode::NoError, "{qname}");
            assert!(resp.metadata.authoritative);
            assert_eq!(resp.answers.len(), 1, "{qname}");
            assert_eq!(resp.answers[0].ttl, DNS_TTL_SECS);
            match &resp.answers[0].data {
                RData::AAAA(a) => assert_eq!(a.0, "fdad:ef38:574:b711::1".parse::<Ipv6Addr>().unwrap()),
                other => panic!("unexpected rdata: {other:?}"),
            }
            assert_eq!(resp.id, 7);
        }
        // 去重后的 -2 名字也能命中，并与裸名指向不同地址。
        let resp = answer_of(&recs, &build_query(8, "node-0-2.aisle", RecordType::AAAA));
        assert_eq!(resp.answers.len(), 1);
        match &resp.answers[0].data {
            RData::AAAA(a) => assert_eq!(a.0, "fdad:ef38:574:b711::2".parse::<Ipv6Addr>().unwrap()),
            other => panic!("unexpected rdata: {other:?}"),
        }
    }

    #[test]
    fn unknown_name_is_nxdomain_and_a_is_nodata() {
        let recs = sample();
        let resp = answer_of(&recs, &build_query(1, "nobody.aisle", RecordType::AAAA));
        assert_eq!(resp.metadata.response_code, ResponseCode::NXDomain);
        assert!(resp.answers.is_empty());

        // 域外名字（有递归意义）也不转发，直接 NXDOMAIN。
        let resp = answer_of(&recs, &build_query(2, "example.com", RecordType::AAAA));
        assert_eq!(resp.metadata.response_code, ResponseCode::NXDomain);

        // A 查询：名字存在 → NOERROR + 空答案（NODATA），不伪造 IPv4。
        let resp = answer_of(&recs, &build_query(3, "node-0.aisle", RecordType::A));
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert!(resp.answers.is_empty());

        // A 查询但名字不存在 → NXDOMAIN。
        let resp = answer_of(&recs, &build_query(4, "nobody", RecordType::A));
        assert_eq!(resp.metadata.response_code, ResponseCode::NXDomain);

        // 其它类型（TXT）同样 NODATA / NXDOMAIN。
        let resp = answer_of(&recs, &build_query(5, "node-0", RecordType::TXT));
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert!(resp.answers.is_empty());
    }

    #[test]
    fn ptr_reverse_lookup_returns_fqdn() {
        let recs = sample();
        let addr: Ipv6Addr = "fdad:ef38:574:b711::1".parse().unwrap();
        // `ip6_arpa_name` 返回完整的 `<nibbles>.ip6.arpa` 名（无尾点）。
        let rev = ip6_arpa_name(addr);
        assert!(rev.ends_with(".ip6.arpa"), "{rev}");
        assert_eq!(parse_ip6_arpa(&rev), Some(addr));
        let resp = answer_of(&recs, &build_query(6, &rev, RecordType::PTR));
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.answers.len(), 1);
        match &resp.answers[0].data {
            RData::PTR(p) => assert_eq!(p.to_string(), "node-0.aisle."),
            other => panic!("unexpected rdata: {other:?}"),
        }
        // 不存在的地址 → NXDOMAIN。
        let missing: Ipv6Addr = "fdad:ef38:574:b711::9".parse().unwrap();
        let resp = answer_of(&recs, &build_query(7, &ip6_arpa_name(missing), RecordType::PTR));
        assert_eq!(resp.metadata.response_code, ResponseCode::NXDomain);
        // 带尾点与大小写不敏感。
        assert_eq!(parse_ip6_arpa(&format!("{rev}.")), Some(addr));
        assert_eq!(parse_ip6_arpa(&rev.to_ascii_uppercase()), Some(addr));
        // 非法反向名不 panic。
        assert_eq!(parse_ip6_arpa("1.2.3.ip6.arpa"), None);
        assert_eq!(parse_ip6_arpa("not-a-reverse-name"), None);
    }

    #[test]
    fn malformed_and_unsupported_requests_map_to_rfc_codes() {
        let recs = sample();
        // 太短 → formerr_for_raw 返回 None（<3 字节）或 12 字节 FORMERR。
        assert_eq!(formerr_for_raw(&[0x01]), None);
        let f = formerr_for_raw(&[0x12, 0x34, 0x00]).unwrap();
        assert_eq!(f[0], 0x12);
        assert_eq!(f[1], 0x34);
        assert_eq!(f[2] & 0x80, 0x80, "QR=1");
        assert_eq!(f[3] & 0x0f, 1, "FORMERR");

        // 截断报文 → decode_request 返回 None；仍能读出报文头时回 FORMERR。
        let raw = build_query(9, "node-0", RecordType::AAAA);
        let truncated = &raw[..10];
        assert!(decode_request(truncated).is_none());
        let fer = query_udp(&recs, truncated).expect("10-byte packet still yields a FORMERR header");
        assert_eq!(fer.len(), 12);
        assert_eq!(fer[3] & 0x0f, 1, "FORMERR");
        assert_eq!(fer[2] & 0x80, 0x80, "QR=1");
        // 连 3 字节报文头都不够 → 不回包（不能可靠构造 ID）。
        assert!(query_udp(&recs, &[0x01, 0x02]).is_none());
        let mut short_hdr = raw[..12].to_vec();
        short_hdr[5] = 1; // 谎报 1 个 answer 但无数据
        let out = query_udp(&recs, &short_hdr).unwrap();
        assert_eq!(out[3] & 0x0f, 1, "FORMERR for truncated body");

        // 非 QUERY opcode（UPDATE=5）→ NOTIMP（rcode 4）。
        let mut update = Message::query();
        update.metadata.id = 11;
        update.metadata.op_code = OpCode::Update;
        let bytes = update.to_vec().unwrap();
        let resp = answer_of(&recs, &bytes);
        assert_eq!(resp.metadata.response_code, ResponseCode::NotImp);

        // 非 IN class → REFUSED。
        let mut chaos = Message::query();
        chaos.metadata.id = 12;
        let mut q = Query::new();
        q.set_name(Name::from_ascii("node-0.").unwrap());
        q.set_query_type(RecordType::AAAA);
        q.set_query_class(DNSClass::CH);
        chaos.add_query(q);
        let bytes = chaos.to_vec().unwrap();
        let resp = answer_of(&recs, &bytes);
        assert_eq!(resp.metadata.response_code, ResponseCode::Refused);

        // 没有 question 的查询 → FORMERR。
        let mut empty = Message::query();
        empty.metadata.id = 13;
        let bytes = empty.to_vec().unwrap();
        let resp = answer_of(&recs, &bytes);
        assert_eq!(resp.metadata.response_code, ResponseCode::FormErr);

        // QR=1 的报文不解（避免应答环）。
        let mut is_response = raw.clone();
        is_response[2] |= 0x80;
        assert!(decode_request(&is_response).is_none());
    }

    #[test]
    fn empty_domain_only_answers_bare_names() {
        let recs = DnsRecords::new(
            "",
            vec![DnsPeer {
                name: "laptop".into(),
                ipv6: "fdad::5".parse().unwrap(),
                endpoint_id_hex: "cc".repeat(32),
            }],
        );
        let ok = answer_of(&recs, &build_query(1, "laptop", RecordType::AAAA));
        assert_eq!(ok.answers.len(), 1);
        let ok2 = answer_of(&recs, &build_query(2, "LAPTOP.", RecordType::AAAA));
        assert_eq!(ok2.answers.len(), 1);
        // 带域后缀则不匹配（因为 domain 为空）。
        let no = answer_of(&recs, &build_query(3, "laptop.aisle", RecordType::AAAA));
        assert_eq!(no.metadata.response_code, ResponseCode::NXDomain);
    }

    #[test]
    fn udp_truncation_sets_tc_and_keeps_question() {
        let recs = sample();
        let req = decode_request(&build_query(21, "node-0.aisle", RecordType::AAAA)).unwrap();
        // 正常路径：不截短。
        let full = recs.encode_for_transport(&req, 512);
        assert_eq!(full[2] & 0x02, 0, "TC must be 0 for a small answer");
        assert!(full.len() > 12);
        // 人为把上限压到小于响应长度 → TC=1、答案为空。
        let cut = recs.encode_for_transport(&req, 20);
        assert_eq!(cut[2] & 0x02, 0x02, "TC must be set when truncated");
        let decoded = Message::from_vec(&cut).unwrap();
        assert!(decoded.answers.is_empty());
        assert_eq!(decoded.queries.len(), 1);
        assert_eq!(decoded.id, 21);
    }
}