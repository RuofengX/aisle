//! 真实 UDP/TCP 端到端测试：起本进程 Magic DNS 应答器（随机回环端口），
//! 用标准库 `std::net` 构造 DNS 查询报文并校验应答中的 AAAA = 成员虚拟 IPv6。
//!
//! 不依赖真实 `aisled`/TUN；只用 `aisle_vpn::dns` 的 `serve_udp`/`serve_tcp`。

use std::net::{Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aisle_vpn::dns::{self, DnsCounters, DnsPeer, DnsRecords};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};

const DOMAIN: &str = "aisle";

fn test_records() -> DnsRecords {
    DnsRecords::new(
        DOMAIN,
        vec![
            DnsPeer {
                name: "alice-laptop".into(),
                ipv6: "fdad:ef38:574:b711:82fd:253:9483:2ed0".parse().unwrap(),
                endpoint_id_hex: "aa".repeat(32),
            },
            DnsPeer {
                name: "alice-laptop-2".into(),
                ipv6: "fdad:ef38:574:b711:76ef:46c2:7ea:24ee".parse().unwrap(),
                endpoint_id_hex: "bb".repeat(32),
            },
        ],
    )
}

/// 手写最简 RFC 1035 查询（不依赖 hickory client）：ID + flags(RD=1) + 1 个 question。
fn raw_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    out
}

/// 从原始响应里找第一条 AAAA 的 16 字节地址（不依赖 hickory 解码：按长度跳过
/// question 与 answer 头）。若解不动返回 `None`，测试会失败。
fn parse_first_aaaa_simple(raw: &[u8]) -> Option<(u8, Ipv6Addr)> {
    if raw.len() < 12 {
        return None;
    }
    let rcode = raw[3] & 0x0f;
    if rcode != 0 {
        return Some((rcode, Ipv6Addr::UNSPECIFIED));
    }
    let ancount = u16::from_be_bytes([raw[6], raw[7]]) as usize;
    if ancount == 0 {
        return Some((rcode, Ipv6Addr::UNSPECIFIED));
    }
    // 跳过 question：从 12 开始读标签，遇到 0 结束，再跳 4 字节 QTYPE/QCLASS。
    let mut p = 12usize;
    while p < raw.len() {
        let l = raw[p] as usize;
        p += 1;
        if l == 0 {
            break;
        }
        p += l;
    }
    p += 4;
    if p + 12 > raw.len() {
        return None;
    }
    // 答案 NAME 可能是指向 12 的压缩指针（0xC0 0x0C）。
    if raw[p] & 0xc0 == 0xc0 {
        p += 2;
    }
    if p + 10 > raw.len() {
        return None;
    }
    let rtype = u16::from_be_bytes([raw[p], raw[p + 1]]);
    let rdlen = u16::from_be_bytes([raw[p + 8], raw[p + 9]]) as usize;
    p += 10;
    if rtype == 28 && rdlen == 16 && p + 16 <= raw.len() {
        let mut b = [0u8; 16];
        b.copy_from_slice(&raw[p..p + 16]);
        return Some((rcode, Ipv6Addr::from(b)));
    }
    Some((rcode, Ipv6Addr::UNSPECIFIED))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_dns_answers_aaaa_and_nxdomain_end_to_end() {
    let records = Arc::new(Mutex::new(test_records()));
    let source_records = records.clone();
    let source: dns::RecordsSource = Arc::new(move || source_records.lock().unwrap().clone());
    let counters = Arc::new(DnsCounters::default());

    // 绑定随机端口（端口 0 由内核选）。UDP 与 TCP 需绑同一端口：先绑 UDP 得端口，
    // 再把它当 TCP 端口绑（如果冲突就重试）。
    let mut attempt = 0;
    let (udp_sock, tcp_listener) = loop {
        attempt += 1;
        assert!(attempt < 50, "could not find a free UDP+TCP port pair");
        let udp = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
        let port = udp.local_addr().unwrap().port();
        match tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).await {
            Ok(tcp) => {
                udp.set_nonblocking(true).unwrap();
                let udp = tokio::net::UdpSocket::from_std(udp).expect("tokio udp");
                break (udp, tcp);
            }
            Err(_) => continue,
        }
    };
    let dns_addr = udp_sock.local_addr().unwrap();

    let udp_task = tokio::spawn(dns::serve_udp(
        Arc::new(udp_sock),
        source.clone(),
        counters.clone(),
    ));
    let tcp_task = tokio::spawn(dns::serve_tcp(tcp_listener, source.clone(), counters.clone()));

    // 1. UDP AAAA 命中（裸名）。
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let query = raw_query(0x1234, "alice-laptop.aisle", 28);
    client.send_to(&query, dns_addr).unwrap();
    let mut buf = [0u8; 512];
    let (n, _from) = client.recv_from(&mut buf).expect("udp dns response");
    let raw = &buf[..n];
    assert_eq!(&raw[0..2], &[0x12, 0x34], "id echoed");
    assert_eq!(raw[2] & 0x80, 0x80, "QR=1");
    assert_eq!(raw[3] & 0x0f, 0, "RCODE=NOERROR");
    let (rcode, addr) = parse_first_aaaa_simple(raw).expect("simple parse");
    assert_eq!(rcode, 0);
    assert_eq!(
        addr,
        "fdad:ef38:574:b711:82fd:253:9483:2ed0".parse::<Ipv6Addr>().unwrap()
    );
    // 同一应答能用 hickory 完整解码（验证报文合法）。
    let decoded = Message::from_vec(raw).expect("hickory decode UDP response");
    assert_eq!(decoded.metadata.response_code, ResponseCode::NoError);
    assert!(decoded.metadata.authoritative);
    assert!(matches!(decoded.answers[0].data, RData::AAAA(_)));

    // 2. UDP 去重名（-2）与大小写不敏感。
    let query = raw_query(0x2222, "ALICE-LAPTOP-2.aisle.", 28);
    client.send_to(&query, dns_addr).unwrap();
    let (n, _) = client.recv_from(&mut buf).expect("udp dns response 2");
    let (_, addr2) = parse_first_aaaa_simple(&buf[..n]).unwrap();
    assert_eq!(
        addr2,
        "fdad:ef38:574:b711:76ef:46c2:7ea:24ee".parse::<Ipv6Addr>().unwrap()
    );

    // 3. UDP 不存在的名字 → NXDOMAIN（rcode 3）。
    let query = raw_query(0x3333, "nobody.aisle", 28);
    client.send_to(&query, dns_addr).unwrap();
    let (n, _) = client.recv_from(&mut buf).expect("udp nxdomain response");
    assert!(n >= 12);
    assert_eq!(buf[3] & 0x0f, 3, "NXDOMAIN");
    assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 0, "no answers for NXDOMAIN");

    // 4. UDP A 查询 → NOERROR + 0 答案（NODATA）。
    let query = raw_query(0x4444, "alice-laptop", 1);
    client.send_to(&query, dns_addr).unwrap();
    let (n, _) = client.recv_from(&mut buf).expect("udp nodata response");
    assert!(n >= 12);
    assert_eq!(buf[3] & 0x0f, 0, "NOERROR/NODATA");
    assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 0);
    let _ = n;

    // 5. TCP 同一端口：2 字节大端长度前缀 + 查询 → 前缀 + 应答。
    let mut tcp = TcpStream::connect(dns_addr).expect("tcp connect");
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let query = raw_query(0x5555, "alice-laptop.aisle", 28);
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(&query);
    use std::io::{Read, Write};
    tcp.write_all(&framed).unwrap();
    let mut len_buf = [0u8; 2];
    tcp.read_exact(&mut len_buf).unwrap();
    let want = u16::from_be_bytes(len_buf) as usize;
    let mut resp = vec![0u8; want];
    tcp.read_exact(&mut resp).unwrap();
    let (rcode, addr) = parse_first_aaaa_simple(&resp).expect("tcp simple parse");
    assert_eq!(rcode, 0);
    assert_eq!(
        addr,
        "fdad:ef38:574:b711:82fd:253:9483:2ed0".parse::<Ipv6Addr>().unwrap()
    );
    // 同一 TCP 连接可再发一条（RFC 7766 允许多查询）。
    let query2 = raw_query(0x6666, "nobody.aisle", 28);
    let mut framed2 = Vec::with_capacity(2 + query2.len());
    framed2.extend_from_slice(&(query2.len() as u16).to_be_bytes());
    framed2.extend_from_slice(&query2);
    tcp.write_all(&framed2).unwrap();
    tcp.read_exact(&mut len_buf).unwrap();
    let want2 = u16::from_be_bytes(len_buf) as usize;
    let mut resp2 = vec![0u8; want2];
    tcp.read_exact(&mut resp2).unwrap();
    assert_eq!(resp2[3] & 0x0f, 3, "second TCP query NXDOMAIN");
    drop(tcp);

    // 6. 名字表在运行时更新（模拟 NetInfo 变化）：新名字立即可解析。
    {
        let mut guard = records.lock().unwrap();
        let mut peers = guard.peers().to_vec();
        peers.push(DnsPeer {
            name: "new-node".into(),
            ipv6: "fdad::99".parse().unwrap(),
            endpoint_id_hex: "cc".repeat(32),
        });
        *guard = DnsRecords::new(DOMAIN, peers);
    }
    let query = raw_query(0x7777, "new-node", 28);
    client.send_to(&query, dns_addr).unwrap();
    let (n, _) = client.recv_from(&mut buf).expect("udp dynamic record");
    let (_, addr3) = parse_first_aaaa_simple(&buf[..n]).unwrap();
    assert_eq!(addr3, "fdad::99".parse::<Ipv6Addr>().unwrap());

    // 7. 计数：queries 与 udp/tcp 响应数都递增；无 errors。
    // （等待响应任务完成计数：响应发出前已自增，这里直接断言。）
    let wait_until = |pred: &dyn Fn() -> bool| -> bool {
        for _ in 0..200 {
            if pred() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        pred()
    };
    assert!(
        wait_until(&|| counters.udp_responses.load(Ordering::Relaxed) == 5),
        "udp_responses={}",
        counters.udp_responses.load(Ordering::Relaxed)
    );
    assert!(
        wait_until(&|| counters.tcp_responses.load(Ordering::Relaxed) == 2),
        "tcp_responses={}",
        counters.tcp_responses.load(Ordering::Relaxed)
    );
    assert_eq!(counters.errors.load(Ordering::Relaxed), 0);
    assert_eq!(counters.queries.load(Ordering::Relaxed), 7);

    udp_task.abort();
    tcp_task.abort();
}

/// 用 hickory 自身的编码器构造查询（验证外部客户端互通性）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_dns_interoperates_with_hickory_encoded_query() {
    let records = test_records();
    let source: dns::RecordsSource = Arc::new(move || records.clone());
    let counters = Arc::new(DnsCounters::default());
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    let udp = Arc::new(udp);
    let task = tokio::spawn(dns::serve_udp(udp.clone(), source, counters.clone()));

    let mut q = Message::query();
    q.metadata.id = 0xabcd;
    let mut query = hickory_proto::op::Query::new();
    query.set_name(Name::from_ascii("alice-laptop.aisle.").unwrap());
    query.set_query_type(RecordType::PTR);
    query.set_query_class(DNSClass::IN);
    q.add_query(query);
    // 用 PTR 查一个普通的 device 名：名字存在但该名下没有 PTR 记录（PTR 只在
    // 反向 ip6.arpa 名下有意义）→ NOERROR/NODATA。
    let raw = q.to_vec().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    client.send_to(&raw, addr).unwrap();
    let mut buf = [0u8; 512];
    let (n, _) = client.recv_from(&mut buf).expect("response");
    let resp = Message::from_vec(&buf[..n]).expect("decode");
    assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
    assert!(resp.answers.is_empty());
    task.abort();
}

/// 真实 UDP 超长响应：把 `max_udp_bytes` 压到 32 → AAAA 应答放不下 → 置 TC=1、
/// 保留问题段、不带答案；用 TCP 同一端口重查拿到完整 AAAA。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_oversized_answer_sets_tc_and_tcp_returns_full_record() {
    let records = test_records();
    let source: dns::RecordsSource = Arc::new(move || records.clone());
    let counters = Arc::new(DnsCounters::default());
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    let udp = Arc::new(udp);
    let udp_task = tokio::spawn(dns::serve_udp_with_max(
        udp.clone(),
        source.clone(),
        counters.clone(),
        32, // 人为压小：名字问题段 + 应答放不下
    ));
    let tcp = tokio::net::TcpListener::bind(addr).await.unwrap();
    let tcp_task = tokio::spawn(dns::serve_tcp(tcp, source, counters.clone()));

    // UDP 查询：TC=1、答案为空、问题段保留。
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let q = raw_query(0x8888, "alice-laptop.aisle", 28);
    client.send_to(&q, addr).unwrap();
    let mut buf = [0u8; 512];
    let (n, _) = client.recv_from(&mut buf).expect("udp tc response");
    let resp = &buf[..n];
    assert_eq!(resp[2] & 0x02, 0x02, "TC bit must be set when UDP answer exceeds limit");
    assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0, "truncated response has no answers");
    let decoded = Message::from_vec(resp).expect("decode tc response");
    assert!(decoded.metadata.truncation);
    assert_eq!(decoded.queries.len(), 1, "question section kept so the client can retry over TCP");

    // TCP 回退：同一端口、同一查询拿到完整 AAAA。
    let mut tcp_client = TcpStream::connect(addr).expect("tcp connect");
    tcp_client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut framed = Vec::with_capacity(2 + q.len());
    framed.extend_from_slice(&(q.len() as u16).to_be_bytes());
    framed.extend_from_slice(&q);
    use std::io::{Read, Write};
    tcp_client.write_all(&framed).unwrap();
    let mut len_buf = [0u8; 2];
    tcp_client.read_exact(&mut len_buf).unwrap();
    let want = u16::from_be_bytes(len_buf) as usize;
    let mut tcp_resp = vec![0u8; want];
    tcp_client.read_exact(&mut tcp_resp).unwrap();
    let full = Message::from_vec(&tcp_resp).expect("decode tcp full");
    assert!(!full.metadata.truncation, "TCP response must not be truncated");
    assert_eq!(full.answers.len(), 1);
    match &full.answers[0].data {
        RData::AAAA(a) => {
            assert_eq!(a.0, "fdad:ef38:574:b711:82fd:253:9483:2ed0".parse::<Ipv6Addr>().unwrap())
        }
        other => panic!("unexpected rdata: {other:?}"),
    }
    drop(tcp_client);
    udp_task.abort();
    tcp_task.abort();
}
