//! Local Cloudflare-compatible DNS API + authoritative UDP DNS server used to
//! drive ACME DNS-01 against a local Pebble CA. Test-only; never deployed.

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

#[derive(Clone)]
struct Record {
    id: String,
    name: String,
    value: String,
}

type Records = Arc<Mutex<Vec<Record>>>;

fn http_server(addr: &str, records: Records) {
    let listener = TcpListener::bind(addr).expect("bind http");
    let mut next_id = 1u64;
    for stream in listener.incoming().flatten() {
        let records = records.clone();
        let mut stream = stream;
        let mut buf = Vec::new();
        let mut headers = [0u8; 4096];
        let n = match stream.read(&mut headers) {
            Ok(n) if n > 0 => n,
            _ => continue,
        };
        buf.extend_from_slice(&headers[..n]);
        let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n");
        let Some(head_end) = head_end else {
            continue;
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let content_length = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        let body_start = head_end + 4;
        while buf.len() < body_start + content_length {
            let mut more = [0u8; 4096];
            match stream.read(&mut more) {
                Ok(0) | Err(_) => break,
                Ok(m) => buf.extend_from_slice(&more[..m]),
            }
        }
        let body =
            String::from_utf8_lossy(&buf[body_start..buf.len().min(body_start + content_length)])
                .into_owned();
        let mut parts = head.lines().next().unwrap_or("").split_whitespace();
        let method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("");
        let (status, response) = match method {
            "POST" if path.ends_with("/dns_records") => {
                let json: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                let name = json
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let value = json
                    .get("content")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let id = format!("rec-{next_id}");
                next_id += 1;
                records.lock().unwrap().push(Record {
                    id: id.clone(),
                    name,
                    value,
                });
                (
                    200,
                    serde_json::json!({"success": true, "result": {"id": id}}).to_string(),
                )
            }
            "DELETE" if path.contains("/dns_records/") => {
                let id = path.rsplit('/').next().unwrap_or("");
                records.lock().unwrap().retain(|r| r.id != id);
                (
                    200,
                    serde_json::json!({"success": true, "result": {"id": id}}).to_string(),
                )
            }
            _ => (404, "{\"success\":false}".to_owned()),
        };
        let resp = format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
            response.len()
        );
        let _ = stream.write_all(resp.as_bytes());
    }
}

fn parse_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    loop {
        let len = *msg.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 {
            return None;
        }
        let label = msg.get(pos..pos + len)?;
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += len;
    }
    Some((labels.join("."), pos))
}

fn build_dns_response(query: &[u8], records: &[Record]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let (qname, mut pos) = parse_name(query, 12)?;
    let qtype = u16::from_be_bytes([*query.get(pos)?, *query.get(pos + 1)?]);
    pos += 4; // qtype + qclass
    let question = &query[12..pos];
    let matching: Vec<&Record> = records
        .iter()
        .filter(|r| r.name.trim_end_matches('.').eq_ignore_ascii_case(&qname))
        .collect();
    let mut resp = Vec::new();
    resp.extend_from_slice(&query[0..2]); // ID
    resp.extend_from_slice(&[0x81, 0x80]); // standard response, no error
    resp.extend_from_slice(&1u16.to_be_bytes());
    let answer_count = if qtype == 16 {
        matching.len() as u16
    } else {
        0
    };
    resp.extend_from_slice(&answer_count.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(question);
    for rec in matching {
        resp.extend_from_slice(&[0xc0, 0x0c]);
        resp.extend_from_slice(&16u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&0u32.to_be_bytes());
        let value = rec.value.as_bytes();
        let rdlen = (value.len() + 1) as u16;
        resp.extend_from_slice(&rdlen.to_be_bytes());
        resp.push(value.len() as u8);
        resp.extend_from_slice(value);
    }
    Some(resp)
}

fn handle_dns_tcp(mut stream: TcpStream, records: Records) {
    loop {
        let mut len_buf = [0u8; 2];
        if stream.read_exact(&mut len_buf).is_err() {
            return;
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        let mut query = vec![0u8; len];
        if stream.read_exact(&mut query).is_err() {
            return;
        }
        let snapshot = records.lock().unwrap().clone();
        let Some(resp) = build_dns_response(&query, &snapshot) else {
            return;
        };
        let prefix = (resp.len() as u16).to_be_bytes();
        if stream.write_all(&prefix).is_err() || stream.write_all(&resp).is_err() {
            return;
        }
    }
}

fn dns_server(addr: &str, records: Records) {
    let listener = TcpListener::bind(addr).expect("bind dns tcp");
    for stream in listener.incoming().flatten() {
        let records = records.clone();
        std::thread::spawn(move || handle_dns_tcp(stream, records));
    }
}

fn main() {
    let dns_addr =
        std::env::var("ACME_MOCK_DNS_ADDR").unwrap_or_else(|_| "0.0.0.0:15353".to_owned());
    let http_addr =
        std::env::var("ACME_MOCK_HTTP_ADDR").unwrap_or_else(|_| "127.0.0.1:19090".to_owned());
    let records: Records = Arc::new(Mutex::new(Vec::new()));
    let dns_records = records.clone();
    eprintln!("acme_mock listening dns={dns_addr} http={http_addr}");
    std::thread::spawn(move || dns_server(&dns_addr, dns_records));
    http_server(&http_addr, records);
}
