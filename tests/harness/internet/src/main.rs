use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, UdpSocket};
use std::thread;
use std::time::Duration;

const ECHO_ADDR: &str = "0.0.0.0:8080";
const TRACKER_ADDR: &str = "0.0.0.0:8000";
const DNS_ADDR: &str = "0.0.0.0:53";
const DNS_ANSWER_IP: [u8; 4] = [10, 232, 0, 10];
const PEER_IP: [u8; 4] = [10, 232, 0, 20];
const PEER_PORT: u16 = 51413;

fn log(msg: &str) {
    println!("{msg}");
    let _ = std::io::stdout().flush();
}

fn http_response(status: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// Reads until the end of the HTTP header block (or EOF/timeout) and returns the request line.
fn read_request_line(stream: &mut TcpStream) -> String {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 16 * 1024 {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let text = String::from_utf8_lossy(&buf);
    text.lines().next().unwrap_or("").trim().to_string()
}

fn serve_echo() {
    let listener = TcpListener::bind(ECHO_ADDR).expect("bind echo");
    for conn in listener.incoming().flatten() {
        thread::spawn(move || {
            let mut stream = conn;
            let ip: IpAddr = match stream.peer_addr() {
                Ok(a) => a.ip(),
                Err(_) => return,
            };
            let _ = read_request_line(&mut stream);
            log(&format!("echo from {ip}"));
            let body = ip.to_string();
            let _ = stream.write_all(&http_response("200 OK", body.as_bytes()));
        });
    }
}

fn tracker_body() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(
        b"d8:completei1e10:incompletei1e8:intervali30e12:min intervali10e5:peers6:",
    );
    body.extend_from_slice(&PEER_IP);
    body.extend_from_slice(&PEER_PORT.to_be_bytes());
    body.push(b'e');
    body
}

fn serve_tracker() {
    let listener = TcpListener::bind(TRACKER_ADDR).expect("bind tracker");
    for conn in listener.incoming().flatten() {
        thread::spawn(move || {
            let mut stream = conn;
            let ip: IpAddr = match stream.peer_addr() {
                Ok(a) => a.ip(),
                Err(_) => return,
            };
            let request_line = read_request_line(&mut stream);
            log(&format!("announce from {ip} {request_line}"));
            let _ = stream.write_all(&http_response("200 OK", &tracker_body()));
        });
    }
}

/// Parses the QNAME starting at `pos`; returns (name, offset after the name).
fn parse_qname(pkt: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    loop {
        let len = *pkt.get(pos)? as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xC0 != 0 {
            return None; // compression is not valid in a question name
        }
        let label = pkt.get(pos + 1..pos + 1 + len)?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        pos += 1 + len;
    }
    Some((labels.join("."), pos))
}

/// Builds the DNS answer for a query; returns (response bytes, qname).
fn build_dns_response(req: &[u8]) -> Option<(Vec<u8>, String)> {
    if req.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([req[4], req[5]]);
    if qdcount < 1 {
        return None;
    }
    let (name, after_name) = parse_qname(req, 12)?;
    let qend = after_name + 4; // QTYPE + QCLASS
    let qtype = u16::from_be_bytes([*req.get(after_name)?, *req.get(after_name + 1)?]);
    let question = req.get(12..qend)?;

    let rd = req[2] & 0x01;
    let opcode = (req[2] >> 3) & 0x0F;
    let answer = qtype == 1;
    let mut resp = Vec::with_capacity(64);
    resp.extend_from_slice(&req[0..2]); // ID
    resp.push(0x80 | (opcode << 3) | rd); // QR=1, opcode and RD copied
    resp.push(0x80); // RA=1, Z=0, RCODE=NOERROR
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    resp.extend_from_slice(&(answer as u16).to_be_bytes()); // ANCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    resp.extend_from_slice(question);
    if answer {
        resp.extend_from_slice(&0xC00Cu16.to_be_bytes()); // name -> question at offset 12
        resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
        resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        resp.extend_from_slice(&DNS_ANSWER_IP);
    }
    Some((resp, name))
}

fn serve_dns() {
    let sock = UdpSocket::bind(DNS_ADDR).expect("bind dns");
    let mut buf = [0u8; 512];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let req = &buf[..n];
        // Only answer queries (QR=0); ignore anything else.
        if req.len() < 12 || req[2] & 0x80 != 0 {
            continue;
        }
        if let Some((resp, name)) = build_dns_response(req) {
            log(&format!("dns query from {} name {}", peer.ip(), name));
            let _ = sock.send_to(&resp, peer);
        }
    }
}

fn main() {
    let threads = [
        thread::spawn(serve_echo),
        thread::spawn(serve_tracker),
        thread::spawn(serve_dns),
    ];
    for t in threads {
        let _ = t.join();
    }
}
