use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};

use super::{protocol::push_string, until};

pub(super) const USER: &[u8] = b"pageant-login-probe";
const ALGORITHM: &[u8] = b"ssh-ed25519";

// One synthetic SSH_MSG_USERAUTH_REQUEST, including the SSH string session ID.
pub(super) struct Login {
    pub key: Vec<u8>,
    pub data: Vec<u8>,
    pub signature: Vec<u8>,
    pub request: Vec<u8>,
}

impl Login {
    pub fn new() -> Self {
        let signer = SigningKey::from_bytes(&[42; 32]);
        let mut key = vec![];
        push_string(&mut key, ALGORITHM);
        push_string(&mut key, signer.verifying_key().as_bytes());
        let mut data = vec![];
        push_string(&mut data, &[37; 32]);
        data.push(50);
        push_string(&mut data, USER);
        push_string(&mut data, b"ssh-connection");
        push_string(&mut data, b"publickey");
        data.push(1);
        push_string(&mut data, ALGORITHM);
        push_string(&mut data, &key);

        let mut signature = vec![];
        push_string(&mut signature, ALGORITHM);
        push_string(&mut signature, &signer.sign(&data).to_bytes());
        let mut request = vec![13];
        push_string(&mut request, &key);
        push_string(&mut request, &data);
        request.extend(0u32.to_be_bytes());
        Self {
            key,
            data,
            signature,
            request,
        }
    }

    pub fn list(&self, comment: &str) -> Value {
        json!({"result":{"keys":[{
            "key_id":"demo","algorithm":"ssh-ed25519",
            "public_key_blob": B64.encode(&self.key),"comment":comment
        }]}})
    }
}

pub(super) struct Server {
    listener: TcpListener,
    pub url: String,
    pub token: String,
}

impl Server {
    pub fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let token = format!("skv_ak_{:032x}_{}", addr.port(), "A".repeat(52));
        Self {
            listener,
            url: format!("http://{addr}"),
            token,
        }
    }

    pub fn idle(&self) {
        assert!(
            matches!(self.listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock),
            "unexpected loopback request"
        );
    }

    pub fn receive(&self, method_path: &str) -> (TcpStream, Vec<u8>) {
        let mut incoming = None;
        until(|| {
            incoming = self.listener.accept().ok();
            incoming.is_some()
        });
        let stream = incoming.unwrap().0;
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut input = BufReader::new(&stream);
        let mut lines = input.by_ref().lines();
        assert_eq!(
            lines.next().unwrap().unwrap(),
            format!("{method_path} HTTP/1.1")
        );
        let mut size = 0;
        let mut authorized = false;
        for line in lines {
            let line = line.unwrap();
            if line.is_empty() {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            if name.eq_ignore_ascii_case("authorization") {
                assert!(!authorized && value.trim() == format!("Bearer {}", self.token));
                authorized = true;
            } else if name.eq_ignore_ascii_case("content-length") {
                size = value.trim().parse().unwrap();
            }
        }
        assert!(authorized && size <= 8192);
        let mut body = vec![0; size];
        input.read_exact(&mut body).unwrap();
        (stream, body)
    }

    pub fn list(&self, keys: Value) {
        let (stream, body) = self.receive("GET /api/agent/v1/keys");
        assert!(body.is_empty());
        reply(stream, 200, keys);
    }

    pub fn sign(&self, login: &Login) -> TcpStream {
        let (stream, body) = self.receive("POST /api/agent/v1/sign");
        // Exact object comparison also rejects a fabricated binding_id.
        assert!(
            serde_json::from_slice::<Value>(&body).unwrap()
                == json!({
                    "public_key_blob":B64.encode(&login.key), "data":B64.encode(&login.data), "flags":0
                })
        );
        stream
    }
}

pub(super) fn reply(mut stream: TcpStream, status: u16, body: Value) {
    let body = body.to_string();
    write!(
        stream,
        "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
}
