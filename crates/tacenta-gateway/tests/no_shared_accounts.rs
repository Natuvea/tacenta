//! The gateway as an operator without PostgreSQL runs it: the real binary, no
//! `DATABASE_URL`. A tenant it made would exist only in its own memory, and
//! its API key would be refused by the server, so it must make none.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};

struct Gateway(Child);
impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Ask over a plain socket; the whole answer as text.
fn ask(addr: &str, method: &str, path: &str, body: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer
}

#[test]
fn a_gateway_without_the_servers_accounts_makes_no_tenant() {
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = free.local_addr().unwrap().to_string();
    drop(free);
    let mut child = Command::new(env!("CARGO_BIN_EXE_tacenta-gateway"))
        .env_remove("DATABASE_URL")
        .env("GATEWAY_BIND", &addr)
        .env("GATEWAY_ACCOUNT_DELETION", "on")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut log = BufReader::new(child.stderr.take().unwrap()).lines();
    let _gateway = Gateway(child);
    assert!(
        log.any(|line| line.unwrap().contains("listening on")),
        "the gateway did not start"
    );
    // Keep the pipe open: the gateway goes on logging to it.
    let _log = log;

    let who = r#""email":"admin@acme.example","password":"correct horse""#;
    for (path, rest) in [
        ("/v1/tenants", r#","username":"acme""#),
        ("/v1/tenants/keys/create", ""),
        ("/v1/tenants/keys/list", ""),
        ("/v1/tenants/keys/revoke", r#","prefix":"x""#),
    ] {
        let answer = ask(&addr, "POST", path, &format!("{{{who}{rest}}}"));
        assert!(answer.starts_with("HTTP/1.1 503"), "{path}: {answer}");
        assert!(answer.contains("no_shared_accounts"), "{path}: {answer}");
        assert!(!answer.contains("api_key"), "{path}: {answer}");
    }
    // Nor does it take a request to delete an account it does not have.
    let who = r#"{"organisation":"acme","username":"alice","password":"correct horse"}"#;
    let answer = ask(&addr, "POST", "/v1/account/delete", who);
    assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");

    // What a development server needs of it still works.
    let answer = ask(&addr, "GET", "/.well-known/tacenta", "");
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
}
