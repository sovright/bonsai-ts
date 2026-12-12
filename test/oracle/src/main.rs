//! Reads one request per line, writes one response per line. Every field is lowercase hex,
//! and an empty field is "-". Requests:
//!   pk     <mode> <K> <S>                 -> <public key>
//!   sign   <mode> <K> <S> <msg> <ctx>     -> <signature>
//!   verify <pk> <msg> <ctx> <sig>         -> 0 | 1
//!   canon  <pk> <msg> <ctx> <sig>         -> 0 | 1
//! Argument order follows the JS API's fields by name; the Rust calls are mapped explicitly.
use std::io::{self, BufRead, Write};
use zpq_blake2_160::{is_canonical, verify, KeyMode, SigningKey};

fn hex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    assert!(s.len() % 2 == 0, "odd hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn out(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn mode(s: &str) -> KeyMode {
    match s {
        "regular" => KeyMode::Regular,
        "custody" => KeyMode::Custody,
        _ => panic!("mode"),
    }
}

fn key(m: &str, k: &str, s: &str) -> SigningKey {
    let mut secret: [u8; 40] = hex(k).try_into().expect("K is 40 bytes");
    let seed: [u8; 20] = hex(s).try_into().expect("S is 20 bytes");
    SigningKey::from_seed(mode(m), &mut secret, seed)
}

fn main() {
    let stdout = io::stdout();
    let mut w = stdout.lock();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let f: Vec<&str> = line.split_whitespace().collect();
        let response = match f.as_slice() {
            ["pk", m, k, s] => out(&key(m, k, s).public_key()),
            ["sign", m, k, s, msg, ctx] => {
                out(&key(m, k, s).sign(&hex(msg), &hex(ctx)).expect("context"))
            }
            // Rust order: (public_key, message, context, signature).
            ["verify", pk, msg, ctx, sig] => {
                (verify(&hex(pk), &hex(msg), &hex(ctx), &hex(sig)) as u8).to_string()
            }
            ["canon", pk, msg, ctx, sig] => {
                (is_canonical(&hex(pk), &hex(msg), &hex(ctx), &hex(sig)) as u8).to_string()
            }
            _ => panic!("bad request: {line}"),
        };
        writeln!(w, "{response}").unwrap();
        w.flush().unwrap();
    }
}
