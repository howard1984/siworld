//! Command line and loopback lookup service for public payments.
use serde_json::{Value, json};
use siworld_public_payment::{
    Hash, Record, address, hex,
    index::{Index, Published, address_id},
};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    process::ExitCode,
    time::Duration,
};

const HELP: &str = "\
siworld-public-pay

  create  --chain DIR --address TEXT --transaction HEX --opening-file FILE
          Print the public record of one payment you sent.
  verify  --chain DIR --record TEXT
          Check a record against local block files and print the payment.
  address --address TEXT
          Print the public-only spelling and lookup ID of an address.
  serve   --chain DIR --checkpoint HEIGHT [--port 18790]
          Run the lookup service on 127.0.0.1.

DIR holds genesis.bin, genesis-id.bin, header-N.bin and receipt-N.bin.";

fn main() -> ExitCode {
    match run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<String, String> {
    let option = |name: &str| {
        args.iter()
            .position(|value| value == name)
            .and_then(|at| args.get(at + 1))
            .map(String::as_str)
    };
    let need = |name: &str| option(name).ok_or_else(|| format!("{name} is required\n\n{HELP}"));
    match args.first().map(String::as_str) {
        Some("create") => {
            let index = Index::open(Path::new(need("--chain")?))?;
            let recipient = address::read(need("--address")?)?;
            let opening = std::fs::read(need("--opening-file")?).map_err(|e| e.to_string())?;
            let record = Record {
                network: recipient.network,
                genesis: index.context().genesis(),
                transaction: hash(need("--transaction")?)?,
                opening: opening.try_into().map_err(|_| "opening must be 32 bytes")?,
                address: recipient.address,
            };
            Ok(record.to_text())
        }
        Some("verify") => {
            let mut index = Index::open(Path::new(need("--chain")?))?;
            let record = Record::from_text(need("--record")?).map_err(|e| e.to_string())?;
            let id = record.transaction;
            index.publish(record)?;
            match index.payment(&id) {
                None => Err("transaction_not_found".into()),
                Some(mut value) => {
                    let fields = value.as_object_mut().ok_or("internal")?;
                    // No checkpoint is known to a one-off local check.
                    fields.remove("final");
                    serde_json::to_string_pretty(&value).map_err(|e| e.to_string())
                }
            }
        }
        Some("address") => {
            let value = address::read(need("--address")?)?;
            Ok(json!({
                "public_only": address::public_only(value.network, &value.address)?,
                "address_id": hex(&address_id(&value.network, &value.address)),
            })
            .to_string())
        }
        Some("serve") => {
            let mut index = Index::open(Path::new(need("--chain")?))?;
            index.accept_checkpoint(
                need("--checkpoint")?
                    .parse()
                    .map_err(|_| "invalid checkpoint height")?,
            );
            let port = option("--port").unwrap_or("18790");
            let port: u16 = port.parse().map_err(|_| "invalid port")?;
            let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| e.to_string())?;
            eprintln!("listening on http://127.0.0.1:{port}");
            for stream in listener.incoming().flatten() {
                let _ = answer(stream, &mut index);
            }
            Ok(String::new())
        }
        _ => Err(HELP.into()),
    }
}

fn hash(text: &str) -> Result<Hash, String> {
    let ok = text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !ok {
        return Err("expected 64 lower-case hexadecimal characters".into());
    }
    let mut out = [0; 32];
    for (at, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * at..2 * at + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

fn answer(mut stream: TcpStream, index: &mut Index) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut reader = BufReader::new(stream.try_clone()?.take(16 * 1024));
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut length = 0usize;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 || header == "\r\n" {
            break;
        }
        if let Some((name, value)) = header.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().unwrap_or(usize::MAX);
        }
    }
    let mut parts = line.split_whitespace();
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let (status, value) = if length > 8 * 1024 {
        (413, json!({"error": "body_too_large"}))
    } else {
        let mut body = vec![0; length];
        reader.read_exact(&mut body)?;
        route(index, method, target, &String::from_utf8_lossy(&body))
    };
    let body = value.to_string();
    write!(
        stream,
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        if status < 300 { "OK" } else { "Error" },
        body.len()
    )
}

fn route(index: &mut Index, method: &str, target: &str, body: &str) -> (u16, Value) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let parameter = |name: &str| {
        query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(key, _)| *key == name)
            .and_then(|(_, value)| value.parse::<u64>().ok())
    };
    let missing = (404, json!({"error": "not_found"}));
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    match (method, parts.as_slice()) {
        ("GET", ["v1", "status"]) => (200, index.status()),
        ("POST", ["v1", "payments"]) => {
            let record = match Record::from_text(body) {
                Ok(record) => record,
                Err(error) => return (400, json!({"error": error.code()})),
            };
            let id = record.transaction;
            let row = |index: &Index| index.payment(&id).unwrap_or_default();
            match index.publish(record) {
                Ok(Published::Stored) => (201, row(index)),
                Ok(Published::AlreadyStored) => (200, row(index)),
                Ok(Published::Waiting) => (202, json!({"status": "waiting_for_block"})),
                Err(error) => (422, json!({"error": error})),
            }
        }
        ("GET", ["v1", "payments", id]) => hash(id)
            .ok()
            .and_then(|id| index.payment(&id))
            .map_or(missing, |value| (200, value)),
        ("GET", ["v1", "addresses", id, "payments"]) => hash(id).map_or(missing, |id| {
            let after = parameter("after").unwrap_or(0);
            (
                200,
                index.payments(
                    &id,
                    after,
                    parameter("limit").unwrap_or(100).min(100) as usize,
                ),
            )
        }),
        ("GET", ["v1", "blocks", height]) => height
            .parse()
            .ok()
            .and_then(|height| index.evidence(height))
            .map_or(missing, |value| (200, value)),
        _ => missing,
    }
}
