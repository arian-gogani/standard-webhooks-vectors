// Runner for the OFFICIAL standardwebhooks Rust reference library.
//
// Emits the corpus runner protocol (one JSON object per line) so
// verify.py --compare can measure agreement between the reference library and
// this corpus.
//
//     cargo run --quiet --manifest-path runners/official/rust/Cargo.toml
//
// Rust makes this the cleanest runner of the set: `verify_with_timestamp`
// takes `now` as a parameter, so there is no clock to monkeypatch, and the
// library verifies raw `&[u8]`, so there is no post-verify JSON parse to work
// around (unlike the Ruby reference library).
//
// Verdict mapping: the library returns a typed Result, never panicking on
// malformed input, so Ok is a clean PASS and any Err is a clean FAIL. That the
// whole corpus runs without a panic is itself a result worth recording.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use http::{HeaderMap, HeaderName, HeaderValue};
use serde_json::Value;
use standardwebhooks::{Webhook, WebhookAsymmetric};
use std::path::Path;

fn decode_payload(vector: &Value) -> Vec<u8> {
    let encoding = vector
        .get("payload_encoding")
        .and_then(Value::as_str)
        .unwrap_or("utf8");
    let payload = vector["payload"].as_str().unwrap_or("");
    if encoding == "base64" {
        B64.decode(payload).unwrap_or_default()
    } else {
        payload.as_bytes().to_vec()
    }
}

fn build_headers(vector: &Value) -> HeaderMap {
    // HeaderName normalizes case (HTTP field names are case-insensitive), which
    // is exactly where this library diverges from the Ruby one. A header value
    // the http crate rejects (for example fullwidth digits, which are not
    // visible ASCII) is simply not inserted, so the library then sees the
    // header as missing and rejects, which is the behavior we want to measure.
    let mut headers = HeaderMap::new();
    if let Some(obj) = vector["headers"].as_object() {
        for (k, v) in obj {
            let name = HeaderName::from_bytes(k.as_bytes());
            let val = v.as_str().and_then(|s| HeaderValue::from_bytes(s.as_bytes()).ok());
            if let (Ok(name), Some(val)) = (name, val) {
                headers.insert(name, val);
            }
        }
    }
    headers
}

fn key_str<'a>(corpus: &'a Value, reference: &str, field: &str) -> &'a str {
    corpus["keys"][reference][field].as_str().unwrap_or("")
}

fn recompute(corpus: &Value, vector: &Value) -> serde_json::Map<String, Value> {
    // Producer-side check for symmetric produced_by entries, using the library's
    // own sign(). Asymmetric signing needs the private seed and a different
    // type; omitted, and the compare harness skips missing entries.
    let mut out = serde_json::Map::new();
    let headers = &vector["headers"];
    let header_msg_id = headers["webhook-id"]
        .as_str()
        .or_else(|| headers["Webhook-Id"].as_str())
        .unwrap_or("");
    let header_ts = headers["webhook-timestamp"]
        .as_str()
        .or_else(|| headers["Webhook-Timestamp"].as_str())
        .unwrap_or("");
    if let Some(entries) = vector["signature_entries"].as_array() {
        for (index, entry) in entries.iter().enumerate() {
            let produced = &entry["produced_by"];
            if produced.get("scheme").and_then(Value::as_str) != Some("symmetric") {
                continue;
            }
            let secret = key_str(corpus, produced["key_ref"].as_str().unwrap_or(""), "whsec");
            let msg_id = produced["msg_id"].as_str().unwrap_or(header_msg_id);
            let ts_str = produced["timestamp"].as_str().unwrap_or(header_ts);
            let body = match produced.get("payload").and_then(Value::as_str) {
                Some(p) => p.as_bytes().to_vec(),
                None => decode_payload(vector),
            };
            let value = match (Webhook::new(secret), ts_str.parse::<i64>()) {
                (Ok(wh), Ok(ts)) => wh
                    .sign(msg_id, ts, &body)
                    .unwrap_or_else(|e| format!("SIGN_ERROR:{e:?}")),
                (Err(e), _) => format!("SIGN_ERROR:{e:?}"),
                (_, Err(_)) => "SIGN_ERROR:bad_timestamp".to_string(),
            };
            out.insert(index.to_string(), Value::String(value));
        }
    }
    out
}

fn verdict(corpus: &Value, vector: &Value) -> (&'static str, String) {
    let now = vector["now"].as_i64().unwrap_or(0);
    let payload = decode_payload(vector);
    let headers = build_headers(vector);
    let consumer = &vector["consumer"];
    let result = if consumer["scheme"].as_str() == Some("symmetric") {
        let secret = key_str(corpus, consumer["secret_ref"].as_str().unwrap_or(""), "whsec");
        match Webhook::new(secret) {
            Ok(wh) => wh.verify_with_timestamp(&payload, &headers, now).map_err(|e| format!("{e:?}")),
            Err(e) => Err(format!("constructor:{e:?}")),
        }
    } else {
        let keys: Vec<String> = consumer["public_key_refs"]
            .as_array()
            .map(|a| a.iter().map(|r| key_str(corpus, r.as_str().unwrap_or(""), "whpk").to_string()).collect())
            .unwrap_or_default();
        let endpoint = consumer["endpoint_id"].as_str().unwrap_or("");
        match WebhookAsymmetric::new(endpoint, &keys) {
            Ok(wh) => wh.verify_with_timestamp(&payload, &headers, now).map_err(|e| format!("{e:?}")),
            Err(e) => Err(format!("constructor:{e:?}")),
        }
    };
    match result {
        Ok(()) => ("PASS", "ok".to_string()),
        Err(_) => ("FAIL", "signature_mismatch".to_string()),
    }
}

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..");
    let corpus: Value =
        serde_json::from_slice(&std::fs::read(root.join("vectors.json")).expect("read vectors.json"))
            .expect("parse vectors.json");

    for vector in corpus["vectors"].as_array().expect("vectors array") {
        let (v, cls) = verdict(&corpus, vector);
        let line = serde_json::json!({
            "id": vector["id"],
            "verdict": v,
            "class": cls,
            "recomputed": recompute(&corpus, vector),
        });
        println!("{line}");
    }
}
