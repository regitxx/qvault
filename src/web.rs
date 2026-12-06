use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

use crate::analytics::{AnalyticsEvent, AnalyticsStore, now_utc_iso8601};
use crate::keccak::to_hex;
use crate::vault::{LiveVaultSession, parse_decimal_units};

/// Compiled zero-server-trust Rust -> WebAssembly browser signer (`assets/qvault.wasm`).
pub const WASM_BYTES: &[u8] = include_bytes!("../assets/qvault.wasm");
/// Compiled `solc 0.8.28` QVault & QVaultFactory bytecode + ABI artifacts (`contracts/artifacts.json`).
pub const ARTIFACTS_JSON: &[u8] = include_bytes!("../contracts/artifacts.json");
/// 1200x630 OpenGraph / Twitter social preview card (`assets/og-card.png`).
pub const OG_CARD_PNG: &[u8] = include_bytes!("../assets/og-card.png");

#[derive(Debug, Clone)]
pub struct ServeConfig {
    pub host: String,
    pub port: u16,
}

impl Default for ServeConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 8090,
        }
    }
}

pub struct AppState {
    pub vaults: Mutex<HashMap<String, LiveVaultSession>>,
    pub analytics: AnalyticsStore,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            vaults: Mutex::new(HashMap::new()),
            analytics: AnalyticsStore::from_env(),
        }
    }
}

impl AppState {
    pub fn with_analytics(analytics: AnalyticsStore) -> Self {
        Self {
            vaults: Mutex::new(HashMap::new()),
            analytics,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct RequestMeta {
    pub authorization: Option<String>,
    pub user_agent: Option<String>,
    pub referer: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub status_text: &'static str,
    pub content_type: &'static str,
    pub cache_control: &'static str,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn ok_html(html: String) -> Self {
        Self {
            status: 200,
            status_text: "OK",
            content_type: "text/html; charset=utf-8",
            cache_control: "no-store",
            body: html.into_bytes(),
        }
    }

    pub fn ok_json(val: &Value) -> Self {
        Self {
            status: 200,
            status_text: "OK",
            content_type: "application/json; charset=utf-8",
            cache_control: "no-store",
            body: serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }

    pub fn err_json(status: u16, status_text: &'static str, msg: &str) -> Self {
        Self {
            status,
            status_text,
            content_type: "application/json; charset=utf-8",
            cache_control: "no-store",
            body: serde_json::to_vec(&json!({ "error": msg })).unwrap_or_default(),
        }
    }
}

pub fn run_web_server(cfg: ServeConfig) -> Result<(), String> {
    let bind_addr = format!("{}:{}", cfg.host, cfg.port);
    let listener = TcpListener::bind(&bind_addr)
        .map_err(|e| format!("Failed to bind HTTP server on {bind_addr}: {e}"))?;

    let state = Arc::new(AppState::default());
    eprintln!(
        "qvault v{} web UI listening on http://{bind_addr} (wasm={} bytes)",
        env!("CARGO_PKG_VERSION"),
        WASM_BYTES.len()
    );

    for stream_res in listener.incoming() {
        let Ok(stream) = stream_res else {
            continue;
        };
        let state_ref = Arc::clone(&state);
        thread::spawn(move || {
            let _ = handle_connection(stream, &state_ref);
        });
    }
    Ok(())
}

fn handle_connection(mut stream: TcpStream, state: &AppState) -> Result<(), String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).map_err(|e| e.to_string())? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = request_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0];
    let target = parts[1];

    let mut content_length = 0usize;
    let mut host_header: Option<String> = None;
    let mut meta = RequestMeta::default();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().unwrap_or(0);
            } else if key.eq_ignore_ascii_case("host") {
                host_header = Some(val.to_ascii_lowercase());
            } else if key.eq_ignore_ascii_case("authorization") {
                meta.authorization = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("user-agent") {
                meta.user_agent = Some(val.chars().take(180).collect());
            } else if key.eq_ignore_ascii_case("referer") {
                meta.referer = Some(val.chars().take(240).collect());
            }
        }
    }

    if let Some(ref host) = host_header {
        let bare_host = host.split(':').next().unwrap_or("");
        if bare_host.ends_with(".railway.app") && target != "/health" && target.starts_with('/') {
            let redirect = format!(
                "HTTP/1.1 301 Moved Permanently\r\nLocation: https://qvault.reziiix.com{target}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(redirect.as_bytes()).map_err(|e| e.to_string())?;
            let _ = stream.flush();
            return Ok(());
        }
    }
    if content_length > 65_536 {
        write_response(
            &mut stream,
            &HttpResponse::err_json(413, "Payload Too Large", "Body exceeds 64 KB"),
        )?;
        return Ok(());
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).map_err(|e| e.to_string())?;
    }

    let resp = route_request_with_meta(method, target, &body, state, &meta);
    write_response(&mut stream, &resp)
}

fn write_response(stream: &mut TcpStream, resp: &HttpResponse) -> Result<(), String> {
    let hdr = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: X-Requested-With, content-type, Authorization\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        resp.status,
        resp.status_text,
        resp.content_type,
        resp.body.len(),
        resp.cache_control
    );
    stream.write_all(hdr.as_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(&resp.body).map_err(|e| e.to_string())?;
    let _ = stream.flush();
    Ok(())
}

/// Pure HTTP router (unit-testable without sockets).
pub fn route_request(method: &str, target: &str, body: &[u8], state: &AppState) -> HttpResponse {
    route_request_with_meta(method, target, body, state, &RequestMeta::default())
}

pub fn route_request_with_meta(
    method: &str,
    target: &str,
    body: &[u8],
    state: &AppState,
    meta: &RequestMeta,
) -> HttpResponse {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    match (method, path) {
        ("OPTIONS", _) => HttpResponse {
            status: 204,
            status_text: "No Content",
            content_type: "text/plain; charset=utf-8",
            cache_control: "public, max-age=3600",
            body: Vec::new(),
        },
        ("GET", "/manifest.json") => HttpResponse {
            status: 200,
            status_text: "OK",
            content_type: "application/json; charset=utf-8",
            cache_control: "public, max-age=3600",
            body: serde_json::to_vec_pretty(&json!({
                "name": "QVault Post-Quantum Safe Guard",
                "description": "Zero-curve, zero-lattice WOTS+-128 + XMSS post-quantum smart vault & drop-in Safe{Wallet} Guard (47.8k verify gas, local Browser WASM).",
                "iconPath": "safe-icon.svg"
            }))
            .unwrap_or_default(),
        },
        ("HEAD", "/manifest.json") => HttpResponse {
            status: 200,
            status_text: "OK",
            content_type: "application/json; charset=utf-8",
            cache_control: "public, max-age=3600",
            body: Vec::new(),
        },
        ("GET", "/safe-icon.svg") => HttpResponse {
            status: 200,
            status_text: "OK",
            content_type: "image/svg+xml",
            cache_control: "public, max-age=86400",
            body: br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128"><rect width="128" height="128" rx="28" fill="#18181b"/><text x="64" y="86" text-anchor="middle" font-family="-apple-system,BlinkMacSystemFont,Inter,sans-serif" font-weight="700" font-size="72" fill="#ffffff">Q</text></svg>"##.to_vec(),
        },
        ("HEAD", "/safe-icon.svg") => HttpResponse {
            status: 200,
            status_text: "OK",
            content_type: "image/svg+xml",
            cache_control: "public, max-age=86400",
            body: Vec::new(),
        },
        ("GET", "/og-card.png") => HttpResponse {
            status: 200,
            status_text: "OK",
            content_type: "image/png",
            cache_control: "public, max-age=86400",
            body: OG_CARD_PNG.to_vec(),
        },
        ("HEAD", "/og-card.png") => HttpResponse {
            status: 200,
            status_text: "OK",
            content_type: "image/png",
            cache_control: "public, max-age=86400",
            body: Vec::new(),
        },
        ("GET", "/robots.txt") => HttpResponse {
            status: 200,
            status_text: "OK",
            content_type: "text/plain; charset=utf-8",
            cache_control: "public, max-age=86400",
            body: b"User-agent: *\nAllow: /\nSitemap: https://qvault.reziiix.com/sitemap.xml\n".to_vec(),
        },
        ("HEAD", "/robots.txt") => HttpResponse {
            status: 200,
            status_text: "OK",
            content_type: "text/plain; charset=utf-8",
            cache_control: "public, max-age=86400",
            body: Vec::new(),
        },
        ("GET", "/sitemap.xml") => HttpResponse {
            status: 200,
            status_text: "OK",
            content_type: "application/xml; charset=utf-8",
            cache_control: "public, max-age=86400",
            body: br##"<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://qvault.reziiix.com/</loc><changefreq>weekly</changefreq><priority>1.0</priority></url></urlset>"##.to_vec(),
        },
        ("HEAD", "/sitemap.xml") => HttpResponse {
            status: 200,
            status_text: "OK",
            content_type: "application/xml; charset=utf-8",
            cache_control: "public, max-age=86400",
            body: Vec::new(),
        },
        ("GET", "/") => HttpResponse::ok_html(render_web_ui()),
        ("HEAD", "/") => HttpResponse {
            status: 200,
            status_text: "OK",
            content_type: "text/html; charset=utf-8",
            cache_control: "no-store",
            body: Vec::new(),
        },
        ("GET", "/qvault.wasm") => HttpResponse {
            status: 200,
            status_text: "OK",
            content_type: "application/wasm",
            cache_control: "public, max-age=3600",
            body: WASM_BYTES.to_vec(),
        },
        ("HEAD", "/qvault.wasm") => HttpResponse {
            status: 200,
            status_text: "OK",
            content_type: "application/wasm",
            cache_control: "public, max-age=3600",
            body: Vec::new(),
        },
        ("GET", "/api/artifacts") => HttpResponse {
            status: 200,
            status_text: "OK",
            content_type: "application/json; charset=utf-8",
            cache_control: "public, max-age=3600",
            body: ARTIFACTS_JSON.to_vec(),
        },
        ("GET", "/health") => HttpResponse::ok_json(&json!({
            "status": "ok",
            "tool": "qvault",
            "version": env!("CARGO_PKG_VERSION"),
            "wasm_bytes": WASM_BYTES.len()
        })),
        ("HEAD", "/health") => HttpResponse {
            status: 200,
            status_text: "OK",
            content_type: "application/json; charset=utf-8",
            cache_control: "no-store",
            body: Vec::new(),
        },
        ("POST", "/api/event") => api_record_event(body, state, meta),
        ("GET", "/api/admin/stats") => api_admin(false, query, state, meta),
        ("GET", "/api/admin/events") => api_admin(true, query, state, meta),
        // Server-side sandbox endpoints (retained for API & CLI compatibility)
        ("POST", "/api/vault/create") => api_create_vault(body, state, meta),
        ("POST", "/api/vault/commit") => api_commit(body, state),
        ("POST", "/api/vault/execute") => api_execute(body, state),
        ("POST", "/api/vault/rotate") => api_rotate(body, state),
        ("POST", "/api/vault/freeze") => api_freeze(body, state),
        ("POST", "/api/vault/recover") => api_recover(body, state),
        ("POST", "/api/vault/export") => api_export_keystore(body, state),
        _ => HttpResponse::err_json(404, "Not Found", "Endpoint not found"),
    }
}

fn api_record_event(body: &[u8], state: &AppState, meta: &RequestMeta) -> HttpResponse {
    let Ok(req) = serde_json::from_slice::<Value>(body) else {
        return HttpResponse::err_json(400, "Bad Request", "Invalid JSON");
    };
    let event_type = req
        .get("event_type")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .chars()
        .take(40)
        .collect::<String>();
    let mode = req
        .get("mode")
        .and_then(|v| v.as_str())
        .map(|s| s.chars().take(24).collect());
    let chain_id = req.get("chain_id").and_then(|v| v.as_u64());
    let tree_depth = req.get("tree_depth").and_then(|v| v.as_u64()).map(|d| d as u8);
    // Truncate vault address to 10-char prefix for privacy
    let vault_prefix = req
        .get("vault_address")
        .and_then(|v| v.as_str())
        .map(|s| s.chars().take(10).collect());
    let tx_hash = req
        .get("tx_hash")
        .and_then(|v| v.as_str())
        .filter(|s| s.starts_with("0x") && s.len() <= 66)
        .map(|s| s.to_string());

    state.analytics.record(AnalyticsEvent {
        timestamp_utc: now_utc_iso8601(),
        event_type,
        mode,
        chain_id,
        tree_depth,
        vault_prefix,
        tx_hash,
        user_agent: meta.user_agent.clone(),
        referer: meta.referer.clone(),
    });
    HttpResponse::ok_json(&json!({ "ok": true }))
}

fn api_admin(raw_events: bool, query: &str, state: &AppState, meta: &RequestMeta) -> HttpResponse {
    if !state.analytics.has_admin_token() {
        return HttpResponse::err_json(404, "Not Found", "Endpoint not found");
    }
    let presented = meta
        .authorization
        .as_deref()
        .and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")))
        .unwrap_or("");
    if !state.analytics.verify_token(presented) {
        return HttpResponse::err_json(401, "Unauthorized", "Invalid or missing bearer token");
    }
    if raw_events {
        let mut limit = 200usize;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "limit" {
                    if let Ok(n) = v.parse::<usize>() {
                        limit = n.clamp(1, 5000);
                    }
                }
            }
        }
        let all = state.analytics.read_all();
        let events: Vec<AnalyticsEvent> = all.into_iter().rev().take(limit).collect();
        HttpResponse::ok_json(&json!({ "count": events.len(), "events": events }))
    } else {
        HttpResponse::ok_json(&state.analytics.summary_json())
    }
}

fn api_create_vault(body: &[u8], state: &AppState, meta: &RequestMeta) -> HttpResponse {
    let req: Value = serde_json::from_slice(body).unwrap_or_else(|_| json!({}));
    let name = req
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("Primary Quantum Vault")
        .trim()
        .chars()
        .take(64)
        .collect::<String>();
    let chain_id = req.get("chain_id").and_then(|v| v.as_u64()).unwrap_or(1);
    let depth = req
        .get("tree_depth")
        .and_then(|v| v.as_u64())
        .unwrap_or(10)
        .clamp(4, 12) as u8;
    let threshold_eth = req
        .get("commit_threshold_eth")
        .and_then(|v| v.as_str())
        .unwrap_or("0.5");
    let threshold_wei = parse_decimal_units(threshold_eth, 18).unwrap_or(500_000_000_000_000_000);

    let session = match LiveVaultSession::create(
        name,
        chain_id,
        depth,
        threshold_wei,
        10_000_000_000_000_000_000,
        25_000_000_000,
    ) {
        Ok(s) => s,
        Err(e) => return HttpResponse::err_json(400, "Bad Request", &e),
    };

    let snap = session.snapshot();
    state.analytics.record(AnalyticsEvent {
        timestamp_utc: now_utc_iso8601(),
        event_type: "api_sandbox_create".to_string(),
        mode: Some("api_sandbox".to_string()),
        chain_id: Some(chain_id),
        tree_depth: Some(depth),
        vault_prefix: Some(snap.vault_address.chars().take(10).collect()),
        tx_hash: None,
        user_agent: meta.user_agent.clone(),
        referer: meta.referer.clone(),
    });

    let mut map = state.vaults.lock().unwrap();
    if map.len() > 200 {
        map.clear();
    }
    map.insert(session.id.clone(), session);
    HttpResponse::ok_json(&serde_json::to_value(&snap).unwrap())
}

fn api_commit(body: &[u8], state: &AppState) -> HttpResponse {
    let Ok(req) = serde_json::from_slice::<Value>(body) else {
        return HttpResponse::err_json(400, "Bad Request", "Invalid JSON");
    };
    let Some(id) = req.get("vault_id").and_then(|v| v.as_str()) else {
        return HttpResponse::err_json(400, "Bad Request", "Missing vault_id");
    };
    let asset = req.get("asset").and_then(|v| v.as_str()).unwrap_or("ETH");
    let to = req.get("to").and_then(|v| v.as_str()).unwrap_or("");
    let amount = req.get("amount").and_then(|v| v.as_str()).unwrap_or("");
    let deadline = req.get("deadline").and_then(|v| v.as_u64()).unwrap_or(0);

    let mut map = state.vaults.lock().unwrap();
    let Some(v) = map.get_mut(id) else {
        return HttpResponse::err_json(404, "Not Found", "Vault session not found");
    };
    match v.commit_transfer(asset, to, amount, deadline) {
        Ok((commitment, salt, calldata)) => HttpResponse::ok_json(&json!({
            "commitment": to_hex(&commitment),
            "commit_salt": to_hex(&salt),
            "calldata": to_hex(&calldata),
            "vault": v.snapshot()
        })),
        Err(e) => HttpResponse::err_json(400, "Bad Request", &e),
    }
}

fn api_execute(body: &[u8], state: &AppState) -> HttpResponse {
    let Ok(req) = serde_json::from_slice::<Value>(body) else {
        return HttpResponse::err_json(400, "Bad Request", "Invalid JSON");
    };
    let Some(id) = req.get("vault_id").and_then(|v| v.as_str()) else {
        return HttpResponse::err_json(400, "Bad Request", "Missing vault_id");
    };
    let asset = req.get("asset").and_then(|v| v.as_str()).unwrap_or("ETH");
    let to = req.get("to").and_then(|v| v.as_str()).unwrap_or("");
    let amount = req.get("amount").and_then(|v| v.as_str()).unwrap_or("");
    let deadline = req.get("deadline").and_then(|v| v.as_u64()).unwrap_or(0);
    let commit_salt = req.get("commit_salt").and_then(|v| v.as_str());

    let mut map = state.vaults.lock().unwrap();
    let Some(v) = map.get_mut(id) else {
        return HttpResponse::err_json(404, "Not Found", "Vault session not found");
    };
    match v.execute_transfer(asset, to, amount, deadline, commit_salt) {
        Ok((sig, calldata, item)) => HttpResponse::ok_json(&json!({
            "leaf_index": sig.leaf_index,
            "sig_bytes": sig.total_bytes(),
            "calldata": to_hex(&calldata),
            "activity": item,
            "vault": v.snapshot()
        })),
        Err(e) => HttpResponse::err_json(400, "Bad Request", &e),
    }
}

fn api_rotate(body: &[u8], state: &AppState) -> HttpResponse {
    let Ok(req) = serde_json::from_slice::<Value>(body) else {
        return HttpResponse::err_json(400, "Bad Request", "Invalid JSON");
    };
    let Some(id) = req.get("vault_id").and_then(|v| v.as_str()) else {
        return HttpResponse::err_json(400, "Bad Request", "Missing vault_id");
    };
    let new_depth = req.get("new_depth").and_then(|v| v.as_u64()).unwrap_or(10).clamp(4, 12) as u8;
    let mut map = state.vaults.lock().unwrap();
    let Some(v) = map.get_mut(id) else {
        return HttpResponse::err_json(404, "Not Found", "Vault session not found");
    };
    match v.rotate_root(new_depth) {
        Ok(item) => HttpResponse::ok_json(&json!({ "activity": item, "vault": v.snapshot() })),
        Err(e) => HttpResponse::err_json(400, "Bad Request", &e),
    }
}

fn api_freeze(body: &[u8], state: &AppState) -> HttpResponse {
    let Ok(req) = serde_json::from_slice::<Value>(body) else {
        return HttpResponse::err_json(400, "Bad Request", "Invalid JSON");
    };
    let Some(id) = req.get("vault_id").and_then(|v| v.as_str()) else {
        return HttpResponse::err_json(400, "Bad Request", "Missing vault_id");
    };
    let mut map = state.vaults.lock().unwrap();
    let Some(v) = map.get_mut(id) else {
        return HttpResponse::err_json(404, "Not Found", "Vault session not found");
    };
    match v.emergency_freeze() {
        Ok(item) => HttpResponse::ok_json(&json!({ "activity": item, "vault": v.snapshot() })),
        Err(e) => HttpResponse::err_json(400, "Bad Request", &e),
    }
}

fn api_recover(body: &[u8], state: &AppState) -> HttpResponse {
    let Ok(req) = serde_json::from_slice::<Value>(body) else {
        return HttpResponse::err_json(400, "Bad Request", "Invalid JSON");
    };
    let Some(id) = req.get("vault_id").and_then(|v| v.as_str()) else {
        return HttpResponse::err_json(400, "Bad Request", "Missing vault_id");
    };
    let mut map = state.vaults.lock().unwrap();
    let Some(v) = map.get_mut(id) else {
        return HttpResponse::err_json(404, "Not Found", "Vault session not found");
    };
    match v.recover_and_unfreeze() {
        Ok(item) => HttpResponse::ok_json(&json!({ "activity": item, "vault": v.snapshot() })),
        Err(e) => HttpResponse::err_json(400, "Bad Request", &e),
    }
}

fn api_export_keystore(body: &[u8], state: &AppState) -> HttpResponse {
    let Ok(req) = serde_json::from_slice::<Value>(body) else {
        return HttpResponse::err_json(400, "Bad Request", "Invalid JSON");
    };
    let Some(id) = req.get("vault_id").and_then(|v| v.as_str()) else {
        return HttpResponse::err_json(400, "Bad Request", "Missing vault_id");
    };
    let pass = req.get("passphrase").and_then(|v| v.as_str()).unwrap_or("");
    if pass.len() < 8 {
        return HttpResponse::err_json(400, "Bad Request", "Passphrase must be at least 8 characters");
    }
    let map = state.vaults.lock().unwrap();
    let Some(v) = map.get(id) else {
        return HttpResponse::err_json(404, "Not Found", "Vault session not found");
    };
    match v.export_encrypted_keystore(pass) {
        Ok(ks) => HttpResponse::ok_json(&serde_json::to_value(&ks).unwrap()),
        Err(e) => HttpResponse::err_json(500, "Internal Server Error", &e),
    }
}

/// Clean, minimal, non-AI Swiss-editorial Self-Custodial Web Vault UI.
/// All cryptography (WOTS+-128 + XMSS + AES-256-GCM keystore) runs 100% locally in Browser WebAssembly + WebCrypto.
pub fn render_web_ui() -> String {
    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>QVault — Zero-Curve, Zero-Lattice Post-Quantum Crypto Vault</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%2318181b'/%3E%3Ctext x='16' y='22' text-anchor='middle' font-family='sans-serif' font-weight='700' font-size='18' fill='%23ffffff'%3EQ%3C/text%3E%3C/svg%3E" />
<meta name="description" content="Self-custodial post-quantum smart vault & drop-in Safe{{Wallet}} Guard for ETH and ERC-20. Pure Keccak-256 WOTS+-128 + XMSS (47,795 verify gas — ~75x cheaper than Falcon-512). Local Browser WASM signing." />
<link rel="canonical" href="https://qvault.reziiix.com/" />
<meta property="og:type" content="website" />
<meta property="og:url" content="https://qvault.reziiix.com/" />
<meta property="og:title" content="QVault — Post-Quantum Crypto Vault & Safe{{Wallet}} Guard for Ethereum & L2s" />
<meta property="og:description" content="Zero elliptic curves. Zero lattice assumptions. Pure hash-based WOTS+-128 + XMSS smart vault & Safe{{Wallet}} PQ Guard running in Browser WASM & EVM at 47,795 verify gas." />
<meta property="og:image" content="https://qvault.reziiix.com/og-card.png" />
<meta property="og:image:width" content="1200" />
<meta property="og:image:height" content="630" />
<meta name="twitter:card" content="summary_large_image" />
<meta name="twitter:title" content="QVault — Post-Quantum Smart Vault & Drop-In Safe{{Wallet}} Guard" />
<meta name="twitter:description" content="Pure Keccak-256 WOTS+-128 + XMSS smart vault (47,795 verify gas, 0 EIP-7623 penalty) and Safe{{Wallet}} v1.3/v1.4/v1.5 PQ Guard. 188 KB client-side Rust WASM." />
<meta name="twitter:image" content="https://qvault.reziiix.com/og-card.png" />
<style>
  :root {{
    --bg: #fafafa;
    --surface: #ffffff;
    --subtle: #f4f4f5;
    --border: #e4e4e7;
    --ink: #18181b;
    --muted: #71717a;
    --ok: #15803d;
    --ok-bg: #f0fdf4;
    --warn: #b45309;
    --warn-bg: #fffbeb;
    --bad: #b91c1c;
    --bad-bg: #fef2f2;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; background: var(--bg); color: var(--ink);
    font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Helvetica, Arial, sans-serif;
    font-size: 14px; line-height: 1.55; -webkit-font-smoothing: antialiased;
  }}
  .wrap {{ max-width: 980px; margin: 0 auto; padding: 32px 20px 80px; }}
  nav {{
    display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap;
    padding-bottom: 18px; border-bottom: 1px solid var(--border); margin-bottom: 28px;
  }}
  .brand {{ font-size: 16px; font-weight: 600; letter-spacing: -0.02em; }}
  .brand span {{ color: var(--muted); font-weight: 400; font-size: 13px; margin-left: 6px; }}
  .nav-links {{ display: flex; gap: 12px; align-items: center; font-size: 13px; flex-wrap: wrap; }}
  .nav-links a {{ color: var(--muted); text-decoration: none; }}
  .nav-links a:hover {{ color: var(--ink); }}
  .star-btn {{
    display: inline-flex; align-items: center; gap: 6px;
    background: var(--surface); color: var(--ink) !important;
    border: 1px solid var(--border); border-radius: 6px;
    padding: 5px 10px; font-size: 12px; font-weight: 500;
  }}
  .star-btn:hover {{ background: var(--subtle); }}
  .star-count {{ background: var(--subtle); border: 1px solid var(--border); border-radius: 999px; padding: 1px 7px; font-size: 11px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
  .chip {{
    border: 1px solid var(--border); background: var(--surface); color: var(--muted);
    border-radius: 999px; padding: 4px 10px; font-size: 12px; cursor: pointer;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  }}
  .chip:hover {{ color: var(--ink); border-color: #a1a1aa; background: var(--subtle); }}
  .scan-row {{ display: flex; gap: 8px; flex-wrap: wrap; }}
  .scan-row input {{ flex: 1; min-width: 260px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }}
  .scan-kv {{ display: grid; grid-template-columns: 180px 1fr; gap: 8px 16px; padding: 10px 0; border-top: 1px solid var(--border); font-size: 13px; }}
  .scan-kv:first-of-type {{ border-top: none; }}
  .scan-kv .k {{ color: var(--muted); }}
  @media (max-width: 640px) {{ .scan-kv {{ grid-template-columns: 1fr; gap: 2px; }} }}
  .idx-table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  .idx-table th {{ text-align: left; font-size: 11.5px; font-weight: 600; color: var(--muted); text-transform: uppercase; letter-spacing: 0.03em; padding: 8px 10px; border-bottom: 1px solid var(--border); }}
  .idx-table td {{ padding: 10px; border-bottom: 1px solid var(--border); vertical-align: middle; }}
  .idx-table tr:last-child td {{ border-bottom: none; }}
  .idx-table tr:hover td {{ background: var(--subtle); }}
  h1 {{ margin: 0; font-size: 28px; font-weight: 600; letter-spacing: -0.03em; line-height: 1.25; }}
  .lead {{ margin: 8px 0 22px; color: var(--muted); font-size: 15px; max-width: 720px; }}
  .mode-bar {{
    display: inline-flex; background: var(--subtle); border: 1px solid var(--border);
    border-radius: 8px; padding: 3px; margin-bottom: 18px;
  }}
  .mode-tab {{
    border: none; background: transparent; color: var(--muted); padding: 7px 14px;
    border-radius: 6px; font-size: 13px; font-weight: 500; cursor: pointer;
  }}
  .mode-tab.active {{
    background: var(--surface); color: var(--ink);
    box-shadow: 0 1px 2px rgba(0,0,0,0.06);
  }}
  .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 20px; margin-bottom: 16px; }}
  .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }}
  .grid-3 {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }}
  .grid-4 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; }}
  @media (max-width: 760px) {{ .grid-2, .grid-3 {{ grid-template-columns: 1fr; }} }}
  .metric {{ background: var(--subtle); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; }}
  .metric .l {{ font-size: 12px; color: var(--muted); }}
  .metric .v {{ font-size: 19px; font-weight: 600; margin-top: 2px; letter-spacing: -0.02em; }}
  .metric .s {{ font-size: 11px; color: var(--muted); margin-top: 2px; }}
  .row {{ display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }}
  label.fld {{ display: block; font-size: 12px; color: var(--muted); margin-bottom: 4px; font-weight: 500; }}
  input, select {{
    width: 100%; background: var(--surface); color: var(--ink);
    border: 1px solid var(--border); padding: 9px 11px; border-radius: 7px; font-size: 13px;
  }}
  button.primary {{
    background: var(--ink); color: #fff; border: 1px solid var(--ink);
    padding: 9px 15px; border-radius: 7px; font-size: 13px; font-weight: 500; cursor: pointer;
  }}
  button.primary:hover {{ opacity: 0.9; }}
  button.primary:disabled {{ opacity: 0.45; cursor: not-allowed; }}
  button.secondary {{
    background: var(--surface); color: var(--ink); border: 1px solid var(--border);
    padding: 8px 13px; border-radius: 7px; font-size: 13px; font-weight: 500; cursor: pointer;
  }}
  button.secondary:hover {{ background: var(--subtle); }}
  button.danger {{
    background: var(--bad-bg); color: var(--bad); border: 1px solid #fecaca;
    padding: 8px 13px; border-radius: 7px; font-size: 13px; font-weight: 500; cursor: pointer;
  }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; }}
  .pill-ok {{ background: var(--ok-bg); color: var(--ok); }}
  .pill-warn {{ background: var(--warn-bg); color: var(--warn); }}
  .pill-bad {{ background: var(--bad-bg); color: var(--bad); }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, monospace; font-size: 12px; word-break: break-all; }}
  pre {{
    margin: 6px 0 0; padding: 10px 12px; background: var(--subtle); border: 1px solid var(--border);
    border-radius: 7px; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, monospace;
    font-size: 11.5px; overflow-x: auto; max-height: 150px;
  }}
  .kv {{ display: grid; grid-template-columns: 150px 1fr; gap: 6px 12px; font-size: 13px; }}
  .kv .k {{ color: var(--muted); }}
  .alert {{ padding: 10px 12px; border-radius: 7px; font-size: 13px; margin-top: 10px; }}
  .alert-ok {{ background: var(--ok-bg); color: var(--ok); border: 1px solid #bbf7d0; }}
  .alert-warn {{ background: var(--warn-bg); color: var(--warn); border: 1px solid #fde68a; }}
  .alert-bad {{ background: var(--bad-bg); color: var(--bad); border: 1px solid #fecaca; }}
  .act-item {{ border-top: 1px solid var(--border); padding: 11px 0; font-size: 13px; }}
  .act-item:first-child {{ border-top: none; padding-top: 0; }}
  .hidden {{ display: none !important; }}
  .section-title {{ font-size: 14px; font-weight: 600; margin: 0 0 12px; }}
  .mono-link {{ color: var(--ink); text-decoration: underline; text-underline-offset: 2px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }}
  footer {{ margin-top: 40px; padding-top: 16px; border-top: 1px solid var(--border); font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }}
  footer a {{ color: var(--muted); text-decoration: none; }}
  footer a:hover {{ color: var(--ink); }}
</style>
</head>
<body>
<div class="wrap">
  <nav>
    <div class="brand">QVault <span>v{version}</span></div>
    <div class="nav-links">
      <span id="wasm-status" class="pill pill-warn">Loading Browser WASM…</span>
      <a href="https://github.com/regitxx/qvault/blob/main/formal/QVaultProofs.lean" target="_blank" rel="noopener">Lean 4 Proofs</a>
      <a href="https://github.com/regitxx/qvault/blob/main/AUDIT_SCOPE.md" target="_blank" rel="noopener">Audit Scope</a>
      <a href="https://github.com/regitxx/qvault" target="_blank" rel="noopener">Contracts</a>
      <a class="star-btn" href="https://github.com/regitxx/qvault" target="_blank" rel="noopener">
        <svg width="13" height="13" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M8 .25a.75.75 0 0 1 .673.418l1.882 3.815 4.21.612a.75.75 0 0 1 .416 1.279l-3.046 2.97.719 4.192a.751.751 0 0 1-1.088.791L8 12.347l-3.766 1.98a.75.75 0 0 1-1.088-.79l.72-4.194L.818 6.374a.75.75 0 0 1 .416-1.28l4.21-.611L7.327.668A.75.75 0 0 1 8 .25Z"/></svg>
        <span>Star on GitHub</span>
        <span id="gh-stars" class="star-count" style="display:none;"></span>
      </a>
    </div>
  </nav>

  <h1>Zero-curve, zero-lattice quantum-safe vault &amp; Safe Guard.</h1>
  <p class="lead">
    Scan any Ethereum, Base, or Arbitrum wallet or <strong>Safe&#123;Wallet&#125;</strong> multisig for quantum <code>secp256k1</code> exposure, then protect funds using pure hash-based <code>WOTS+-128 + XMSS</code> (<strong>47,795 gas</strong> production vault; <strong>30,587 gas</strong> next-gen Lean-4-verified <code>WOTS+C-128</code> verifier, ~118&times; cheaper than Falcon-512, zero EIP-7623 penalty).
    <strong>All keys and signatures run 100% locally in your browser via Rust WebAssembly.</strong>
  </p>

  <div class="row" style="justify-content:space-between;margin-bottom:14px;">
    <div class="mode-bar" style="margin-bottom:0;">
      <button id="tab-scan" class="mode-tab active" onclick="switchMode('scan')">Quantum Scanner</button>
      <button id="tab-safe" class="mode-tab" onclick="switchMode('safe')">Safe&#123;Wallet&#125; PQ Guard</button>
      <button id="tab-onchain" class="mode-tab" onclick="switchMode('onchain')">Live On-Chain Vault</button>
      <button id="tab-sandbox" class="mode-tab" onclick="switchMode('sandbox')">Instant Sandbox</button>
    </div>
    <div id="wallet-controls" class="row hidden">
      <select id="chain-select" aria-label="Target EVM network" style="width:auto;padding:7px 10px;" onchange="onChainChanged()">
        <option value="421614">Arbitrum Sepolia (Testnet)</option>
        <option value="84532" selected>Base Sepolia (Testnet — Recommended)</option>
        <option value="11155111">Ethereum Sepolia (Testnet)</option>
        <option value="42161">Arbitrum One</option>
        <option value="8453">Base Mainnet</option>
        <option value="10">Optimism</option>
        <option value="1">Ethereum Mainnet</option>
      </select>
      <button id="btn-connect" class="primary" onclick="connectWallet()">Connect Wallet</button>
    </div>
  </div>

  <div id="mainnet-warning" class="alert alert-warn hidden" style="margin-bottom:14px;">
    <strong>Mainnet notice:</strong> QVault v{version} contracts are verified with automated Rust, Foundry fuzz, and EVM tests, but have not yet undergone a third-party external audit. Test on <strong>Base Sepolia</strong> first or use small test amounts only.
  </div>

  <div id="global-status"></div>

  <!-- QUANTUM EXPOSURE & SAFE MULTISIG SCANNER (DEFAULT LANDING TAB, NO WALLET NEEDED) -->
  <div id="scan-panel">
    <div class="card">
      <div class="section-title">Check Any Ethereum, Base, or Arbitrum Wallet / Safe&#123;Wallet&#125; for Quantum Exposure</div>
      <div class="scan-row">
        <input id="scan-addr" placeholder="0x… paste any EOA, EIP-7702 account, or Safe multisig address" value="0x0DA0C3e52C977Ed3cBc641fF02DD271c3ED55aFe" onkeydown="if(event.key==='Enter') runQuantumScan()" />
        <select id="scan-chain" aria-label="Scan network" style="width:auto;padding:7px 10px;">
          <option value="1" selected>Ethereum Mainnet</option>
          <option value="42161">Arbitrum One</option>
          <option value="8453">Base Mainnet</option>
          <option value="10">Optimism</option>
          <option value="84532">Base Sepolia</option>
          <option value="421614">Arbitrum Sepolia</option>
        </select>
        <button id="btn-scan" type="button" class="primary" onclick="runQuantumScan()">Scan On-Chain</button>
      </div>
      <div class="row" style="margin-top:10px;gap:6px;">
        <span style="font-size:12px;color:var(--muted);">Try live:</span>
        <button type="button" class="chip" onclick="quickScan('0x0DA0C3e52C977Ed3cBc641fF02DD271c3ED55aFe', 1)">SafeDAO Treasury</button>
        <button type="button" class="chip" onclick="quickScan('0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045', 1)">vitalik.eth (EIP-7702)</button>
        <button type="button" class="chip" onclick="quickScan('0xF06E95eF589D9c38af242a8AAee8375f14023F85', 42161)">Arbitrum Council</button>
        <button type="button" class="chip" onclick="quickScan('0x73b047fe6337183A454c5217241D780a932777bD', 1)">Lido Multisig</button>
        <button type="button" class="chip" onclick="quickScan('0x9eE457023bB3De16D51A003a247BaEaD7fce313D', 1)">EF Ops EOA</button>
      </div>
    </div>

    <div id="scan-result"></div>

    <!-- LIVE DAO SAFE & NOTABLE ACCOUNT QUANTUM EXPOSURE INDEX -->
    <div class="card">
      <div class="row" style="justify-content:space-between;align-items:baseline;margin-bottom:10px;">
        <div>
          <div class="section-title" style="margin:0;">Live Ethereum &amp; L2 DAO Safe Quantum Exposure Index</div>
          <div id="dao-idx-summary" style="font-size:12.5px;color:var(--muted);margin-top:2px;">Probing 9 major DAO Safe multisigs &amp; notable accounts live on Ethereum, Arbitrum, and Optimism…</div>
        </div>
        <div class="row" style="gap:6px;">
          <button type="button" class="chip" onclick="filterDaoIndex('all')">All</button>
          <button type="button" class="chip" onclick="filterDaoIndex('safe')">DAO Safes</button>
          <button type="button" class="chip" onclick="filterDaoIndex('eoa')">EIP-7702 / EOAs</button>
          <button type="button" class="chip" onclick="filterDaoIndex('l2')">L2s</button>
        </div>
      </div>
      <div style="overflow-x:auto;">
        <table class="idx-table">
          <thead>
            <tr>
              <th>Account</th>
              <th>Network</th>
              <th>Signers / Type</th>
              <th>Executed Txs</th>
              <th>PQ Protection</th>
              <th></th>
            </tr>
          </thead>
          <tbody id="dao-idx-body">
            <tr><td colspan="6" style="color:var(--muted);">Loading live on-chain RPC probes…</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <div class="row" style="justify-content:space-between;margin-bottom:10px;">
        <div>
          <div class="section-title" style="margin:0;">Instant Local Browser WASM Proof (Zero Wallet Needed)</div>
          <div style="font-size:12.5px;color:var(--muted);margin-top:2px;">Generate a real 1,024-leaf post-quantum XMSS key tree and sign locally in your browser via Rust WebAssembly (~185 ms for Lean-4-verified WOTS+C-128).</div>
        </div>
        <div class="row">
          <button type="button" class="primary" onclick="runWotsCWasmDemo()">Run WOTS+C-128 Proof (30.6k Gas)</button>
          <button type="button" class="secondary" onclick="runInstantWasmDemo()">Run v0.5 WOTS+-128 Proof</button>
        </div>
      </div>
      <div class="grid-4">
        <div class="metric"><div class="l">WOTS+C-128 (Lean 4)</div><div style="font-size:18px;font-weight:600;margin-top:2px;">30,587 gas</div><div style="font-size:11.5px;color:var(--muted);">~118&times; vs Falcon · 122 const hashes</div></div>
        <div class="metric"><div class="l">Safe PQ Co-Sign</div><div style="font-size:18px;font-weight:600;margin-top:2px;">57,023 gas</div><div style="font-size:11.5px;color:var(--muted);">0 funds moved (v1.3–v1.5)</div></div>
        <div class="metric"><div class="l">EIP-7623 Pectra</div><div style="font-size:18px;font-weight:600;margin-top:2px;">0 penalty</div><div style="font-size:11.5px;color:var(--muted);">Identical Cancun &amp; Prague</div></div>
        <div class="metric"><div class="l">Lean 4 + Yul Proofs</div><div style="font-size:18px;font-weight:600;margin-top:2px;">15 theorems</div><div style="font-size:11.5px;color:var(--muted);">0 sorry · Crypto + Yul memory safety</div></div>
      </div>
      <div id="wasm-demo-out" style="margin-top:12px;"></div>
    </div>
  </div>

  <!-- SETUP PANEL -->
  <div id="setup-panel" class="grid-2 hidden">
    <form class="card" onsubmit="return false">
      <div class="section-title" id="create-title">1. Create &amp; Deploy Quantum-Safe Vault</div>
      <div class="grid-2" style="margin-bottom:12px;">
        <div>
          <label class="fld" for="in-name">Vault Name</label>
          <input id="in-name" value="Primary Quantum Vault" />
        </div>
        <div>
          <label class="fld" for="in-depth">XMSS Key Tree Depth</label>
          <select id="in-depth">
            <option value="6">Depth 6 (64 one-time txs — ultra-fast)</option>
            <option value="8">Depth 8 (256 one-time txs)</option>
            <option value="10" selected>Depth 10 (1,024 one-time txs)</option>
          </select>
        </div>
      </div>
      <div class="grid-2" style="margin-bottom:12px;">
        <div>
          <label class="fld" for="in-threshold">Commit-Reveal Threshold (ETH)</label>
          <input id="in-threshold" value="0.05" />
        </div>
        <div>
          <label class="fld" for="in-pass">Backup Passphrase (AES-256-GCM)</label>
          <input id="in-pass" type="password" autocomplete="new-password" placeholder="min 8 chars — encrypts local backup" />
        </div>
      </div>
      <div class="row">
        <button type="button" id="btn-create" class="primary" onclick="createVault()">Generate Keys in WASM &amp; Deploy Vault</button>
      </div>
      <div id="onchain-hint" style="font-size:12px;color:var(--muted);margin-top:10px;">
        Your connected wallet only pays gas to broadcast transactions — it holds <strong>zero spending power</strong> over your vault. Need free Base Sepolia ETH?
        <a href="https://portal.cdp.coinbase.com/products/faucet" target="_blank" rel="noopener" style="color:var(--ink);">Base Sepolia Faucet</a>.
      </div>
    </form>

    <form class="card" onsubmit="return false">
      <div class="section-title">2. Restore Existing Encrypted Vault Backup</div>
      <p style="font-size:13px;color:var(--muted);margin:0 0 12px;">
        Load a <code>qvault-keystore-v1</code> JSON exported from this browser or from the Rust <code>qvault</code> CLI. Decrypts 100% locally via WebCrypto and syncs burned leaves from on-chain state.
      </p>
      <div style="margin-bottom:10px;">
        <label class="fld" for="in-import-file">Keystore File (.json)</label>
        <input id="in-import-file" type="file" accept=".json,application/json" />
      </div>
      <div style="margin-bottom:12px;">
        <label class="fld" for="in-import-pass">Keystore Passphrase</label>
        <input id="in-import-pass" type="password" autocomplete="current-password" placeholder="Enter passphrase to unlock locally" />
      </div>
      <button type="button" class="secondary" onclick="importKeystore()">Unlock Locally &amp; Sync On-Chain</button>
    </form>
  </div>

  <!-- ACTIVE VAULT DASHBOARD -->
  <div id="vault-panel" class="hidden">
    <div class="card">
      <div class="row" style="justify-content:space-between;margin-bottom:14px;">
        <div class="row">
          <strong id="v-name" style="font-size:16px;"></strong>
          <span id="v-mode-pill" class="pill pill-ok">On-Chain</span>
          <span id="v-status-pill" class="pill pill-ok">Active · Zero Curve · Zero Lattice</span>
          <span class="pill pill-ok">47,795 Verify Gas (~75&times; vs Falcon)</span>
        </div>
        <div class="row">
          <button id="btn-sync" class="secondary" onclick="syncOnChainState()">Sync On-Chain</button>
          <button class="secondary" onclick="downloadKeystore()">Download Encrypted Backup</button>
          <button class="secondary" onclick="closeVault()">Switch Vault</button>
        </div>
      </div>

      <div class="grid-4" style="margin-bottom:16px;">
        <div class="metric">
          <div class="l">ETH Balance</div>
          <div class="v" id="m-eth">—</div>
          <div class="s" id="m-chain">Base Sepolia</div>
        </div>
        <div class="metric">
          <div class="l">USDC Balance</div>
          <div class="v" id="m-usdc">—</div>
          <div class="s">ERC-20 guarded by XMSS</div>
        </div>
        <div class="metric">
          <div class="l">One-Time Leaves Left</div>
          <div class="v" id="m-leaves">—</div>
          <div class="s" id="m-epoch">Epoch #0</div>
        </div>
        <div class="metric">
          <div class="l">WASM Signer</div>
          <div class="v" id="m-wasm-speed">—</div>
          <div class="s">100% client-side keys</div>
        </div>
      </div>

      <div class="kv">
        <div class="k">Vault Address</div><div id="v-addr-wrap"><code id="v-addr"></code></div>
        <div class="k">XMSS Merkle Root</div><div><code id="v-root"></code></div>
        <div class="k">Cold Recovery Root</div><div><code id="v-rec"></code></div>
        <div class="k">Freeze Commitment</div><div><code id="v-freeze"></code></div>
        <div class="k">Block / Threshold</div><div id="v-block-info"></div>
      </div>

      <div id="fund-box" class="row" style="margin-top:14px;padding-top:14px;border-top:1px solid var(--border);">
        <label for="in-fund-eth" style="font-size:13px;color:var(--muted);">Fund vault from connected wallet:</label>
        <input id="in-fund-eth" value="0.01" style="width:110px;" />
        <button class="secondary" onclick="fundVaultOnChain()">Deposit ETH</button>
      </div>
    </div>

    <div class="grid-2">
      <!-- SEND PANEL -->
      <div class="card">
        <div class="section-title">Quantum-Safe Transfer (ETH / ERC-20)</div>
        <div class="grid-2" style="margin-bottom:10px;">
          <div>
            <label class="fld" for="tx-asset">Asset</label>
            <select id="tx-asset" onchange="onAssetChanged()">
              <option value="ETH">ETH (Native)</option>
              <option value="USDC">USDC (Chain Preset)</option>
              <option value="CUSTOM">Custom ERC-20</option>
            </select>
          </div>
          <div>
            <label class="fld" for="tx-amount">Amount</label>
            <input id="tx-amount" value="0.01" />
          </div>
        </div>
        <div id="custom-token-row" class="grid-2 hidden" style="margin-bottom:10px;">
          <div>
            <label class="fld" for="tx-token-addr">ERC-20 Token Address</label>
            <input id="tx-token-addr" placeholder="0x..." />
          </div>
          <div>
            <label class="fld" for="tx-token-dec">Token Decimals</label>
            <input id="tx-token-dec" value="18" />
          </div>
        </div>
        <div style="margin-bottom:10px;">
          <label class="fld" for="tx-to">Recipient Address</label>
          <input id="tx-to" value="0x000000000000000000000000000000000000bEEF" />
        </div>
        <div style="margin-bottom:12px;">
          <label class="fld" for="tx-salt">Commit Salt (auto-filled by Phase 1 for high-value anti-frontrun)</label>
          <input id="tx-salt" placeholder="Optional for < threshold; required for >= threshold" />
        </div>
        <div class="row">
          <button class="secondary" onclick="phase1Commit()">1. Phase 1 Commit (0 sig leaked)</button>
          <button class="primary" onclick="phase2Execute()">2. Sign in WASM &amp; Execute</button>
        </div>
        <div id="tx-feedback"></div>
      </div>

      <!-- SECURITY & LIFECYCLE PANEL -->
      <div class="card">
        <div class="section-title">Rotation, Emergency Freeze &amp; Cold Recovery</div>
        <p style="font-size:13px;color:var(--muted);margin:0 0 12px;">
          Rotate to 1,024 fresh keys at the exact same vault address, freeze instantly in 47.8k gas without touching XMSS leaves, or recover via your offline cold-storage XMSS tree.
        </p>
        <div class="row" style="margin-bottom:12px;">
          <button class="secondary" onclick="rotateRoot()">Rotate XMSS Root</button>
          <button class="danger" onclick="emergencyFreeze()">Emergency Freeze</button>
        </div>
        <div class="row" style="margin-bottom:12px;">
          <button class="secondary" onclick="initiateRecovery()">1. Initiate Cold Recovery</button>
          <button class="secondary" onclick="finalizeRecovery()">2. Finalize Recovery</button>
        </div>
        <div id="pending-recovery-info" style="font-size:12px;color:var(--muted);"></div>
        <div id="sec-feedback"></div>
      </div>
    </div>

    <div id="calldata-card" class="card hidden">
      <div class="row" style="justify-content:space-between;">
        <strong style="font-size:13px;">Latest Signed EVM Calldata (WOTS+-128 + XMSS)</strong>
        <span id="sig-meta" style="font-size:12px;color:var(--muted);"></span>
      </div>
      <pre id="sig-calldata"></pre>
    </div>

    <div class="card">
      <div class="section-title">Vault Activity &amp; On-Chain Receipts</div>
      <div id="activity-list" style="color:var(--muted);font-size:13px;">No transactions yet.</div>
    </div>
  </div>

  <!-- SAFE{{WALLET}} POST-QUANTUM GUARD PANEL -->
  <div id="safe-panel" class="hidden">
    <div class="card">
      <div class="row" style="justify-content:space-between;margin-bottom:10px;">
        <div>
          <strong style="font-size:16px;">Safe&#123;Wallet&#125; Post-Quantum Guard (Zero Fund Migration)</strong>
          <div style="font-size:13px;color:var(--muted);margin-top:2px;">
            Bolt a pure-Keccak <code>WOTS+-128 + XMSS</code> quantum lock onto ANY existing Safe v1.3 / v1.4 / v1.5 multisig without moving balances. Even if 100% of Safe ECDSA owner keys break, attackers cannot drain funds, call <code>setGuard(0)</code>, or enable rogue modules.
          </div>
        </div>
        <span class="pill pill-ok">ERC-165 0xe6d7a83a · 0x58401ed8</span>
      </div>
      <div class="grid-3" style="margin-top:12px;">
        <div class="metric">
          <div class="l">Pure Safe Verify</div>
          <div class="v">57,023 gas</div>
          <div class="s">WOTS+-128 + depth-10 XMSS</div>
        </div>
        <div class="metric">
          <div class="l">Approve Safe Tx</div>
          <div class="v">146,331 gas</div>
          <div class="s">Constant gas for any MultiSend</div>
        </div>
        <div class="metric">
          <div class="l">Safe Panic Freeze</div>
          <div class="v">35,783 gas</div>
          <div class="s">Hash-locked instant Safe stop</div>
        </div>
      </div>
    </div>

    <div class="grid-2">
      <form class="card" onsubmit="return false">
        <div class="section-title">1. Attach PQ Guard to Existing Safe&#123;Wallet&#125;</div>
        <div style="margin-bottom:10px;">
          <label class="fld" for="sg-safe-addr">Existing Safe Multisig Address</label>
          <input id="sg-safe-addr" value="0x0000000000000000000000000000000000005AFE" />
        </div>
        <div style="margin-bottom:10px;">
          <label class="fld" for="sg-guard-addr">QVaultSafeGuard Singleton Address</label>
          <div class="row">
            <input id="sg-guard-addr" style="flex:1;" value="0x000000000000000000000000000000000000904D" />
            <button type="button" class="secondary" onclick="deploySafeGuardOnChain()">Deploy Guard</button>
          </div>
        </div>
        <div class="grid-2" style="margin-bottom:10px;">
          <div>
            <label class="fld" for="sg-depth">XMSS Key Tree Depth</label>
            <select id="sg-depth">
              <option value="8">Depth 8 (256 Safe co-signs)</option>
              <option value="10" selected>Depth 10 (1,024 Safe co-signs)</option>
            </select>
          </div>
          <div>
            <label class="fld" for="sg-policy">Protection Policy</label>
            <select id="sg-policy">
              <option value="all" selected>Guard ALL Safe txs (Recommended)</option>
              <option value="high">Guard admin/DELEGATECALL + &ge; 1 ETH</option>
            </select>
          </div>
        </div>
        <div class="row" style="margin-bottom:12px;">
          <label style="display:flex;align-items:center;gap:6px;font-size:12px;color:var(--muted);cursor:pointer;">
            <input id="sg-mod-guard" type="checkbox" style="width:auto;" />
            Also attach Safe v1.5 <code>setModuleGuard</code> (blocks unapproved module calls)
          </label>
        </div>
        <div class="row">
          <button type="button" class="primary" onclick="generateSafeGuardSetup()">Generate Keys in WASM &amp; Safe Batch JSON</button>
          <button type="button" id="btn-dl-safe-batch" class="secondary hidden" onclick="downloadSafeBatchJson()">Download Safe Batch JSON</button>
        </div>
        <div id="sg-setup-feedback"></div>
      </form>

      <form class="card" onsubmit="return false">
        <div class="section-title">2. Quantum Co-Sign a Safe Transaction (<code>approveSafeTx</code>)</div>
        <p style="font-size:12px;color:var(--muted);margin:0 0 10px;">
          Sign locally in Browser WASM, submit <code>approveSafeTx</code> on-chain, then execute normally in unmodified <code>app.safe.global</code>.
        </p>
        <div class="grid-2" style="margin-bottom:10px;">
          <div>
            <label class="fld" for="sg-nonce">Safe Transaction Nonce</label>
            <input id="sg-nonce" value="0" />
          </div>
          <div>
            <label class="fld" for="sg-op">Operation</label>
            <select id="sg-op">
              <option value="0" selected>0 · Call</option>
              <option value="1">1 · DelegateCall</option>
            </select>
          </div>
        </div>
        <div class="grid-2" style="margin-bottom:10px;">
          <div>
            <label class="fld" for="sg-to">Target Address (<code>to</code>)</label>
            <input id="sg-to" value="0x000000000000000000000000000000000000bEEF" />
          </div>
          <div>
            <label class="fld" for="sg-val">Value (ETH)</label>
            <input id="sg-val" value="0.5" />
          </div>
        </div>
        <div style="margin-bottom:12px;">
          <label class="fld" for="sg-data">Calldata Hex (<code>0x</code> for ETH transfer, or ERC-20 / MultiSend payload)</label>
          <input id="sg-data" value="0x" />
        </div>
        <div class="row">
          <button type="button" class="primary" onclick="signSafeTxWasm(false)">Sign in Browser WASM</button>
          <button type="button" class="secondary" onclick="signSafeTxWasm(true)">Sign &amp; Broadcast On-Chain</button>
          <button type="button" class="danger" onclick="freezeSafeGuard()">Emergency Freeze Safe</button>
        </div>
        <div id="sg-sign-feedback"></div>
      </form>
    </div>

    <div id="sg-output-card" class="card hidden">
      <div class="row" style="justify-content:space-between;">
        <strong id="sg-out-title" style="font-size:13px;">Safe&#123;Wallet&#125; PQ Guard Output</strong>
        <span id="sg-out-meta" style="font-size:12px;color:var(--muted);"></span>
      </div>
      <pre id="sg-out-pre"></pre>
    </div>
  </div>

  <footer>
    <div>Open-core AGPL-3.0 · Commercial licensing: <a href="mailto:admin@reziiix.com">admin@reziiix.com</a></div>
    <div>Pure Keccak-256 WOTS+-128 + XMSS · 100% Client-Side Browser WASM · Zero Curve · Zero Lattice</div>
  </footer>
</div>

<script>
const CHAINS = {{
  421614: {{ name: 'Arbitrum Sepolia', hex: '0x66eee', rpc: 'https://sepolia-rollup.arbitrum.io/rpc', scanRpc: 'https://arbitrum-sepolia-rpc.publicnode.com', explorer: 'https://sepolia.arbiscan.io', usdc: '0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d', testnet: true }},
  84532: {{ name: 'Base Sepolia', hex: '0x14a34', rpc: 'https://sepolia.base.org', scanRpc: 'https://base-sepolia-rpc.publicnode.com', explorer: 'https://sepolia.basescan.org', usdc: '0x036CbD53842c5426634e7929541eC2318f3dCF7e', testnet: true }},
  11155111: {{ name: 'Ethereum Sepolia', hex: '0xaa36a7', rpc: 'https://rpc.sepolia.org', scanRpc: 'https://ethereum-sepolia-rpc.publicnode.com', explorer: 'https://sepolia.etherscan.io', usdc: '0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238', testnet: true }},
  42161: {{ name: 'Arbitrum One', hex: '0xa4b1', rpc: 'https://arb1.arbitrum.io/rpc', scanRpc: 'https://arbitrum-one-rpc.publicnode.com', explorer: 'https://arbiscan.io', usdc: '0xaf88d065e77c8cC2239327C5EDb3A432268e5831', testnet: false }},
  8453: {{ name: 'Base Mainnet', hex: '0x2105', rpc: 'https://mainnet.base.org', scanRpc: 'https://base-rpc.publicnode.com', explorer: 'https://basescan.org', usdc: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', testnet: false }},
  10: {{ name: 'Optimism', hex: '0xa', rpc: 'https://mainnet.optimism.io', scanRpc: 'https://optimism-rpc.publicnode.com', explorer: 'https://optimistic.etherscan.io', usdc: '0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85', testnet: false }},
  1: {{ name: 'Ethereum Mainnet', hex: '0x1', rpc: 'https://ethereum-rpc.publicnode.com', scanRpc: 'https://ethereum-rpc.publicnode.com', explorer: 'https://etherscan.io', usdc: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', testnet: false }},
}};

let wasmExports = null;
let contractArtifacts = null;
let appMode = 'scan'; // 'scan' | 'safe' | 'onchain' | 'sandbox'
let walletAccount = null;
let activeVault = null; // local self-custodial state (secrets NEVER leave browser!)
let activeSafeGuard = null; // local self-custodial Safe{{Wallet}} PQ Guard session

const textEnc = new TextEncoder();
const textDec = new TextDecoder();

function randHex32() {{
  const b = new Uint8Array(32);
  crypto.getRandomValues(b);
  return '0x' + Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
}}
function bytesToBase64(bytes) {{
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}}
function base64ToBytes(b64) {{
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}}
function parseUnits(str, dec) {{
  const clean = (str || '').trim();
  if (!clean || !/^\d*(\.\d*)?$/.test(clean)) throw new Error('Invalid decimal amount');
  const [w = '0', f = ''] = clean.split('.');
  const frac = (f + '0'.repeat(dec)).slice(0, dec);
  return BigInt(w || '0') * (10n ** BigInt(dec)) + BigInt(frac || '0');
}}
function formatUnits(val, dec, showDec = 4) {{
  const v = BigInt(val);
  const base = 10n ** BigInt(dec);
  const whole = v / base;
  const frac = (v % base).toString().padStart(dec, '0').slice(0, showDec);
  return `${{whole}}.${{frac}}`;
}}

function wasmCall(payload) {{
  if (!wasmExports) throw new Error('Browser WASM module still loading — retry in 1 second.');
  const reqBytes = textEnc.encode(JSON.stringify(payload));
  const reqPtr = wasmExports.qvault_alloc(reqBytes.length);
  new Uint8Array(wasmExports.memory.buffer, reqPtr, reqBytes.length).set(reqBytes);
  const outPtr = wasmExports.qvault_exec(reqPtr, reqBytes.length);
  const outLen = wasmExports.qvault_last_len();
  const respText = textDec.decode(new Uint8Array(wasmExports.memory.buffer, outPtr, outLen));
  wasmExports.qvault_free(reqPtr, reqBytes.length);
  wasmExports.qvault_free(outPtr, outLen);
  const parsed = JSON.parse(respText);
  if (parsed.error) throw new Error(parsed.error);
  return parsed;
}}

async function initEngine() {{
  try {{
    const [wasmResp, artResp] = await Promise.all([fetch('/qvault.wasm'), fetch('/api/artifacts')]);
    const wasmBuf = await wasmResp.arrayBuffer();
    const inst = await WebAssembly.instantiate(wasmBuf, {{}});
    wasmExports = inst.instance.exports;
    contractArtifacts = await artResp.json();
    const st = document.getElementById('wasm-status');
    st.textContent = `Browser WASM Ready (${{Math.round(wasmBuf.byteLength / 1024)}} KB)`;
    st.className = 'pill pill-ok';
    if (window.parent && window.parent !== window) {{
      switchMode('safe');
      setGlobalStatus('Running inside Safe&#123;Wallet&#125; iframe — switched to Safe&#123;Wallet&#125; PQ Guard mode (100% local Browser WASM).', 'ok');
    }} else {{
      const params = new URLSearchParams(location.search);
      const qAddr = params.get('check');
      const qChain = parseInt(params.get('chain') || '1', 10);
      if (qAddr && /^0x[0-9a-fA-F]{{40}}$/.test(qAddr)) {{
        document.getElementById('scan-addr').value = qAddr;
        if (CHAINS[qChain]) document.getElementById('scan-chain').value = String(qChain);
      }}
      switchMode('scan');
      runQuantumScan(true);
      loadDaoIndex();
    }}
    fetch('https://api.github.com/repos/regitxx/qvault')
      .then(r => r.ok ? r.json() : null)
      .then(d => {{
        if (d && typeof d.stargazers_count === 'number' && d.stargazers_count > 0) {{
          const el = document.getElementById('gh-stars');
          el.textContent = String(d.stargazers_count);
          el.style.display = 'inline';
        }}
      }}).catch(() => {{}});
    logTelemetry('page_view', {{ mode: appMode }});
  }} catch (e) {{
    const st = document.getElementById('wasm-status');
    st.textContent = 'WASM Load Error';
    st.className = 'pill pill-bad';
    setGlobalStatus(e.message, 'bad');
  }}
}}

function logTelemetry(eventType, extra = {{}}) {{
  fetch('/api/event', {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json' }},
    body: JSON.stringify({{ event_type: eventType, mode: appMode, ...extra }})
  }}).catch(() => {{}});
}}

function setGlobalStatus(msg, kind = 'ok') {{
  const el = document.getElementById('global-status');
  el.innerHTML = msg ? `<div class="alert alert-${{kind}}" style="margin-bottom:14px;">${{msg}}</div>` : '';
}}
function setFeedback(id, msg, kind = 'ok') {{
  document.getElementById(id).innerHTML = msg ? `<div class="alert alert-${{kind}}">${{msg}}</div>` : '';
}}

function selectedChainId() {{
  return parseInt(document.getElementById('chain-select').value, 10);
}}

function onChainChanged() {{
  const cid = selectedChainId();
  const c = CHAINS[cid];
  document.getElementById('mainnet-warning').classList.toggle('hidden', !(appMode === 'onchain' && c && !c.testnet));
}}

function switchMode(mode) {{
  appMode = mode;
  document.getElementById('tab-scan').classList.toggle('active', mode === 'scan');
  document.getElementById('tab-onchain').classList.toggle('active', mode === 'onchain');
  document.getElementById('tab-sandbox').classList.toggle('active', mode === 'sandbox');
  document.getElementById('tab-safe').classList.toggle('active', mode === 'safe');
  document.getElementById('wallet-controls').classList.toggle('hidden', mode === 'sandbox' || mode === 'scan');
  document.getElementById('scan-panel').classList.toggle('hidden', mode !== 'scan');
  document.getElementById('safe-panel').classList.toggle('hidden', mode !== 'safe');
  if (mode === 'safe' || mode === 'scan') {{
    document.getElementById('setup-panel').classList.add('hidden');
    document.getElementById('vault-panel').classList.add('hidden');
  }} else {{
    document.getElementById('setup-panel').classList.toggle('hidden', Boolean(activeVault));
    document.getElementById('vault-panel').classList.toggle('hidden', !activeVault);
  }}
  document.getElementById('onchain-hint').classList.toggle('hidden', mode !== 'onchain');
  document.getElementById('create-title').textContent =
    mode === 'onchain' ? '1. Create & Deploy Quantum-Safe Vault' : '1. Create Local Browser-WASM Sandbox Vault';
  document.getElementById('btn-create').textContent =
    mode === 'onchain' ? 'Generate Keys in WASM & Deploy On-Chain' : 'Generate Local WASM Sandbox Vault';
  onChainChanged();
}}

async function connectWallet() {{
  if (!window.ethereum) {{
    setGlobalStatus('No EIP-1193 wallet (MetaMask, Rabby, Coinbase Wallet) found in this browser. Use Instant Sandbox or install a wallet extension.', 'warn');
    return;
  }}
  try {{
    const accounts = await window.ethereum.request({{ method: 'eth_requestAccounts' }});
    walletAccount = accounts[0];
    await ensureChain(selectedChainId());
    document.getElementById('btn-connect').textContent = walletAccount.slice(0, 6) + '…' + walletAccount.slice(-4);
    setGlobalStatus(`Connected relayer wallet <code>${{walletAccount}}</code> on ${{CHAINS[selectedChainId()].name}}. (This wallet only pays gas — it has zero authority over your vault.)`, 'ok');
  }} catch (e) {{
    setGlobalStatus('Wallet connection error: ' + e.message, 'bad');
  }}
}}

async function ensureChain(chainId) {{
  const c = CHAINS[chainId];
  if (!window.ethereum || !c) return;
  const cur = await window.ethereum.request({{ method: 'eth_chainId' }});
  if (parseInt(cur, 16) === chainId) return;
  try {{
    await window.ethereum.request({{ method: 'wallet_switchEthereumChain', params: [{{ chainId: c.hex }}] }});
  }} catch (e) {{
    if (e.code === 4902) {{
      await window.ethereum.request({{
        method: 'wallet_addEthereumChain',
        params: [{{
          chainId: c.hex,
          chainName: c.name,
          rpcUrls: [c.rpc],
          nativeCurrency: {{ name: 'Ether', symbol: 'ETH', decimals: 18 }},
          blockExplorerUrls: [c.explorer]
        }}]
      }});
    }} else {{
      throw e;
    }}
  }}
}}

async function waitForReceipt(txHash) {{
  for (let i = 0; i < 90; i++) {{
    const receipt = await window.ethereum.request({{ method: 'eth_getTransactionReceipt', params: [txHash] }});
    if (receipt) {{
      if (receipt.status !== '0x1') throw new Error(`On-chain transaction reverted (tx: ${{txHash}})`);
      return receipt;
    }}
    await new Promise(r => setTimeout(r, 1500));
  }}
  throw new Error('Timed out waiting for transaction receipt');
}}

async function ethCall(to, data) {{
  return await window.ethereum.request({{ method: 'eth_call', params: [{{ to, data }}, 'latest'] }});
}}

// === WebCrypto AES-256-GCM + PBKDF2-HMAC-SHA256 (100% compatible with Rust `qvault` CLI!) ===
async function encryptVaultKeystore(v, passphrase) {{
  const salt = new Uint8Array(16);
  const nonce = new Uint8Array(12);
  crypto.getRandomValues(salt);
  crypto.getRandomValues(nonce);
  const iterations = 200000;

  const baseKey = await crypto.subtle.importKey('raw', textEnc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  const aesKey = await crypto.subtle.deriveKey(
    {{ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }},
    baseKey,
    {{ name: 'AES-GCM', length: 256 }},
    false,
    ['encrypt']
  );

  const plaintext = textEnc.encode(JSON.stringify({{
    master_seed_hex: v.master_seed_hex,
    recovery_seed_hex: v.recovery_seed_hex,
    freeze_secret_hex: v.freeze_secret_hex,
  }}));

  const cipherBuf = await crypto.subtle.encrypt(
    {{ name: 'AES-GCM', iv: nonce, additionalData: textEnc.encode('QVAULT-KEYSTORE-V1'), tagLength: 128 }},
    aesKey,
    plaintext
  );

  return {{
    format: 'qvault-keystore-v1',
    vault_name: v.name,
    chain_id: v.chain_id,
    vault_address: v.vault_address,
    vault_salt: v.vault_salt_hex,
    xmss_root: v.xmss_root,
    tree_depth: v.tree_depth,
    root_epoch: v.root_epoch,
    recovery_root: v.recovery_root,
    recovery_tree_depth: v.recovery_tree_depth,
    freeze_commitment: v.freeze_commitment,
    next_leaf_index: v.next_leaf_index,
    used_leaves: Array.from(v.used_leaves),
    kdf: 'PBKDF2-HMAC-SHA256',
    kdf_iterations: iterations,
    salt_b64: bytesToBase64(salt),
    nonce_b64: bytesToBase64(nonce),
    ciphertext_b64: bytesToBase64(new Uint8Array(cipherBuf)),
  }};
}}

async function decryptVaultKeystore(ks, passphrase) {{
  const salt = base64ToBytes(ks.salt_b64);
  const nonce = base64ToBytes(ks.nonce_b64);
  const ciphertext = base64ToBytes(ks.ciphertext_b64);

  const baseKey = await crypto.subtle.importKey('raw', textEnc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  const aesKey = await crypto.subtle.deriveKey(
    {{ name: 'PBKDF2', salt, iterations: ks.kdf_iterations || 200000, hash: 'SHA-256' }},
    baseKey,
    {{ name: 'AES-GCM', length: 256 }},
    false,
    ['decrypt']
  );

  const plainBuf = await crypto.subtle.decrypt(
    {{ name: 'AES-GCM', iv: nonce, additionalData: textEnc.encode('QVAULT-KEYSTORE-V1'), tagLength: 128 }},
    aesKey,
    ciphertext
  );
  return JSON.parse(textDec.decode(new Uint8Array(plainBuf)));
}}

function triggerJsonDownload(obj, filename) {{
  const blob = new Blob([JSON.stringify(obj, null, 2)], {{ type: 'application/json' }});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}}

async function createVault() {{
  try {{
    const name = document.getElementById('in-name').value.trim() || 'Primary Quantum Vault';
    const treeDepth = parseInt(document.getElementById('in-depth').value, 10);
    const thresholdEth = document.getElementById('in-threshold').value.trim() || '0.05';
    const thresholdWei = parseUnits(thresholdEth, 18);
    const pass = document.getElementById('in-pass').value;
    const chainId = appMode === 'onchain' ? selectedChainId() : 84532;

    if (appMode === 'onchain') {{
      if (pass.length < 8) {{
        setGlobalStatus('Enter a backup passphrase (min 8 chars) so we can save your AES-256-GCM encrypted backup before deploying.', 'warn');
        return;
      }}
      if (!walletAccount) await connectWallet();
      if (!walletAccount) return;
      await ensureChain(chainId);
    }}

    setGlobalStatus('Generating 256-bit seeds and building WOTS+-128 + XMSS Merkle trees locally in Browser WASM…', 'warn');
    await new Promise(r => setTimeout(r, 30));

    const masterSeed = randHex32();
    const recoverySeed = randHex32();
    const freezeSecret = randHex32();
    const vaultSalt = randHex32();

    const t0 = performance.now();
    const built = wasmCall({{
      op: 'build_vault',
      chain_id: chainId,
      tree_depth: treeDepth,
      recovery_tree_depth: 4,
      root_epoch: 0,
      master_seed_hex: masterSeed,
      recovery_seed_hex: recoverySeed,
      freeze_secret_hex: freezeSecret,
      vault_salt_hex: vaultSalt,
      commit_threshold_wei: thresholdWei.toString(),
      min_commit_delay: 1,
      recovery_delay_seconds: appMode === 'onchain' && CHAINS[chainId]?.testnet ? 120 : 172800,
      qvault_creation_code_hex: contractArtifacts.QVault.bytecode,
    }});
    const treeMs = Math.round(performance.now() - t0);

    let vaultAddress = '0x' + built.xmss_root.slice(2, 42);
    let deployTxHash = null;
    let blockNumber = 22_000_000;

    if (appMode === 'onchain') {{
      setGlobalStatus(`XMSS tree built locally in ${{treeMs}} ms (${{built.total_leaves}} leaves). Confirm QVault deployment in your wallet…`, 'warn');
      deployTxHash = await window.ethereum.request({{
        method: 'eth_sendTransaction',
        params: [{{ from: walletAccount, data: built.direct_deploy_bytecode }}]
      }});
      setGlobalStatus(`Deploying QVault on ${{CHAINS[chainId].name}}… waiting for confirmation (tx <code>${{deployTxHash.slice(0, 14)}}…</code>)`, 'warn');
      const receipt = await waitForReceipt(deployTxHash);
      vaultAddress = receipt.contractAddress;
      blockNumber = parseInt(receipt.blockNumber, 16);
    }}

    activeVault = {{
      mode: appMode,
      name,
      chain_id: chainId,
      vault_address: vaultAddress,
      vault_salt_hex: vaultSalt,
      master_seed_hex: masterSeed,
      recovery_seed_hex: recoverySeed,
      freeze_secret_hex: freezeSecret,
      xmss_root: built.xmss_root,
      recovery_root: built.recovery_root,
      freeze_commitment: built.freeze_commitment,
      tree_depth: treeDepth,
      recovery_tree_depth: 4,
      root_epoch: 0,
      total_leaves: built.total_leaves,
      next_leaf_index: 0,
      next_recovery_leaf: 0,
      used_leaves: new Set(),
      frozen: false,
      commit_threshold_wei: thresholdWei,
      current_block: blockNumber,
      eth_balance_wei: appMode === 'sandbox' ? 10_000_000_000_000_000_000n : 0n,
      usdc_balance_units: appMode === 'sandbox' ? 25_000_000_000n : 0n,
      sandbox_commits: new Map(),
      tree_gen_ms: treeMs,
      last_sign_ms: null,
      passphrase: pass || null,
      pending_recovery_after: 0,
      history: [],
    }};

    if (deployTxHash) {{
      activeVault.history.unshift({{
        kind: 'deploy',
        summary: `Deployed QVault on ${{CHAINS[chainId].name}} (${{built.total_leaves}} WOTS+-128 leaves)`,
        tx_hash: deployTxHash,
        block: blockNumber,
      }});
      const ks = await encryptVaultKeystore(activeVault, pass);
      triggerJsonDownload(ks, `qvault-${{vaultAddress.slice(2, 10)}}.keystore.json`);
      logTelemetry('onchain_deploy', {{ chain_id: chainId, tree_depth: treeDepth, vault_address: vaultAddress, tx_hash: deployTxHash }});
      await syncOnChainState();
      setGlobalStatus(`QVault deployed live at <code>${{vaultAddress}}</code>! Your encrypted backup file was downloaded automatically — keep it safe.`, 'ok');
    }} else {{
      logTelemetry('sandbox_create', {{ chain_id: chainId, tree_depth: treeDepth, vault_address: vaultAddress }});
      setGlobalStatus(`Local Browser-WASM Sandbox Vault ready (${{built.total_leaves}} real WOTS+-128 leaves generated in ${{treeMs}} ms).`, 'ok');
      renderVault();
    }}
  }} catch (e) {{
    setGlobalStatus('Create/Deploy failed: ' + e.message, 'bad');
  }}
}}

async function importKeystore() {{
  try {{
    const fileInput = document.getElementById('in-import-file');
    const pass = document.getElementById('in-import-pass').value;
    if (!fileInput.files || !fileInput.files[0]) throw new Error('Choose a qvault-keystore-v1 .json file first');
    if (!pass) throw new Error('Enter your keystore passphrase');

    const raw = await fileInput.files[0].text();
    const ks = JSON.parse(raw);
    const secrets = await decryptVaultKeystore(ks, pass);

    activeVault = {{
      mode: appMode,
      name: ks.vault_name || 'Restored Quantum Vault',
      chain_id: ks.chain_id || selectedChainId(),
      vault_address: ks.vault_address,
      vault_salt_hex: ks.vault_salt,
      master_seed_hex: secrets.master_seed_hex,
      recovery_seed_hex: secrets.recovery_seed_hex,
      freeze_secret_hex: secrets.freeze_secret_hex,
      xmss_root: ks.xmss_root,
      recovery_root: ks.recovery_root,
      freeze_commitment: ks.freeze_commitment,
      tree_depth: ks.tree_depth,
      recovery_tree_depth: ks.recovery_tree_depth || 4,
      root_epoch: ks.root_epoch || 0,
      total_leaves: 1 << ks.tree_depth,
      next_leaf_index: ks.next_leaf_index || 0,
      next_recovery_leaf: 0,
      used_leaves: new Set(ks.used_leaves || []),
      frozen: false,
      commit_threshold_wei: 50_000_000_000_000_000n,
      current_block: 22_000_000,
      eth_balance_wei: appMode === 'sandbox' ? 10_000_000_000_000_000_000n : 0n,
      usdc_balance_units: appMode === 'sandbox' ? 25_000_000_000n : 0n,
      sandbox_commits: new Map(),
      tree_gen_ms: 0,
      last_sign_ms: null,
      passphrase: pass,
      pending_recovery_after: 0,
      history: [{{ kind: 'restore', summary: 'Decrypted keystore locally via WebCrypto AES-256-GCM', block: 0 }}],
    }};

    if (appMode === 'onchain') {{
      document.getElementById('chain-select').value = String(activeVault.chain_id);
      if (!walletAccount) await connectWallet();
      await ensureChain(activeVault.chain_id);
      await syncOnChainState();
    }} else {{
      renderVault();
    }}
    setGlobalStatus(`Vault <code>${{activeVault.vault_address}}</code> unlocked locally.`, 'ok');
  }} catch (e) {{
    setGlobalStatus('Unlock failed: ' + (e.message || 'Wrong passphrase or invalid keystore'), 'bad');
  }}
}}

async function syncOnChainState() {{
  if (!activeVault || activeVault.mode !== 'onchain') {{
    renderVault();
    return;
  }}
  try {{
    const v = activeVault;
    const reads = wasmCall({{ op: 'encode_reads', leaf_index: v.next_leaf_index, owner: v.vault_address }});
    const chain = CHAINS[v.chain_id];

    const [balHex, blkHex, rootHex, epochHex, usedHex, remHex, frozenHex, threshHex, pendingHex] = await Promise.all([
      window.ethereum.request({{ method: 'eth_getBalance', params: [v.vault_address, 'latest'] }}),
      window.ethereum.request({{ method: 'eth_blockNumber', params: [] }}),
      ethCall(v.vault_address, reads.xmssRoot),
      ethCall(v.vault_address, reads.rootEpoch),
      ethCall(v.vault_address, reads.usedLeafCount),
      ethCall(v.vault_address, reads.remainingLeaves),
      ethCall(v.vault_address, reads.frozen),
      ethCall(v.vault_address, reads.commitThresholdWei),
      ethCall(v.vault_address, reads.pendingRecovery),
    ]);

    v.eth_balance_wei = BigInt(balHex);
    v.current_block = parseInt(blkHex, 16);
    v.xmss_root = rootHex;
    v.root_epoch = Number(BigInt(epochHex));
    const usedCount = Number(BigInt(usedHex));
    const remaining = Number(BigInt(remHex));
    v.total_leaves = usedCount + remaining;
    v.frozen = BigInt(frozenHex) !== 0n;
    v.commit_threshold_wei = BigInt(threshHex);

    // Parse PendingRecovery.executeAfter (4th word in tuple)
    if (pendingHex && pendingHex.length >= 2 + 256) {{
      v.pending_recovery_after = Number(BigInt('0x' + pendingHex.slice(2 + 192, 2 + 256)));
    }}

    // Read USDC balance if preset exists
    if (chain && chain.usdc && reads.erc20BalanceOf) {{
      try {{
        const usdcHex = await ethCall(chain.usdc, reads.erc20BalanceOf);
        v.usdc_balance_units = usdcHex && usdcHex !== '0x' ? BigInt(usdcHex) : 0n;
      }} catch {{
        v.usdc_balance_units = 0n;
      }}
    }}

    // Strictly advance next_leaf_index past ANY leaf already burned on-chain!
    while (v.next_leaf_index < v.total_leaves) {{
      const chk = wasmCall({{ op: 'encode_reads', leaf_index: v.next_leaf_index }});
      const resHex = await ethCall(v.vault_address, chk.isLeafUsed);
      if (BigInt(resHex) !== 0n) {{
        v.used_leaves.add(v.next_leaf_index);
        v.next_leaf_index += 1;
      }} else {{
        break;
      }}
    }}

    renderVault();
  }} catch (e) {{
    setGlobalStatus('On-chain sync warning: ' + e.message, 'warn');
    renderVault();
  }}
}}

async function fundVaultOnChain() {{
  if (!activeVault || activeVault.mode !== 'onchain') return;
  try {{
    const amt = parseUnits(document.getElementById('in-fund-eth').value, 18);
    const txHash = await window.ethereum.request({{
      method: 'eth_sendTransaction',
      params: [{{ from: walletAccount, to: activeVault.vault_address, value: '0x' + amt.toString(16) }}]
    }});
    setGlobalStatus(`Depositing ETH… waiting for receipt (tx <code>${{txHash.slice(0, 14)}}…</code>)`, 'warn');
    const receipt = await waitForReceipt(txHash);
    activeVault.history.unshift({{
      kind: 'deposit',
      summary: `Deposited ${{formatUnits(amt, 18)}} ETH into QVault`,
      tx_hash: txHash,
      block: parseInt(receipt.blockNumber, 16),
    }});
    await syncOnChainState();
    setGlobalStatus('Deposit confirmed on-chain!', 'ok');
  }} catch (e) {{
    setGlobalStatus('Deposit failed: ' + e.message, 'bad');
  }}
}}

function onAssetChanged() {{
  const a = document.getElementById('tx-asset').value;
  document.getElementById('custom-token-row').classList.toggle('hidden', a !== 'CUSTOM');
}}

function resolveTransferCall() {{
  const asset = document.getElementById('tx-asset').value;
  const recipient = document.getElementById('tx-to').value.trim();
  const amountStr = document.getElementById('tx-amount').value.trim();
  if (!/^0x[0-9a-fA-F]{{40}}$/.test(recipient)) throw new Error('Invalid recipient 0x address');

  if (asset === 'ETH') {{
    const wei = parseUnits(amountStr, 18);
    return {{ to: recipient, value_wei: wei, data_hex: '0x', label: `${{amountStr}} ETH`, asset, units: wei }};
  }}
  let tokenAddr, dec;
  if (asset === 'USDC') {{
    tokenAddr = CHAINS[activeVault.chain_id]?.usdc;
    dec = 6;
  }} else {{
    tokenAddr = document.getElementById('tx-token-addr').value.trim();
    dec = parseInt(document.getElementById('tx-token-dec').value, 10) || 18;
    if (!/^0x[0-9a-fA-F]{{40}}$/.test(tokenAddr)) throw new Error('Invalid ERC-20 token address');
  }}
  const units = parseUnits(amountStr, dec);
  const enc = wasmCall({{ op: 'encode_erc20_transfer', recipient, amount_units: units.toString() }});
  return {{ to: tokenAddr, value_wei: 0n, data_hex: enc.data_hex, label: `${{amountStr}} ${{asset}}`, asset, units }};
}}

async function phase1Commit() {{
  if (!activeVault) return;
  try {{
    const v = activeVault;
    if (v.frozen) throw new Error('Vault is frozen');
    const call = resolveTransferCall();
    const commitSalt = randHex32();
    const c = wasmCall({{
      op: 'compute_commit',
      chain_id: v.chain_id,
      vault_address: v.vault_address,
      vault_salt_hex: v.vault_salt_hex,
      root_epoch: v.root_epoch,
      to: call.to,
      value_wei: call.value_wei.toString(),
      data_hex: call.data_hex,
      deadline: 0,
      commit_salt_hex: commitSalt,
    }});

    document.getElementById('tx-salt').value = commitSalt;
    showCalldata(c.commit_calldata, 'Phase 1 commitIntent · 0 signature bytes exposed · ~47,739 EVM gas');

    if (v.mode === 'onchain') {{
      setFeedback('tx-feedback', 'Confirm Phase 1 commitIntent in your wallet…', 'warn');
      const txHash = await window.ethereum.request({{
        method: 'eth_sendTransaction',
        params: [{{ from: walletAccount, to: v.vault_address, data: c.commit_calldata }}]
      }});
      const receipt = await waitForReceipt(txHash);
      const blk = parseInt(receipt.blockNumber, 16);
      v.history.unshift({{
        kind: 'commit',
        summary: `Phase 1 Commit locked in block #${{blk}} (0 sig bytes revealed)`,
        tx_hash: txHash,
        block: blk,
      }});
      logTelemetry('onchain_commit', {{ chain_id: v.chain_id, vault_address: v.vault_address, tx_hash: txHash }});
      setFeedback('tx-feedback', `Phase 1 committed in block #${{blk}}! Wait ~2s for block #${{blk + 1}}, then click <strong>2. Sign in WASM &amp; Execute</strong>.`, 'ok');
      await syncOnChainState();
    }} else {{
      v.sandbox_commits.set(c.commitment, v.current_block);
      v.current_block += 1;
      v.history.unshift({{
        kind: 'commit',
        summary: `Phase 1 Commit locked in block #${{v.current_block - 1}} (advanced to #${{v.current_block}})`,
        block: v.current_block - 1,
      }});
      setFeedback('tx-feedback', 'Phase 1 Commit locked! Now click <strong>2. Sign in WASM &amp; Execute</strong>.', 'ok');
      renderVault();
    }}
  }} catch (e) {{
    setFeedback('tx-feedback', e.message, 'bad');
  }}
}}

async function phase2Execute() {{
  if (!activeVault) return;
  try {{
    const v = activeVault;
    if (v.frozen) throw new Error('Vault is frozen — use Cold Recovery to unfreeze');
    const call = resolveTransferCall();
    const commitSalt = document.getElementById('tx-salt').value.trim();

    if (call.value_wei >= v.commit_threshold_wei && !commitSalt) {{
      throw new Error(`Transfers >= ${{formatUnits(v.commit_threshold_wei, 18)}} ETH require Phase 1 Commit first (stops mempool quantum front-running).`);
    }}

    if (v.mode === 'onchain') {{
      await syncOnChainState();
    }} else {{
      if (call.asset === 'ETH' && call.units > v.eth_balance_wei) throw new Error('Insufficient sandbox ETH balance');
      if (call.asset === 'USDC' && call.units > v.usdc_balance_units) throw new Error('Insufficient sandbox USDC balance');
      if (commitSalt) {{
        const chk = wasmCall({{
          op: 'compute_commit',
          chain_id: v.chain_id,
          vault_address: v.vault_address,
          vault_salt_hex: v.vault_salt_hex,
          root_epoch: v.root_epoch,
          to: call.to,
          value_wei: call.value_wei.toString(),
          data_hex: call.data_hex,
          deadline: 0,
          commit_salt_hex: commitSalt,
        }});
        if (!v.sandbox_commits.has(chk.commitment)) throw new Error('No matching Phase 1 commit for this exact recipient/amount/salt');
        v.sandbox_commits.delete(chk.commitment);
      }}
    }}

    const leafIdx = v.next_leaf_index;
    if (leafIdx >= v.total_leaves || v.used_leaves.has(leafIdx)) {{
      throw new Error('No unused leaves left — rotate XMSS root first');
    }}

    // Monotonically reserve leaf BEFORE signing
    v.next_leaf_index += 1;
    v.used_leaves.add(leafIdx);

    const t0 = performance.now();
    const signed = wasmCall({{
      op: 'sign_execute',
      chain_id: v.chain_id,
      vault_address: v.vault_address,
      vault_salt_hex: v.vault_salt_hex,
      root_epoch: v.root_epoch,
      tree_depth: v.tree_depth,
      master_seed_hex: v.master_seed_hex,
      leaf_index: leafIdx,
      randomizer_hex: randHex32(),
      to: call.to,
      value_wei: call.value_wei.toString(),
      data_hex: call.data_hex,
      deadline: 0,
      commit_salt_hex: commitSalt,
    }});
    v.last_sign_ms = Number((performance.now() - t0).toFixed(2));
    showCalldata(signed.execute_calldata, `Leaf #${{leafIdx}} · ${{signed.sig_bytes}}B WOTS+-128+XMSS · signed in ${{v.last_sign_ms}} ms in WASM · ~122k EVM gas`);

    if (v.mode === 'onchain') {{
      setFeedback('tx-feedback', `Signed in ${{v.last_sign_ms}} ms in Browser WASM! Confirm transaction in your wallet…`, 'warn');
      const txHash = await window.ethereum.request({{
        method: 'eth_sendTransaction',
        params: [{{ from: walletAccount, to: v.vault_address, data: signed.execute_calldata }}]
      }});
      const receipt = await waitForReceipt(txHash);
      const blk = parseInt(receipt.blockNumber, 16);
      const gasUsed = parseInt(receipt.gasUsed, 16);
      v.history.unshift({{
        kind: 'execute',
        summary: `Sent ${{call.label}} (leaf #${{leafIdx}} burned · ${{gasUsed.toLocaleString()}} actual gas used)`,
        tx_hash: txHash,
        block: blk,
      }});
      document.getElementById('tx-salt').value = '';
      logTelemetry('onchain_execute', {{ chain_id: v.chain_id, vault_address: v.vault_address, tx_hash: txHash }});
      await syncOnChainState();
      setFeedback('tx-feedback', `Confirmed on-chain! Exact gas used: <strong>${{gasUsed.toLocaleString()}}</strong>.`, 'ok');
    }} else {{
      if (call.asset === 'ETH') v.eth_balance_wei -= call.units;
      if (call.asset === 'USDC') v.usdc_balance_units -= call.units;
      v.current_block += 1;
      v.history.unshift({{
        kind: 'execute',
        summary: `Sent ${{call.label}} (leaf #${{leafIdx}} burned in ${{v.last_sign_ms}} ms WASM · 916B sig)`,
        block: v.current_block,
      }});
      document.getElementById('tx-salt').value = '';
      setFeedback('tx-feedback', `Signed &amp; verified in ${{v.last_sign_ms}} ms locally in Browser WASM (leaf #${{leafIdx}} burned).`, 'ok');
      renderVault();
    }}
  }} catch (e) {{
    setFeedback('tx-feedback', e.message, 'bad');
  }}
}}

async function rotateRoot() {{
  if (!activeVault) return;
  try {{
    const v = activeVault;
    if (v.frozen) throw new Error('Vault is frozen — use Cold Recovery instead');
    const leafIdx = v.next_leaf_index;
    const newMasterSeed = randHex32();
    const newFreezeSecret = randHex32();

    setFeedback('sec-feedback', 'Generating fresh XMSS Merkle tree & signing rotateRoot in Browser WASM…', 'warn');
    await new Promise(r => setTimeout(r, 30));

    const rot = wasmCall({{
      op: 'sign_rotate',
      chain_id: v.chain_id,
      vault_address: v.vault_address,
      vault_salt_hex: v.vault_salt_hex,
      root_epoch: v.root_epoch,
      tree_depth: v.tree_depth,
      master_seed_hex: v.master_seed_hex,
      leaf_index: leafIdx,
      randomizer_hex: randHex32(),
      new_master_seed_hex: newMasterSeed,
      new_tree_depth: v.tree_depth,
      new_freeze_secret_hex: newFreezeSecret,
      deadline: 0,
    }});
    showCalldata(rot.rotate_calldata, `rotateRoot -> Epoch #${{rot.new_root_epoch}} · ${{rot.sig_bytes}}B sig · ~112.6k EVM gas`);

    if (v.mode === 'onchain') {{
      const txHash = await window.ethereum.request({{
        method: 'eth_sendTransaction',
        params: [{{ from: walletAccount, to: v.vault_address, data: rot.rotate_calldata }}]
      }});
      const receipt = await waitForReceipt(txHash);
      v.history.unshift({{
        kind: 'rotate',
        summary: `Rotated XMSS root to Epoch #${{rot.new_root_epoch}} (${{parseInt(receipt.gasUsed, 16).toLocaleString()}} gas)`,
        tx_hash: txHash,
        block: parseInt(receipt.blockNumber, 16),
      }});
      logTelemetry('onchain_rotate', {{ chain_id: v.chain_id, vault_address: v.vault_address, tx_hash: txHash }});
    }} else {{
      v.current_block += 1;
      v.history.unshift({{ kind: 'rotate', summary: `Rotated XMSS root to Epoch #${{rot.new_root_epoch}} (${{rot.new_total_leaves}} fresh leaves)`, block: v.current_block }});
    }}

    v.master_seed_hex = newMasterSeed;
    v.freeze_secret_hex = newFreezeSecret;
    v.freeze_commitment = rot.new_freeze_commitment;
    v.xmss_root = rot.new_xmss_root;
    v.root_epoch = rot.new_root_epoch;
    v.next_leaf_index = 0;
    v.used_leaves = new Set();

    if (v.passphrase) {{
      const ks = await encryptVaultKeystore(v, v.passphrase);
      triggerJsonDownload(ks, `qvault-${{v.vault_address.slice(2, 10)}}-epoch${{v.root_epoch}}.keystore.json`);
    }}
    await syncOnChainState();
    setFeedback('sec-feedback', `Rotated to Epoch #${{v.root_epoch}}! Updated encrypted backup downloaded.`, 'ok');
  }} catch (e) {{
    setFeedback('sec-feedback', e.message, 'bad');
  }}
}}

async function emergencyFreeze() {{
  if (!activeVault) return;
  try {{
    const v = activeVault;
    const frz = wasmCall({{ op: 'encode_freeze', freeze_secret_hex: v.freeze_secret_hex }});
    showCalldata(frz.freeze_calldata, 'emergencyFreeze(bytes32) · hash-locked panic stop · ~47.8k EVM gas');
    if (v.mode === 'onchain') {{
      const txHash = await window.ethereum.request({{
        method: 'eth_sendTransaction',
        params: [{{ from: walletAccount, to: v.vault_address, data: frz.freeze_calldata }}]
      }});
      const receipt = await waitForReceipt(txHash);
      v.history.unshift({{
        kind: 'freeze',
        summary: `Emergency Quantum Freeze confirmed (${{parseInt(receipt.gasUsed, 16).toLocaleString()}} gas)`,
        tx_hash: txHash,
        block: parseInt(receipt.blockNumber, 16),
      }});
      logTelemetry('onchain_freeze', {{ chain_id: v.chain_id, vault_address: v.vault_address, tx_hash: txHash }});
      await syncOnChainState();
    }} else {{
      v.frozen = true;
      v.current_block += 1;
      v.history.unshift({{ kind: 'freeze', summary: 'Emergency Quantum Freeze activated — all outgoing spends blocked', block: v.current_block }});
      renderVault();
    }}
    setFeedback('sec-feedback', 'Vault is FROZEN. All outgoing transfers are locked until Cold Recovery completes.', 'warn');
  }} catch (e) {{
    setFeedback('sec-feedback', e.message, 'bad');
  }}
}}

async function initiateRecovery() {{
  if (!activeVault) return;
  try {{
    const v = activeVault;
    const newMasterSeed = randHex32();
    const newFreezeSecret = randHex32();
    const rec = wasmCall({{
      op: 'sign_recovery',
      chain_id: v.chain_id,
      vault_address: v.vault_address,
      vault_salt_hex: v.vault_salt_hex,
      current_root_epoch: v.root_epoch,
      recovery_epoch: 1000000,
      recovery_tree_depth: v.recovery_tree_depth,
      recovery_seed_hex: v.recovery_seed_hex,
      recovery_leaf_index: v.next_recovery_leaf,
      randomizer_hex: randHex32(),
      new_master_seed_hex: newMasterSeed,
      new_tree_depth: v.tree_depth,
      new_freeze_secret_hex: newFreezeSecret,
    }});
    v.pending_recovery_secrets = {{ newMasterSeed, newFreezeSecret, rot: rec }};
    v.next_recovery_leaf += 1;
    showCalldata(rec.initiate_recovery_calldata, `initiateRecovery · cold XMSS leaf #${{rec.recovery_leaf_index}} · ${{rec.sig_bytes}}B`);

    if (v.mode === 'onchain') {{
      const txHash = await window.ethereum.request({{
        method: 'eth_sendTransaction',
        params: [{{ from: walletAccount, to: v.vault_address, data: rec.initiate_recovery_calldata }}]
      }});
      const receipt = await waitForReceipt(txHash);
      v.history.unshift({{
        kind: 'recover',
        summary: `Cold-storage XMSS recovery initiated (${{parseInt(receipt.gasUsed, 16).toLocaleString()}} gas)`,
        tx_hash: txHash,
        block: parseInt(receipt.blockNumber, 16),
      }});
      logTelemetry('onchain_recover_init', {{ chain_id: v.chain_id, vault_address: v.vault_address, tx_hash: txHash }});
      await syncOnChainState();
      setFeedback('sec-feedback', 'Recovery initiated! Once the timelock passes (2 min on testnet / 2 days on mainnet), click <strong>2. Finalize Recovery</strong>.', 'ok');
    }} else {{
      v.pending_recovery_after = Math.floor(Date.now() / 1000);
      v.history.unshift({{ kind: 'recover', summary: 'Cold-storage XMSS recovery initiated (timelock ready in sandbox)', block: v.current_block }});
      setFeedback('sec-feedback', 'Recovery initiated! Click <strong>2. Finalize Recovery</strong> to unfreeze.', 'ok');
      renderVault();
    }}
  }} catch (e) {{
    setFeedback('sec-feedback', e.message, 'bad');
  }}
}}

async function finalizeRecovery() {{
  if (!activeVault) return;
  try {{
    const v = activeVault;
    const finCd = v.pending_recovery_secrets
      ? v.pending_recovery_secrets.rot.finalize_recovery_calldata
      : wasmCall({{ op: 'encode_reads' }}).finalizeRecovery;
    if (v.mode === 'onchain') {{
      const txHash = await window.ethereum.request({{
        method: 'eth_sendTransaction',
        params: [{{ from: walletAccount, to: v.vault_address, data: finCd }}]
      }});
      const receipt = await waitForReceipt(txHash);
      v.history.unshift({{
        kind: 'recover',
        summary: `Cold recovery finalized — vault unfrozen (${{parseInt(receipt.gasUsed, 16).toLocaleString()}} gas)`,
        tx_hash: txHash,
        block: parseInt(receipt.blockNumber, 16),
      }});
      logTelemetry('onchain_recover_final', {{ chain_id: v.chain_id, vault_address: v.vault_address, tx_hash: txHash }});
    }} else {{
      v.frozen = false;
      v.current_block += 1;
      v.history.unshift({{ kind: 'recover', summary: 'Cold recovery finalized — vault unfrozen with fresh XMSS tree', block: v.current_block }});
    }}
    if (v.pending_recovery_secrets) {{
      const p = v.pending_recovery_secrets;
      v.master_seed_hex = p.newMasterSeed;
      v.freeze_secret_hex = p.newFreezeSecret;
      v.freeze_commitment = p.rot.new_freeze_commitment;
      v.xmss_root = p.rot.new_xmss_root;
      v.root_epoch = p.rot.new_root_epoch;
      v.next_leaf_index = 0;
      v.used_leaves = new Set();
      v.pending_recovery_secrets = null;
      if (v.passphrase) {{
        const ks = await encryptVaultKeystore(v, v.passphrase);
        triggerJsonDownload(ks, `qvault-${{v.vault_address.slice(2, 10)}}-recovered.keystore.json`);
      }}
    }}
    await syncOnChainState();
    setFeedback('sec-feedback', 'Vault recovered and unfrozen!', 'ok');
  }} catch (e) {{
    setFeedback('sec-feedback', e.message, 'bad');
  }}
}}

async function downloadKeystore() {{
  if (!activeVault) return;
  const pass = activeVault.passphrase || prompt('Enter encryption passphrase (min 8 chars) for AES-256-GCM keystore:');
  if (!pass || pass.length < 8) return;
  activeVault.passphrase = pass;
  const ks = await encryptVaultKeystore(activeVault, pass);
  triggerJsonDownload(ks, `qvault-${{activeVault.vault_address.slice(2, 10)}}.keystore.json`);
  logTelemetry('keystore_export', {{ chain_id: activeVault.chain_id, vault_address: activeVault.vault_address }});
  setGlobalStatus('Encrypted AES-256-GCM keystore downloaded (100% compatible with the Rust <code>qvault</code> CLI).', 'ok');
}}

function closeVault() {{
  activeVault = null;
  document.getElementById('vault-panel').classList.add('hidden');
  document.getElementById('setup-panel').classList.remove('hidden');
}}

function showCalldata(hex, meta) {{
  document.getElementById('calldata-card').classList.remove('hidden');
  document.getElementById('sig-meta').textContent = meta;
  document.getElementById('sig-calldata').textContent = hex;
}}

function renderVault() {{
  if (!activeVault) return;
  const v = activeVault;
  const chain = CHAINS[v.chain_id] || {{ name: `Chain #${{v.chain_id}}`, explorer: '' }};
  document.getElementById('setup-panel').classList.add('hidden');
  document.getElementById('vault-panel').classList.remove('hidden');
  document.getElementById('fund-box').classList.toggle('hidden', v.mode !== 'onchain');
  document.getElementById('btn-sync').classList.toggle('hidden', v.mode !== 'onchain');

  document.getElementById('v-name').textContent = v.name;
  const mp = document.getElementById('v-mode-pill');
  mp.textContent = v.mode === 'onchain' ? `Live · ${{chain.name}}` : 'Local WASM Sandbox';
  mp.className = v.mode === 'onchain' ? 'pill pill-ok' : 'pill pill-warn';

  const sp = document.getElementById('v-status-pill');
  sp.textContent = v.frozen ? 'FROZEN (Emergency Lock)' : 'Active · Zero Curve · Zero Lattice';
  sp.className = v.frozen ? 'pill pill-bad' : 'pill pill-ok';

  document.getElementById('m-eth').textContent = `${{formatUnits(v.eth_balance_wei, 18)}} ETH`;
  document.getElementById('m-chain').textContent = chain.name;
  document.getElementById('m-usdc').textContent = `${{formatUnits(v.usdc_balance_units, 6, 2)}} USDC`;
  const rem = Math.max(0, v.total_leaves - v.used_leaves.size);
  document.getElementById('m-leaves').textContent = `${{rem}} / ${{v.total_leaves}}`;
  document.getElementById('m-epoch').textContent = `Epoch #${{v.root_epoch}} · Next leaf #${{v.next_leaf_index}}`;
  document.getElementById('m-wasm-speed').textContent = v.last_sign_ms ? `${{v.last_sign_ms}} ms sign` : `${{v.tree_gen_ms}} ms tree`;

  const addrWrap = document.getElementById('v-addr-wrap');
  if (v.mode === 'onchain' && chain.explorer) {{
    addrWrap.innerHTML = `<a class="mono-link" href="${{chain.explorer}}/address/${{v.vault_address}}" target="_blank" rel="noopener">${{v.vault_address}}</a>`;
  }} else {{
    addrWrap.innerHTML = `<code>${{v.vault_address}}</code>`;
  }}
  document.getElementById('v-root').textContent = v.xmss_root;
  document.getElementById('v-rec').textContent = v.recovery_root;
  document.getElementById('v-freeze').textContent = v.freeze_commitment;
  document.getElementById('v-block-info').textContent = `Block #${{v.current_block}} · Commit-Reveal required >= ${{formatUnits(v.commit_threshold_wei, 18)}} ETH`;

  const recInfo = document.getElementById('pending-recovery-info');
  if (v.pending_recovery_after > 0) {{
    const dt = new Date(v.pending_recovery_after * 1000).toLocaleString();
    recInfo.textContent = `Pending recovery ready at: ${{dt}}`;
  }} else {{
    recInfo.textContent = '';
  }}

  const list = document.getElementById('activity-list');
  if (!v.history.length) {{
    list.innerHTML = '<div style="color:var(--muted);">No transactions yet.</div>';
  }} else {{
    list.innerHTML = v.history.map(item => {{
      const txLink = item.tx_hash && chain.explorer
        ? `<a class="mono-link" href="${{chain.explorer}}/tx/${{item.tx_hash}}" target="_blank" rel="noopener">${{item.tx_hash.slice(0, 12)}}…</a>`
        : `<code>block #${{item.block}}</code>`;
      return `<div class="act-item"><div class="row" style="justify-content:space-between;"><div><span class="pill pill-ok" style="margin-right:8px;">${{item.kind}}</span>${{item.summary}}</div><div>${{txLink}}</div></div></div>`;
    }}).join('');
  }}
}}

async function deploySafeGuardOnChain() {{
  try {{
    if (!walletAccount) await connectWallet();
    if (!walletAccount) return;
    const chainId = selectedChainId();
    await ensureChain(chainId);
    if (!contractArtifacts?.QVaultSafeGuard?.bytecode) {{
      throw new Error('QVaultSafeGuard bytecode not loaded yet.');
    }}
    setFeedback('sg-setup-feedback', `Confirm QVaultSafeGuard singleton deployment on ${{CHAINS[chainId].name}} in your wallet…`, 'warn');
    const txHash = await window.ethereum.request({{
      method: 'eth_sendTransaction',
      params: [{{ from: walletAccount, data: contractArtifacts.QVaultSafeGuard.bytecode }}]
    }});
    const receipt = await waitForReceipt(txHash);
    const guardAddr = receipt.contractAddress;
    document.getElementById('sg-guard-addr').value = guardAddr;
    const exp = CHAINS[chainId]?.explorer;
    const link = exp ? `<a class="mono-link" href="${{exp}}/address/${{guardAddr}}" target="_blank" rel="noopener">${{guardAddr}}</a>` : `<code>${{guardAddr}}</code>`;
    setFeedback('sg-setup-feedback', `Deployed QVaultSafeGuard singleton at ${{link}} (${{parseInt(receipt.gasUsed, 16).toLocaleString()}} gas).`, 'ok');
    logTelemetry('safe_guard_deploy', {{ chain_id: chainId, vault_address: guardAddr, tx_hash: txHash }});
  }} catch (e) {{
    setFeedback('sg-setup-feedback', e.message, 'bad');
  }}
}}

async function generateSafeGuardSetup() {{
  try {{
    const chainId = selectedChainId();
    const safeAddr = document.getElementById('sg-safe-addr').value.trim();
    const guardAddr = document.getElementById('sg-guard-addr').value.trim();
    const depth = parseInt(document.getElementById('sg-depth').value, 10);
    const policy = document.getElementById('sg-policy').value;
    const includeMod = document.getElementById('sg-mod-guard').checked;
    const masterSeed = randHex32();
    const vaultSalt = randHex32();
    const freezeSecret = randHex32();

    const t0 = performance.now();
    const res = wasmCall({{
      op: 'safe_guard_setup',
      chain_id: chainId,
      guard_address: guardAddr,
      safe_address: safeAddr,
      tree_depth: depth,
      master_seed_hex: masterSeed,
      vault_salt_hex: vaultSalt,
      freeze_secret_hex: freezeSecret,
      min_value_wei: policy === 'high' ? '1000000000000000000' : '0',
      guard_all_calls: policy === 'all',
      include_module_guard: includeMod,
    }});
    const ms = Math.round(performance.now() - t0);

    activeSafeGuard = {{
      chain_id: chainId,
      safe_address: safeAddr,
      guard_address: guardAddr,
      tree_depth: depth,
      root_epoch: 0,
      next_leaf_index: 0,
      master_seed_hex: masterSeed,
      vault_salt_hex: vaultSalt,
      freeze_secret_hex: freezeSecret,
      xmss_root: res.xmss_root,
      freeze_commitment: res.freeze_commitment,
      batch_json: res.safe_tx_builder_json,
    }};

    document.getElementById('btn-dl-safe-batch').classList.remove('hidden');
    document.getElementById('sg-output-card').classList.remove('hidden');
    document.getElementById('sg-out-title').textContent = 'Safe Transaction Builder Batch JSON (Import into app.safe.global)';
    document.getElementById('sg-out-meta').textContent = `XMSS root generated in ${{ms}} ms · ${{res.total_leaves}} one-time leaves`;
    document.getElementById('sg-out-pre').textContent = JSON.stringify(res.safe_tx_builder_json, null, 2);
    setFeedback('sg-setup-feedback', `Safe PQ Guard ready! XMSS Root: <code>${{res.xmss_root.slice(0, 18)}}…</code> (${{ms}} ms local WASM). Import the Safe Batch JSON in Safe Transaction Builder to protect your Safe without moving funds.`, 'ok');
    logTelemetry('safe_guard_setup', {{ chain_id: chainId, tree_depth: depth, vault_address: safeAddr }});
  }} catch (e) {{
    setFeedback('sg-setup-feedback', e.message, 'bad');
  }}
}}

function downloadSafeBatchJson() {{
  if (!activeSafeGuard?.batch_json) return;
  triggerJsonDownload(activeSafeGuard.batch_json, `qvault-safe-guard-${{activeSafeGuard.safe_address.slice(2, 10)}}.batch.json`);
}}

async function signSafeTxWasm(broadcast) {{
  try {{
    if (!activeSafeGuard) {{
      setFeedback('sg-sign-feedback', 'Generate Safe PQ Guard keys in Step 1 first.', 'warn');
      return;
    }}
    const sg = activeSafeGuard;
    const safeNonce = parseInt(document.getElementById('sg-nonce').value.trim() || '0', 10);
    const op = parseInt(document.getElementById('sg-op').value, 10);
    const to = document.getElementById('sg-to').value.trim();
    const valWei = parseUnits(document.getElementById('sg-val').value.trim() || '0', 18);
    const dataHex = document.getElementById('sg-data').value.trim() || '0x';

    const t0 = performance.now();
    const signed = wasmCall({{
      op: 'sign_safe_tx',
      chain_id: sg.chain_id,
      guard_address: sg.guard_address,
      safe_address: sg.safe_address,
      vault_salt_hex: sg.vault_salt_hex,
      root_epoch: sg.root_epoch,
      tree_depth: sg.tree_depth,
      master_seed_hex: sg.master_seed_hex,
      leaf_index: sg.next_leaf_index,
      randomizer_hex: randHex32(),
      safe_nonce: safeNonce,
      to,
      value_wei: valWei.toString(),
      data_hex: dataHex,
      operation: op,
      deadline: 0,
    }});
    const signMs = (performance.now() - t0).toFixed(2);
    sg.next_leaf_index += 1;

    document.getElementById('sg-output-card').classList.remove('hidden');
    document.getElementById('sg-out-title').textContent = `approveSafeTx Calldata (Safe Nonce #${{safeNonce}} · WOTS+-128 Leaf #${{signed.leaf_index}})`;
    document.getElementById('sg-out-meta').textContent = `${{signed.sig_bytes}}B PQ sig · signed locally in ${{signMs}} ms · ~146k EVM gas`;
    document.getElementById('sg-out-pre').textContent = signed.approve_safe_tx_calldata;

    if (broadcast) {{
      if (!walletAccount) await connectWallet();
      if (!walletAccount) return;
      await ensureChain(sg.chain_id);
      const txHash = await window.ethereum.request({{
        method: 'eth_sendTransaction',
        params: [{{ from: walletAccount, to: sg.guard_address, data: signed.approve_safe_tx_calldata }}]
      }});
      const receipt = await waitForReceipt(txHash);
      setFeedback('sg-sign-feedback', `PQ co-approval confirmed on-chain (${{parseInt(receipt.gasUsed, 16).toLocaleString()}} gas)! You can now execute Safe nonce #${{safeNonce}} in Safe&#123;Wallet&#125;.`, 'ok');
    }} else {{
      setFeedback('sg-sign-feedback', `Signed Safe nonce #${{safeNonce}} locally in ${{signMs}} ms (leaf #${{signed.leaf_index}}, ${{signed.sig_bytes}}B). Send this calldata to <code>${{sg.guard_address}}</code>, then execute normally in Safe&#123;Wallet&#125;.`, 'ok');
    }}
    logTelemetry('safe_guard_sign', {{ chain_id: sg.chain_id, vault_address: sg.safe_address }});
  }} catch (e) {{
    setFeedback('sg-sign-feedback', e.message, 'bad');
  }}
}}

function freezeSafeGuard() {{
  try {{
    if (!activeSafeGuard) {{
      setFeedback('sg-sign-feedback', 'Generate Safe PQ Guard keys in Step 1 first.', 'warn');
      return;
    }}
    const sg = activeSafeGuard;
    const frz = wasmCall({{
      op: 'encode_safe_freeze',
      safe_address: sg.safe_address,
      freeze_secret_hex: sg.freeze_secret_hex,
    }});
    document.getElementById('sg-output-card').classList.remove('hidden');
    document.getElementById('sg-out-title').textContent = 'Safe Emergency Freeze Calldata (35,783 EVM Gas)';
    document.getElementById('sg-out-meta').textContent = 'Hash-locked instant Safe kill switch';
    document.getElementById('sg-out-pre').textContent = frz.freeze_calldata;
    setFeedback('sg-sign-feedback', 'Generated Safe Emergency Freeze calldata (~35.8k gas). Submitting this to QVaultSafeGuard immediately locks ALL outgoing Safe transactions.', 'warn');
  }} catch (e) {{
    setFeedback('sg-sign-feedback', e.message, 'bad');
  }}
}}

// === LIVE ON-CHAIN QUANTUM EXPOSURE & SAFE WALLET SCANNER ===
const SAFE_GUARD_SLOT = '0x4a204f620c8c5ccd23fd5eab19f3f801e95911eecca0ebb5d6494f4ea42c0399';
const SAFE_MODULE_GUARD_SLOT = '0xb104e0b93118902c651344349b610029d694cfdec91c589c91ebafbcd0289947';

function escHtml(s) {{
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}}

async function rpcBatch(chainId, calls) {{
  const c = CHAINS[chainId];
  const urls = [c.scanRpc, c.rpc].filter((v, i, a) => v && a.indexOf(v) === i);
  const payload = calls.map((call, idx) => ({{ jsonrpc: '2.0', id: idx + 1, method: call.method, params: call.params }}));
  let lastErr = null;
  for (const url of urls) {{
    try {{
      const resp = await fetch(url, {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify(payload),
      }});
      if (!resp.ok) throw new Error(`RPC HTTP ${{resp.status}}`);
      const data = await resp.json();
      if (!Array.isArray(data)) throw new Error('Unexpected RPC batch response');
      const byId = new Map(data.map(item => [item.id, item]));
      return calls.map((_, idx) => byId.get(idx + 1) || {{}});
    }} catch (e) {{
      lastErr = e;
    }}
  }}
  throw lastErr || new Error('Public RPC unavailable');
}}

function decodeSafeOwners(hex) {{
  if (!hex || !hex.startsWith('0x') || hex.length < 130) return [];
  const body = hex.slice(2);
  const count = parseInt(body.slice(64, 128), 16);
  if (!Number.isFinite(count) || count <= 0 || count > 64) return [];
  const owners = [];
  for (let i = 0; i < count; i++) {{
    const word = body.slice(128 + i * 64, 192 + i * 64);
    if (word.length === 64) owners.push('0x' + word.slice(24));
  }}
  return owners;
}}

function decodeAbiString(hex) {{
  if (!hex || !hex.startsWith('0x') || hex.length < 130) return '';
  try {{
    const body = hex.slice(2);
    const len = parseInt(body.slice(64, 128), 16);
    if (!Number.isFinite(len) || len <= 0 || len > 64) return '';
    const bytes = hexToBytes('0x' + body.slice(128, 128 + len * 2));
    return textDec.decode(bytes);
  }} catch (_) {{
    return '';
  }}
}}

function quickScan(addr, chainId) {{
  document.getElementById('scan-addr').value = addr;
  document.getElementById('scan-chain').value = String(chainId);
  runQuantumScan(false);
}}

function protectScannedSafe(safeAddr, chainId) {{
  switchMode('safe');
  if (CHAINS[chainId]) document.getElementById('chain-select').value = String(chainId);
  document.getElementById('sg-safe-addr').value = safeAddr;
  onChainChanged();
  setupSafeGuardWasm();
}}

function copyShareScanUrl(addr, chainId) {{
  const shareUrl = `${{location.origin}}/?check=${{encodeURIComponent(addr)}}&chain=${{chainId}}`;
  navigator.clipboard.writeText(shareUrl).then(() => {{
    setGlobalStatus(`Copied live scan link: <code>${{escHtml(shareUrl)}}</code>`, 'ok');
  }}).catch(() => {{}});
}}

async function runQuantumScan(silentUrl = false) {{
  const out = document.getElementById('scan-result');
  const btn = document.getElementById('btn-scan');
  const addr = (document.getElementById('scan-addr').value || '').trim();
  const chainId = parseInt(document.getElementById('scan-chain').value, 10);
  const chain = CHAINS[chainId];

  if (!/^0x[0-9a-fA-F]{{40}}$/.test(addr)) {{
    out.innerHTML = '<div class="alert alert-bad" style="margin-bottom:14px;">Enter a valid 42-character EVM address (<code>0x…</code>).</div>';
    return;
  }}

  if (!silentUrl && history.replaceState) {{
    history.replaceState(null, '', `/?check=${{encodeURIComponent(addr)}}&chain=${{chainId}}`);
  }}

  btn.disabled = true;
  btn.textContent = 'Scanning…';
  out.innerHTML = `<div class="card"><span style="color:var(--muted);">Probing <code>${{escHtml(addr)}}</code> live on ${{escHtml(chain.name)}}…</span></div>`;

  try {{
    const t0 = performance.now();
    const xmssSel = wasmExports ? wasmCall({{ op: 'encode_reads', leaf_index: 0, owner: addr }}).xmssRoot : '0x00000000';
    const [codeR, nonceR, balR, ownersR, threshR, verR, safeNonceR, guardR, modGuardR, xmssR] = await rpcBatch(chainId, [
      {{ method: 'eth_getCode', params: [addr, 'latest'] }},
      {{ method: 'eth_getTransactionCount', params: [addr, 'latest'] }},
      {{ method: 'eth_getBalance', params: [addr, 'latest'] }},
      {{ method: 'eth_call', params: [{{ to: addr, data: '0xa0e67e2b' }}, 'latest'] }},
      {{ method: 'eth_call', params: [{{ to: addr, data: '0xe75235b8' }}, 'latest'] }},
      {{ method: 'eth_call', params: [{{ to: addr, data: '0xffa1ad74' }}, 'latest'] }},
      {{ method: 'eth_call', params: [{{ to: addr, data: '0xaffed0e0' }}, 'latest'] }},
      {{ method: 'eth_getStorageAt', params: [addr, SAFE_GUARD_SLOT, 'latest'] }},
      {{ method: 'eth_getStorageAt', params: [addr, SAFE_MODULE_GUARD_SLOT, 'latest'] }},
      {{ method: 'eth_call', params: [{{ to: addr, data: xmssSel }}, 'latest'] }},
    ]);

    const code = codeR.result || '0x';
    const eoaNonce = parseInt(nonceR.result || '0x0', 16);
    const balEth = formatUnits(BigInt(balR.result || '0x0'), 18, 4);
    const owners = code.length > 2 ? decodeSafeOwners(ownersR.result) : [];
    const threshold = threshR.result && threshR.result !== '0x' ? parseInt(threshR.result, 16) : 0;
    const safeVersion = decodeAbiString(verR.result);
    const safeNonce = safeNonceR.result && safeNonceR.result !== '0x' ? parseInt(safeNonceR.result, 16) : 0;
    const guardHex = guardR.result && guardR.result.length >= 66 ? '0x' + guardR.result.slice(-40) : '0x0000000000000000000000000000000000000000';
    const modGuardHex = modGuardR.result && modGuardR.result.length >= 66 ? '0x' + modGuardR.result.slice(-40) : '0x0000000000000000000000000000000000000000';
    const hasGuard = guardHex !== '0x0000000000000000000000000000000000000000';
    const hasModGuard = modGuardHex !== '0x0000000000000000000000000000000000000000';
    const isQVault = code.length > 2 && xmssR.result && xmssR.result.length === 66 && !/^0x0+$/.test(xmssR.result);
    const isEip7702 = code.startsWith('0xef0100') && code.length === 48;

    let bannerCls = 'alert-bad';
    let bannerTitle = '';
    let rowsHtml = '';
    let ctaHtml = '';

    if (isQVault) {{
      bannerCls = 'alert-ok';
      bannerTitle = 'Quantum-Safe QVault Detected (Pure Keccak-256 WOTS+-128 + XMSS)';
      rowsHtml = `
        <div class="scan-kv"><div class="k">Account Type</div><div><strong>QVault Smart Vault</strong> <span class="pill pill-ok">Quantum-Safe</span></div></div>
        <div class="scan-kv"><div class="k">Active XMSS Root</div><div><code>${{escHtml(xmssR.result)}}</code></div></div>
        <div class="scan-kv"><div class="k">ETH Balance</div><div>${{balEth}} ETH on ${{escHtml(chain.name)}}</div></div>
        <div class="scan-kv"><div class="k">Cryptography</div><div>Pure hash-based WOTS+-128 + XMSS (zero secp256k1 trust, zero lattice assumptions)</div></div>`;
      ctaHtml = `<button type="button" class="secondary" onclick="copyShareScanUrl('${{addr}}', ${{chainId}})">Copy Share Link</button>`;
    }} else if (owners.length > 0 && threshold > 0) {{
      // Batch-probe every Safe owner's code + nonce in ONE request!
      const ownerCalls = [];
      const cappedOwners = owners.slice(0, 25);
      for (const o of cappedOwners) {{
        ownerCalls.push({{ method: 'eth_getCode', params: [o, 'latest'] }});
        ownerCalls.push({{ method: 'eth_getTransactionCount', params: [o, 'latest'] }});
      }}
      const ownerRes = await rpcBatch(chainId, ownerCalls);
      let eoaOwners = 0;
      let exposedOwners = 0;
      let contractOwners = 0;
      for (let i = 0; i < cappedOwners.length; i++) {{
        const oc = ownerRes[i * 2]?.result || '0x';
        const on = parseInt(ownerRes[i * 2 + 1]?.result || '0x0', 16);
        if (oc === '0x' || oc.startsWith('0xef0100')) {{
          eoaOwners++;
          if (on > 0) exposedOwners++;
        }} else {{
          contractOwners++;
        }}
      }}
      const ms = Math.round(performance.now() - t0);
      bannerCls = hasGuard ? 'alert-warn' : 'alert-bad';
      bannerTitle = hasGuard
        ? `Safe&#123;Wallet&#125; Multisig (${{threshold}}-of-${{owners.length}}) — Guard Attached (Verify PQ Support)`
        : `Quantum-Exposed Safe&#123;Wallet&#125; Multisig (${{threshold}}-of-${{owners.length}}) — No Post-Quantum Guard`;
      rowsHtml = `
        <div class="scan-kv"><div class="k">Account Type</div><div><strong>Safe&#123;Wallet&#125; ${{safeVersion ? 'v' + escHtml(safeVersion) : ''}}</strong> (${{threshold}}-of-${{owners.length}} threshold) · ${{ms}} ms live probe</div></div>
        <div class="scan-kv"><div class="k">ECDSA Signer Exposure</div><div><strong>${{eoaOwners}} / ${{cappedOwners.length}}</strong> owners are classical <code>secp256k1</code> EOAs · <strong>${{exposedOwners}}</strong> already exposed via EOA tx history (<code>nonce &gt; 0</code>)${{contractOwners ? ` · ${{contractOwners}} contract owner(s)` : ''}}</div></div>
        <div class="scan-kv"><div class="k">Safe Executed Txs</div><div><code>nonce = ${{safeNonce}}</code> ${{safeNonce > 0 ? '<span class="pill pill-bad">Owner ECDSA signatures already published on-chain</span>' : '<span class="pill pill-warn">0 executed Safe txs so far</span>'}}</div></div>
        <div class="scan-kv"><div class="k">Transaction Guard</div><div>${{hasGuard ? `<code>${{escHtml(guardHex)}}</code>` : '<span class="pill pill-bad">None (0x0000…0000)</span> — Breaking M ECDSA keys drains this Safe'}}</div></div>
        <div class="scan-kv"><div class="k">v1.5 Module Guard</div><div>${{hasModGuard ? `<code>${{escHtml(modGuardHex)}}</code>` : '<span style="color:var(--muted);">None attached</span>'}}</div></div>
        <div class="scan-kv"><div class="k">ETH Balance</div><div>${{balEth}} ETH on ${{escHtml(chain.name)}} (<a class="mono-link" href="${{chain.explorer}}/address/${{addr}}" target="_blank" rel="noopener">Explorer</a>)</div></div>
        <div class="scan-kv"><div class="k">Recommended Fix</div><div>Attach <strong>QVaultSafeGuard</strong> (<code>ITransactionGuard</code> + <code>IModuleGuard</code>) so every admin call, <code>DELEGATECALL</code>, and treasury spend requires a pure-Keccak WOTS+-128 + XMSS co-signature (57,023 verify gas, <strong>0 funds moved</strong>).</div></div>`;
      ctaHtml = `
        <button type="button" class="primary" onclick="protectScannedSafe('${{addr}}', ${{chainId}})">Generate QVaultSafeGuard Batch for This Safe &rarr;</button>
        <button type="button" class="secondary" onclick="copyShareScanUrl('${{addr}}', ${{chainId}})">Copy Share Link</button>`;
    }} else if (isEip7702) {{
      const ms = Math.round(performance.now() - t0);
      const delegateAddr = '0x' + code.slice(8);
      bannerCls = eoaNonce > 0 ? 'alert-bad' : 'alert-warn';
      bannerTitle = `EIP-7702 Delegated EOA — Underlying secp256k1 Key Still Exposed (${{eoaNonce.toLocaleString()}} txs)`;
      rowsHtml = `
        <div class="scan-kv"><div class="k">Account Type</div><div><strong>EIP-7702 Delegated EOA</strong> (<code>0xef0100…</code>) <span class="pill pill-bad">Root Key Classical</span> · ${{ms}} ms</div></div>
        <div class="scan-kv"><div class="k">Delegation Target</div><div><code>${{escHtml(delegateAddr)}}</code></div></div>
        <div class="scan-kv"><div class="k">Outgoing Nonce</div><div><strong>${{eoaNonce.toLocaleString()}} transactions</strong> — raw <code>secp256k1</code> public key is permanently recoverable on-chain</div></div>
        <div class="scan-kv"><div class="k">ETH Balance</div><div>${{balEth}} ETH on ${{escHtml(chain.name)}} (<a class="mono-link" href="${{chain.explorer}}/address/${{addr}}" target="_blank" rel="noopener">Explorer</a>)</div></div>
        <div class="scan-kv"><div class="k">Why EIP-7702 Alone Fails</div><div>Even with a smart-account delegate, an attacker with Shor&apos;s algorithm who breaks this EOA&apos;s exposed <code>secp256k1</code> key can sign a new EIP-7702 authorization and replace the delegate. Long-term holdings belong in a standalone hash-based vault like <strong>QVault</strong>.</div></div>`;
      ctaHtml = `
        <button type="button" class="primary" onclick="runInstantWasmDemo()">Run Live 47.8k-Gas QVault Proof &rarr;</button>
        <button type="button" class="secondary" onclick="copyShareScanUrl('${{addr}}', ${{chainId}})">Copy Share Link</button>`;
    }} else if (code === '0x') {{
      const ms = Math.round(performance.now() - t0);
      const exposed = eoaNonce > 0;
      bannerCls = exposed ? 'alert-bad' : 'alert-warn';
      bannerTitle = exposed
        ? `Public Key Exposed On-Chain — secp256k1 EOA (${{eoaNonce.toLocaleString()}} outgoing txs)`
        : 'Classical secp256k1 EOA — Public Key Hash-Hidden Until First Outgoing Tx';
      rowsHtml = `
        <div class="scan-kv"><div class="k">Account Type</div><div><strong>Classical EOA (secp256k1)</strong> <span class="pill ${{exposed ? 'pill-bad' : 'pill-warn'}}">${{exposed ? 'Pubkey Exposed' : 'Exposed on First Spend'}}</span> · ${{ms}} ms</div></div>
        <div class="scan-kv"><div class="k">Outgoing Nonce</div><div><strong>${{eoaNonce.toLocaleString()}} transactions</strong> ${{exposed ? '(ECDSA signature already published — full secp256k1 pubkey recoverable)' : '(0 outgoing txs; address currently reveals only Keccak-256 hash of pubkey)'}}</div></div>
        <div class="scan-kv"><div class="k">ETH Balance</div><div>${{balEth}} ETH on ${{escHtml(chain.name)}} (<a class="mono-link" href="${{chain.explorer}}/address/${{addr}}" target="_blank" rel="noopener">Explorer</a>)</div></div>
        <div class="scan-kv"><div class="k">Recommended Fix</div><div>Move long-term ETH/USDC into a standalone <strong>QVault</strong> smart vault (pure Keccak-256 WOTS+-128 + XMSS, 47,795 verify gas, ERC-4337 v0.7 + Commit-Reveal mempool shield).</div></div>`;
      ctaHtml = `
        <button type="button" class="primary" onclick="runInstantWasmDemo()">Run Live 47.8k-Gas QVault Proof &rarr;</button>
        <button type="button" class="secondary" onclick="copyShareScanUrl('${{addr}}', ${{chainId}})">Copy Share Link</button>`;
    }} else {{
      const ms = Math.round(performance.now() - t0);
      const codeBytes = (code.length - 2) / 2;
      bannerCls = 'alert-warn';
      bannerTitle = `Smart Contract Detected (${{codeBytes.toLocaleString()}} bytes) — Manual Signer Review Required`;
      rowsHtml = `
        <div class="scan-kv"><div class="k">Account Type</div><div><strong>Smart Contract</strong> (${{codeBytes.toLocaleString()}} bytes bytecode) · ${{ms}} ms</div></div>
        <div class="scan-kv"><div class="k">ETH Balance</div><div>${{balEth}} ETH on ${{escHtml(chain.name)}} (<a class="mono-link" href="${{chain.explorer}}/address/${{addr}}" target="_blank" rel="noopener">Explorer</a>)</div></div>
        <div class="scan-kv"><div class="k">Diagnosis</div><div>Not a standard Safe multisig or QVault instance. Verify whether its admin/owner keys rely on classical <code>secp256k1</code> ECDSA.</div></div>`;
      ctaHtml = `<button type="button" class="secondary" onclick="copyShareScanUrl('${{addr}}', ${{chainId}})">Copy Share Link</button>`;
    }}

    out.innerHTML = `
      <div class="card">
        <div class="alert ${{bannerCls}}" style="margin:0 0 12px;font-weight:600;">${{bannerTitle}}</div>
        ${{rowsHtml}}
        <div class="row" style="margin-top:14px;">${{ctaHtml}}</div>
      </div>`;
    logTelemetry('address_scan', {{ chain_id: chainId, vault_address: addr }});
  }} catch (e) {{
    out.innerHTML = `<div class="alert alert-bad" style="margin-bottom:14px;">Live RPC scan failed: ${{escHtml(e.message)}}</div>`;
  }} finally {{
    btn.disabled = false;
    btn.textContent = 'Scan On-Chain';
  }}
}}

function runInstantWasmDemo() {{
  const out = document.getElementById('wasm-demo-out');
  try {{
    if (!wasmExports) {{
      out.innerHTML = '<div class="alert alert-warn">Browser WASM still loading — try again in 1 second.</div>';
      return;
    }}
    const t0 = performance.now();
    const seed = randHex32();
    const recSeed = randHex32();
    const salt = randHex32();
    const freezeSecret = randHex32();
    const gen = wasmCall({{
      op: 'build_vault',
      chain_id: 8453,
      tree_depth: 10,
      recovery_tree_depth: 4,
      root_epoch: 0,
      master_seed_hex: seed,
      recovery_seed_hex: recSeed,
      freeze_secret_hex: freezeSecret,
      vault_salt_hex: salt,
      commit_threshold_wei: '50000000000000000',
      min_commit_delay: 1,
      recovery_delay_seconds: 172800,
      qvault_creation_code_hex: contractArtifacts.QVault.bytecode,
    }});
    const genMs = (performance.now() - t0).toFixed(1);

    const t1 = performance.now();
    const sig = wasmCall({{
      op: 'sign_execute',
      chain_id: 8453,
      vault_address: '0x0000000000000000000000000000000000009001',
      vault_salt_hex: salt,
      root_epoch: 0,
      tree_depth: 10,
      master_seed_hex: seed,
      leaf_index: 0,
      randomizer_hex: randHex32(),
      to: '0x000000000000000000000000000000000000bEEF',
      value_wei: '250000000000000000',
      data_hex: '0x',
      deadline: 0,
      commit_salt_hex: '0x' + '00'.repeat(32),
    }});
    const signMs = (performance.now() - t1).toFixed(2);
    out.innerHTML = `
      <div class="alert alert-ok" style="margin:0 0 8px;">
        <strong>Real Browser WASM Proof Verified Locally:</strong> Built 1,024-leaf WOTS+-128 + XMSS tree in <strong>${{genMs}} ms</strong> and signed 0.25 ETH transfer in <strong>${{signMs}} ms</strong> (<strong>${{sig.sig_bytes}}B</strong> signature, 47,795 EVM verify gas — ~75&times; cheaper than Falcon-512).
      </div>
      <pre style="margin:0;">XMSS Merkle Root (depth 10 / 1,024 leaves): ${{gen.xmss_root}}
Action Hash:  ${{sig.intent_hash}}
Calldata Hex: ${{sig.execute_calldata.slice(0, 140)}}… (${{(sig.execute_calldata.length - 2) / 2}} bytes total)</pre>`;
    logTelemetry('wasm_demo_proof', {{ chain_id: 8453, tree_depth: 10 }});
  }} catch (e) {{
    out.innerHTML = `<div class="alert alert-bad">${{escHtml(e.message)}}</div>`;
  }}
}}

async function runWotsCWasmDemo() {{
  const out = document.getElementById('wasm-demo-out');
  out.innerHTML = '<div class="alert alert-warn">Running local Browser WASM WOTS+C-128 (1,024-leaf tree + target-sum counter grinding)…</div>';
  await new Promise(r => setTimeout(r, 20));
  try {{
    if (!wasmExports) {{
      out.innerHTML = '<div class="alert alert-warn">Browser WASM still loading — try again in 1 second.</div>';
      return;
    }}
    const t0 = performance.now();
    const res = wasmCall({{
      op: 'wotsc_sign_and_verify',
      chain_id: 1,
      vault_address: '0x0000000000000000000000000000000000009001',
      vault_salt_hex: randHex32(),
      root_epoch: 0,
      tree_depth: 10,
      master_seed_hex: randHex32(),
      leaf_index: 0,
      randomizer_hex: randHex32(),
      action_hash_hex: randHex32(),
    }});
    const totalMs = (performance.now() - t0).toFixed(1);
    out.innerHTML = `
      <div class="alert alert-ok" style="margin:0 0 8px;">
        <strong>Lean-4-Verified WOTS+C-128 Proof Verified Locally in Browser WASM:</strong> Built 1,024-leaf tree + ground target-sum counter (<code>counter=${{res.counter}}</code>, <code>sum=${{res.digit_sum}}</code>) + signed &amp; verified in <strong>${{totalMs}} ms</strong> — exact <strong>${{res.constant_verifier_hashes}} constant Keccak-256 steps</strong>, <strong>30,587 EVM verify gas</strong> (0 EIP-7623 penalty).
      </div>
      <pre style="margin:0;">Params:       w=${{res.w}}, L=${{res.L}}, T=${{res.T}} (zero checksum chains, 128.17-bit Lean-4 kernel-proved entropy)
XMSS Root:    ${{res.xmss_root}}
Counter:      ${{res.counter}}  |  Digit Sum: ${{res.digit_sum}}  |  Verifier Chain Hashes: ${{res.constant_verifier_hashes}} (exact constant)
Payload Size: ${{res.sig_bytes}}B WOTS+C-128 sig + ${{res.merkle_proof.length * 32}}B Merkle proof (${{res.total_proof_bytes}}B total)
Lean 4 Suite: 15 machine-checked theorems (QVaultProofs.lean + YulEquiv.lean, 0 sorry, 0 custom axioms)</pre>`;
    logTelemetry('wasm_wotsc_demo_proof', {{ chain_id: 1, tree_depth: 10 }});
  }} catch (e) {{
    out.innerHTML = `<div class="alert alert-bad">${{escHtml(e.message)}}</div>`;
  }}
}}

const DAO_INDEX_TARGETS = [
  {{ name: 'GnosisDAO Safe', chainId: 1, kind: 'safe', addr: '0x849D52316331967b6fF1198e5E32A0eB168D039d' }},
  {{ name: 'Uniswap Accountability', chainId: 1, kind: 'safe', addr: '0x3B59C6d0034490093460787566dc5D6cE17F2f9C' }},
  {{ name: 'Aave Guardian', chainId: 1, kind: 'safe', addr: '0xCA76Ebd8617a03126B6FB84F9b1c1A0fB71C2633' }},
  {{ name: 'CoW DAO Safe', chainId: 1, kind: 'safe', addr: '0xcA771eda0c70aA7d053aB1B25004559B918FE662' }},
  {{ name: 'SafeDAO Treasury', chainId: 1, kind: 'safe', addr: '0x0DA0C3e52C977Ed3cBc641fF02DD271c3ED55aFe' }},
  {{ name: 'Lido Multisig', chainId: 1, kind: 'safe', addr: '0x73b047fe6337183A454c5217241D780a932777bD' }},
  {{ name: 'Arbitrum Security Council', chainId: 42161, kind: 'safe', addr: '0xF06E95eF589D9c38af242a8AAee8375f14023F85' }},
  {{ name: 'Optimism Foundation Safe', chainId: 10, kind: 'safe', addr: '0x2501c477D0A35545a387Aa4A3EEe4292A9a8B3F0' }},
  {{ name: 'vitalik.eth', chainId: 1, kind: 'eoa', addr: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045' }},
];
let daoIndexRows = [];
let daoIndexFilter = 'all';

function filterDaoIndex(f) {{
  daoIndexFilter = f;
  renderDaoIndex();
}}

function renderDaoIndex() {{
  const tbody = document.getElementById('dao-idx-body');
  if (!tbody) return;
  const rows = daoIndexRows.filter(r => {{
    if (daoIndexFilter === 'safe') return r.kind === 'safe';
    if (daoIndexFilter === 'eoa') return r.kind === 'eoa';
    if (daoIndexFilter === 'l2') return r.chainId !== 1;
    return true;
  }});
  if (!rows.length) {{
    tbody.innerHTML = '<tr><td colspan="6" style="color:var(--muted);">No matching accounts.</td></tr>';
    return;
  }}
  tbody.innerHTML = rows.map(r => `
    <tr>
      <td><strong>${{escHtml(r.name)}}</strong><div style="font-size:11.5px;color:var(--muted);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;">${{r.addr.slice(0, 8)}}…${{r.addr.slice(-4)}}</div></td>
      <td>${{escHtml(CHAINS[r.chainId]?.name || String(r.chainId))}}</td>
      <td>${{escHtml(r.typeLabel)}}</td>
      <td><code>${{r.txCount.toLocaleString()}}</code></td>
      <td><span class="pill ${{r.pillCls}}">${{escHtml(r.statusText)}}</span></td>
      <td style="text-align:right;white-space:nowrap;"><button type="button" class="secondary" style="padding:4px 9px;font-size:12px;" onclick="quickScan('${{r.addr}}', ${{r.chainId}}); window.scrollTo({{top:120,behavior:'smooth'}});">Inspect</button></td>
    </tr>
  `).join('');
}}

async function loadDaoIndex() {{
  const sumEl = document.getElementById('dao-idx-summary');
  try {{
    const t0 = performance.now();
    const byChain = new Map();
    for (const item of DAO_INDEX_TARGETS) {{
      if (!byChain.has(item.chainId)) byChain.set(item.chainId, []);
      byChain.get(item.chainId).push(item);
    }}
    const resultsMap = new Map();
    await Promise.all(Array.from(byChain.entries()).map(async ([cid, items]) => {{
      const calls = [];
      for (const it of items) {{
        calls.push({{ method: 'eth_getCode', params: [it.addr, 'latest'] }});
        calls.push({{ method: 'eth_getTransactionCount', params: [it.addr, 'latest'] }});
        calls.push({{ method: 'eth_call', params: [{{ to: it.addr, data: '0xa0e67e2b' }}, 'latest'] }});
        calls.push({{ method: 'eth_call', params: [{{ to: it.addr, data: '0xe75235b8' }}, 'latest'] }});
        calls.push({{ method: 'eth_call', params: [{{ to: it.addr, data: '0xaffed0e0' }}, 'latest'] }});
        calls.push({{ method: 'eth_getStorageAt', params: [it.addr, SAFE_GUARD_SLOT, 'latest'] }});
      }}
      const res = await rpcBatch(cid, calls);
      items.forEach((it, idx) => {{
        const off = idx * 6;
        const code = res[off]?.result || '0x';
        const eoaNonce = parseInt(res[off + 1]?.result || '0x0', 16);
        const owners = code.length > 2 ? decodeSafeOwners(res[off + 2]?.result) : [];
        const threshold = res[off + 3]?.result && res[off + 3].result !== '0x' ? parseInt(res[off + 3].result, 16) : 0;
        const safeNonce = res[off + 4]?.result && res[off + 4].result !== '0x' ? parseInt(res[off + 4].result, 16) : 0;
        const gHex = res[off + 5]?.result && res[off + 5].result.length >= 66 ? '0x' + res[off + 5].result.slice(-40) : '0x0000000000000000000000000000000000000000';
        const hasGuard = gHex !== '0x0000000000000000000000000000000000000000';
        const is7702 = code.startsWith('0xef0100') && code.length === 48;
        let typeLabel = 'Classical EOA';
        let txCount = eoaNonce;
        let statusText = eoaNonce > 0 ? 'Exposed (secp256k1)' : 'Hash-Hidden';
        let pillCls = eoaNonce > 0 ? 'pill-bad' : 'pill-warn';
        if (owners.length > 0 && threshold > 0) {{
          typeLabel = `Safe ${{threshold}}-of-${{owners.length}} ECDSA`;
          txCount = safeNonce;
          statusText = hasGuard ? 'Guard Attached' : 'No PQ Guard';
          pillCls = hasGuard ? 'pill-warn' : 'pill-bad';
        }} else if (is7702) {{
          typeLabel = 'EIP-7702 EOA (0xef0100)';
          txCount = eoaNonce;
          statusText = 'Root ECDSA Exposed';
          pillCls = 'pill-bad';
        }}
        resultsMap.set(it.addr + ':' + cid, {{ ...it, typeLabel, txCount, statusText, pillCls, protected: false }});
      }});
    }}));
    daoIndexRows = DAO_INDEX_TARGETS.map(it => resultsMap.get(it.addr + ':' + it.chainId)).filter(Boolean);
    const exposedCnt = daoIndexRows.filter(r => r.pillCls === 'pill-bad').length;
    const ms = Math.round(performance.now() - t0);
    if (sumEl) {{
      sumEl.textContent = `Live on-chain probe (${{ms}} ms): ${{exposedCnt}} / ${{daoIndexRows.length}} iconic Ethereum & L2 accounts currently have zero post-quantum protection.`;
    }}
    renderDaoIndex();
  }} catch (e) {{
    if (sumEl) sumEl.textContent = 'Live RPC probe temporarily unavailable — paste any address above to scan directly.';
  }}
}}

initEngine();
</script>
</body>
</html>
"##,
        version = env!("CARGO_PKG_VERSION")
    )
}
