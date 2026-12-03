use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

use crate::keccak::to_hex;
use crate::vault::{LiveVaultSession, parse_decimal_units};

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
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            vaults: Mutex::new(HashMap::new()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub status_text: &'static str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn ok_html(html: String) -> Self {
        Self {
            status: 200,
            status_text: "OK",
            content_type: "text/html; charset=utf-8",
            body: html.into_bytes(),
        }
    }

    pub fn ok_json(val: &Value) -> Self {
        Self {
            status: 200,
            status_text: "OK",
            content_type: "application/json; charset=utf-8",
            body: serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }

    pub fn err_json(status: u16, status_text: &'static str, msg: &str) -> Self {
        Self {
            status,
            status_text,
            content_type: "application/json; charset=utf-8",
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
        "qvault v{} web UI listening on http://{bind_addr}",
        env!("CARGO_PKG_VERSION")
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
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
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

    let resp = route_request(method, target, &body, state);
    write_response(&mut stream, &resp)
}

fn write_response(stream: &mut TcpStream, resp: &HttpResponse) -> Result<(), String> {
    let hdr = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        resp.status,
        resp.status_text,
        resp.content_type,
        resp.body.len()
    );
    stream.write_all(hdr.as_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(&resp.body).map_err(|e| e.to_string())?;
    let _ = stream.flush();
    Ok(())
}

/// Pure HTTP router (unit-testable without sockets).
pub fn route_request(method: &str, target: &str, body: &[u8], state: &AppState) -> HttpResponse {
    let (path, _query) = target.split_once('?').unwrap_or((target, ""));
    match (method, path) {
        ("GET", "/") => HttpResponse::ok_html(render_web_ui()),
        ("HEAD", "/") => HttpResponse {
            status: 200,
            status_text: "OK",
            content_type: "text/html; charset=utf-8",
            body: Vec::new(),
        },
        ("GET", "/health") => HttpResponse::ok_json(&json!({
            "status": "ok",
            "tool": "qvault",
            "version": env!("CARGO_PKG_VERSION")
        })),
        ("HEAD", "/health") => HttpResponse {
            status: 200,
            status_text: "OK",
            content_type: "application/json; charset=utf-8",
            body: Vec::new(),
        },
        ("POST", "/api/vault/create") => api_create_vault(body, state),
        ("POST", "/api/vault/commit") => api_commit(body, state),
        ("POST", "/api/vault/execute") => api_execute(body, state),
        ("POST", "/api/vault/rotate") => api_rotate(body, state),
        ("POST", "/api/vault/freeze") => api_freeze(body, state),
        ("POST", "/api/vault/recover") => api_recover(body, state),
        ("POST", "/api/vault/export") => api_export_keystore(body, state),
        _ => HttpResponse::err_json(404, "Not Found", "Endpoint not found"),
    }
}

fn api_create_vault(body: &[u8], state: &AppState) -> HttpResponse {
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
        10_000_000_000_000_000_000, // 10.0000 ETH demo balance
        25_000_000_000,             // 25,000.00 USDC demo balance
    ) {
        Ok(s) => s,
        Err(e) => return HttpResponse::err_json(400, "Bad Request", &e),
    };

    let snap = session.snapshot();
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
    let amount = req.get("amount").and_then(|v| v.as_str()).unwrap_or("0");

    let mut map = state.vaults.lock().unwrap();
    let Some(v) = map.get_mut(id) else {
        return HttpResponse::err_json(404, "Not Found", "Vault session expired or not found — create a vault first");
    };
    match v.commit_transfer(asset, to, amount, 0) {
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
    let amount = req.get("amount").and_then(|v| v.as_str()).unwrap_or("0");
    let salt = req.get("commit_salt").and_then(|v| v.as_str());

    let mut map = state.vaults.lock().unwrap();
    let Some(v) = map.get_mut(id) else {
        return HttpResponse::err_json(404, "Not Found", "Vault session not found");
    };
    match v.execute_transfer(asset, to, amount, 0, salt) {
        Ok((sig, calldata, activity)) => HttpResponse::ok_json(&json!({
            "leaf_index": sig.leaf_index,
            "sig_bytes": sig.total_bytes(),
            "randomizer": to_hex(&sig.randomizer),
            "calldata": to_hex(&calldata),
            "activity": activity,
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
    let mut map = state.vaults.lock().unwrap();
    let Some(v) = map.get_mut(id) else {
        return HttpResponse::err_json(404, "Not Found", "Vault session not found");
    };
    let depth = v.tree.depth;
    match v.rotate_root(depth) {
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

/// Clean, minimal, non-AI Swiss-editorial Web Vault UI matching PQC Radar's calm design language.
pub fn render_web_ui() -> String {
    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>QVault — Zero-Curve, Zero-Lattice Post-Quantum Crypto Vault</title>
<meta name="description" content="Protect ETH and ERC-20 assets with pure hash-based WOTS+-128 + XMSS smart vaults (55,235 verify gas — 65x cheaper than Solidity Falcon-512, zero secp256k1, zero lattice assumptions, anti-frontrun commit-reveal)." />
<meta property="og:title" content="QVault — Post-Quantum Smart Vault for Existing Crypto" />
<meta property="og:description" content="Zero elliptic curves. Zero lattice assumptions. Pure Keccak-256 WOTS+-128 + XMSS vault verified on Ethereum Cancun & Prague EVM at 55,235 verify gas (~122k total tx)." />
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
  .wrap {{ max-width: 960px; margin: 0 auto; padding: 36px 20px 80px; }}
  nav {{
    display: flex; justify-content: space-between; align-items: center;
    padding-bottom: 18px; border-bottom: 1px solid var(--border); margin-bottom: 32px;
  }}
  .brand {{ font-size: 16px; font-weight: 600; letter-spacing: -0.02em; }}
  .brand span {{ color: var(--muted); font-weight: 400; font-size: 13px; margin-left: 6px; }}
  .nav-links {{ display: flex; gap: 14px; align-items: center; font-size: 13px; }}
  .nav-links a {{ color: var(--muted); text-decoration: none; }}
  .nav-links a:hover {{ color: var(--ink); }}
  .star-btn {{
    display: inline-flex; align-items: center; gap: 6px;
    background: var(--surface); color: var(--ink) !important;
    border: 1px solid var(--border); border-radius: 6px;
    padding: 5px 10px; font-size: 12px; font-weight: 500;
  }}
  .star-btn:hover {{ background: var(--subtle); }}
  h1 {{ margin: 0; font-size: 28px; font-weight: 600; letter-spacing: -0.03em; line-height: 1.25; }}
  .lead {{ margin: 8px 0 24px; color: var(--muted); font-size: 15px; max-width: 680px; }}
  .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 20px; margin-bottom: 16px; }}
  .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }}
  .grid-4 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; }}
  @media (max-width: 740px) {{ .grid-2 {{ grid-template-columns: 1fr; }} }}
  .metric {{ background: var(--subtle); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; }}
  .metric .l {{ font-size: 12px; color: var(--muted); }}
  .metric .v {{ font-size: 20px; font-weight: 600; margin-top: 2px; letter-spacing: -0.02em; }}
  .metric .s {{ font-size: 11px; color: var(--muted); margin-top: 2px; }}
  .row {{ display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }}
  label.fld {{ display: block; font-size: 12px; color: var(--muted); margin-bottom: 4px; font-weight: 500; }}
  input, select {{
    width: 100%; background: var(--surface); color: var(--ink);
    border: 1px solid var(--border); padding: 9px 11px; border-radius: 7px; font-size: 13px;
  }}
  button.primary {{
    background: var(--ink); color: #fff; border: 1px solid var(--ink);
    padding: 9px 16px; border-radius: 7px; font-size: 13px; font-weight: 500; cursor: pointer;
  }}
  button.primary:hover {{ opacity: 0.9; }}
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
    border-radius: 6px; overflow-x: auto; font-size: 11px; max-height: 140px;
  }}
  .bar {{ height: 7px; background: var(--subtle); border-radius: 999px; overflow: hidden; margin-top: 6px; }}
  .bar-fill {{ height: 100%; background: var(--ink); }}
  .notice {{ padding: 11px 14px; border-radius: 7px; font-size: 13px; margin-bottom: 14px; border: 1px solid var(--border); }}
  .notice.ok {{ background: var(--ok-bg); border-color: #bbf7d0; color: var(--ok); }}
  .notice.warn {{ background: var(--warn-bg); border-color: #fde68a; color: var(--warn); }}
  .notice.bad {{ background: var(--bad-bg); border-color: #fecaca; color: var(--bad); }}
  .kv {{ display: grid; grid-template-columns: 150px 1fr; gap: 10px; padding: 8px 0; border-bottom: 1px solid var(--border); font-size: 13px; }}
  .kv:last-child {{ border-bottom: none; }}
  .kv .k {{ color: var(--muted); }}
  h2 {{ font-size: 15px; font-weight: 600; margin: 0 0 12px; letter-spacing: -0.01em; }}
  footer {{
    margin-top: 48px; padding-top: 16px; border-top: 1px solid var(--border);
    display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px;
    font-size: 12px; color: var(--muted);
  }}
  footer a {{ color: var(--ink); text-decoration: none; }}
</style>
</head>
<body>
<div class="wrap">
  <nav>
    <div class="brand">QVault <span>v{version}</span></div>
    <div class="nav-links">
      <a href="https://pqradar.reziiix.com" target="_blank" rel="noopener">PQC Radar</a>
      <a href="https://github.com/regitxx/qvault/blob/main/COMMERCIAL-LICENSE.md" target="_blank" rel="noopener">Enterprise</a>
      <a class="star-btn" href="https://github.com/regitxx/qvault" target="_blank" rel="noopener">Star on GitHub</a>
    </div>
  </nav>

  <h1>A quantum-safe vault for your existing ETH &amp; USDC.</h1>
  <p class="lead">Zero elliptic curves. Zero lattice assumptions. Pure hash-based <code>WOTS+-128 + XMSS</code> verification running natively on Ethereum, Base, and Arbitrum at <strong>55,235 verify gas</strong> (65&times; cheaper than Solidity Falcon-512; 122k full Commit-Reveal tx), with 2-phase anti-frontrunning.</p>

  <div id="setup-card" class="card">
    <h2>Create a Post-Quantum Vault</h2>
    <div class="grid-4" style="margin-bottom:14px;">
      <div>
        <label class="fld">Vault Name</label>
        <input id="v-name" type="text" value="Treasury Vault" />
      </div>
      <div>
        <label class="fld">Network</label>
        <select id="v-chain">
          <option value="1">Ethereum Mainnet (1)</option>
          <option value="8453">Base (8453)</option>
          <option value="42161">Arbitrum One (42161)</option>
          <option value="10">Optimism (10)</option>
        </select>
      </div>
      <div>
        <label class="fld">XMSS Leaf Capacity</label>
        <select id="v-depth">
          <option value="8">256 one-time signatures (~8ms)</option>
          <option value="10" selected>1,024 one-time signatures (~25ms)</option>
          <option value="12">4,096 one-time signatures (~95ms)</option>
        </select>
      </div>
      <div>
        <label class="fld">Commit-Reveal Threshold (ETH)</label>
        <input id="v-thresh" type="text" value="0.5" />
      </div>
    </div>
    <button id="create-btn" class="primary" onclick="createVault()">Generate XMSS Merkle Vault</button>
    <span style="margin-left:12px;font-size:12px;color:var(--muted);">Generates real Keccak-256 WOTS+-128 spending &amp; cold-recovery trees in Rust.</span>
  </div>

  <div id="workspace" style="display:none;">
    <div id="status-msg"></div>

    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:14px;">
        <div>
          <strong id="w-name" style="font-size:16px;"></strong>
          <span id="w-state-pill" class="pill pill-ok" style="margin-left:8px;">Active</span>
        </div>
        <div class="row">
          <span class="pill pill-ok">Zero secp256k1</span>
          <span class="pill pill-ok">Zero Lattices</span>
          <span class="pill pill-ok">55,235 Verify Gas (65&times; vs Falcon)</span>
        </div>
      </div>

      <div class="grid-4" style="margin-bottom:14px;">
        <div class="metric"><div class="l">ETH Balance</div><div class="v" id="w-eth"></div><div class="s">Simulated vault balance</div></div>
        <div class="metric"><div class="l">USDC Balance</div><div class="v" id="w-usdc"></div><div class="s">ERC-20 protected</div></div>
        <div class="metric">
          <div class="l">One-Time Leaves Left</div>
          <div class="v" id="w-leaves"></div>
          <div class="bar"><div id="w-bar" class="bar-fill" style="width:100%"></div></div>
        </div>
        <div class="metric"><div class="l">Root Epoch / Block</div><div class="v" id="w-epoch"></div><div class="s" id="w-gentime"></div></div>
      </div>

      <div class="kv"><div class="k">CREATE2 Address</div><div><code id="w-addr"></code></div></div>
      <div class="kv"><div class="k">On-Chain XMSS Root</div><div><code id="w-root"></code> <span style="color:var(--muted);font-size:12px;">(only hash stored on-chain; zero pubkey exposed)</span></div></div>
      <div class="kv"><div class="k">Cold Recovery Root</div><div><code id="w-rec-root"></code></div></div>
      <div class="kv"><div class="k">Emergency Freeze Hash</div><div><code id="w-freeze-hash"></code></div></div>
    </div>

    <div class="grid-2">
      <div class="card">
        <h2>Protected Transfer (Anti-Frontrun Commit-Reveal)</h2>
        <div style="display:grid;gap:10px;">
          <div class="grid-2">
            <div>
              <label class="fld">Asset</label>
              <select id="tx-asset"><option value="ETH">ETH</option><option value="USDC">USDC</option></select>
            </div>
            <div>
              <label class="fld">Amount</label>
              <input id="tx-amount" type="text" value="1.25" />
            </div>
          </div>
          <div>
            <label class="fld">Recipient Address</label>
            <input id="tx-to" type="text" value="0x000000000000000000000000000000000000dEaD" />
          </div>
          <div class="row" style="margin-top:4px;">
            <button class="secondary" onclick="commitTx()">1. Commit Intent (Block N)</button>
            <button class="primary" onclick="executeTx()">2. Sign WOTS+-128 &amp; Execute</button>
          </div>
          <div id="commit-box" style="display:none;font-size:12px;color:var(--ok);background:var(--ok-bg);border:1px solid #bbf7d0;padding:8px 10px;border-radius:6px;">
            Commitment locked! Salt: <code id="commit-salt-view"></code>
          </div>
          <div id="calldata-box" style="display:none;">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <span style="font-size:12px;color:var(--muted);font-weight:500;">Verified On-Chain Calldata (<span id="sig-meta"></span>)</span>
              <button class="secondary" style="padding:3px 8px;font-size:11px;" onclick="navigator.clipboard.writeText(document.getElementById('calldata-pre').textContent)">Copy Hex</button>
            </div>
            <pre id="calldata-pre"></pre>
          </div>
        </div>
      </div>

      <div class="card">
        <h2>Vault Lifecycle &amp; Emergency Controls</h2>
        <p style="font-size:13px;color:var(--muted);margin-top:0;">Rotate to a fresh XMSS tree before running out of leaves, trigger a 47.8k-gas hash-locked emergency freeze, or export an AES-256-GCM encrypted backup.</p>
        <div class="row" style="margin-bottom:14px;">
          <button class="secondary" onclick="rotateRoot()">Rotate XMSS Root</button>
          <button class="danger" onclick="freezeVault()">Emergency Freeze</button>
          <button class="secondary" onclick="recoverVault()">Cold XMSS Recovery</button>
        </div>
        <div style="border-top:1px solid var(--border);padding-top:14px;">
          <label class="fld">Export AES-256-GCM Encrypted Keystore (min 8 chars)</label>
          <div class="row">
            <input id="ks-pass" type="password" placeholder="Enter backup passphrase..." style="flex:1;" />
            <button class="secondary" onclick="exportKeystore()">Download Backup</button>
          </div>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>Cryptographic Activity Log</h2>
      <div id="history-list" style="font-size:13px;color:var(--muted);">No transactions yet.</div>
    </div>
  </div>

  <footer>
    <span>QVault &middot; Open Source under AGPL-3.0 &middot; Pure Keccak-256 Hash-Based Security</span>
    <span>Enterprise custody licensing: <a href="mailto:admin@reziiix.com">admin@reziiix.com</a></span>
  </footer>
</div>

<script>
let vaultId = null;
let activeCommitSalt = null;

function esc(s) {{
  return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}}

function flash(msg, tone) {{
  document.getElementById('status-msg').innerHTML = `<div class="notice ${{tone}}">${{esc(msg)}}</div>`;
}}

function renderVault(v) {{
  vaultId = v.id;
  document.getElementById('workspace').style.display = 'block';
  document.getElementById('w-name').textContent = v.name;
  const pill = document.getElementById('w-state-pill');
  pill.textContent = v.frozen ? 'FROZEN' : 'Active';
  pill.className = 'pill ' + (v.frozen ? 'pill-bad' : 'pill-ok');

  document.getElementById('w-eth').textContent = v.eth_balance + ' ETH';
  document.getElementById('w-usdc').textContent = '$' + v.usdc_balance;
  document.getElementById('w-leaves').textContent = `${{v.remaining_leaves}} / ${{v.total_leaves}}`;
  document.getElementById('w-bar').style.width = `${{Math.round(v.remaining_leaves / v.total_leaves * 100)}}%`;
  document.getElementById('w-epoch').textContent = `Epoch #${{v.root_epoch}}`;
  document.getElementById('w-gentime').textContent = `Block #${{v.current_block}} · tree built in ${{v.tree_gen_ms}}ms`;
  document.getElementById('w-addr').textContent = v.vault_address;
  document.getElementById('w-root').textContent = v.xmss_root;
  document.getElementById('w-rec-root').textContent = v.recovery_root;
  document.getElementById('w-freeze-hash').textContent = v.freeze_commitment;

  const h = v.history || [];
  document.getElementById('history-list').innerHTML = h.length ? h.map(item => `
    <div style="padding:9px 0;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;">
      <div><strong style="color:var(--ink)">${{esc(item.summary)}}</strong><div style="font-size:11px;">Block #${{item.block_number}} ${{item.sig_bytes !== null ? '· ' + item.sig_bytes + ' B sig' : ''}} ${{item.sign_ms !== null ? '· sign ' + item.sign_ms + 'ms / verify ' + item.verify_ms + 'ms' : ''}}</div></div>
      <div><code>~${{(item.estimated_evm_gas || 0).toLocaleString()}} gas</code></div>
    </div>
  `).join('') : 'No transactions yet.';
}}

async function postJson(url, payload) {{
  const res = await fetch(url, {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json' }},
    body: JSON.stringify(payload)
  }});
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || 'Request failed');
  return data;
}}

async function createVault() {{
  const btn = document.getElementById('create-btn');
  btn.disabled = true;
  try {{
    const data = await postJson('/api/vault/create', {{
      name: document.getElementById('v-name').value,
      chain_id: Number(document.getElementById('v-chain').value),
      tree_depth: Number(document.getElementById('v-depth').value),
      commit_threshold_eth: document.getElementById('v-thresh').value
    }});
    activeCommitSalt = null;
    document.getElementById('commit-box').style.display = 'none';
    document.getElementById('calldata-box').style.display = 'none';
    renderVault(data);
    flash(`Generated ${{data.total_leaves}}-leaf XMSS vault in ${{data.tree_gen_ms}} ms. Zero elliptic curves, zero lattices.`, 'ok');
  }} catch (e) {{
    flash(e.message, 'bad');
  }} finally {{
    btn.disabled = false;
  }}
}}

async function commitTx() {{
  try {{
    const data = await postJson('/api/vault/commit', {{
      vault_id: vaultId,
      asset: document.getElementById('tx-asset').value,
      to: document.getElementById('tx-to').value,
      amount: document.getElementById('tx-amount').value
    }});
    activeCommitSalt = data.commit_salt;
    document.getElementById('commit-salt-view').textContent = activeCommitSalt;
    document.getElementById('commit-box').style.display = 'block';
    document.getElementById('calldata-box').style.display = 'block';
    document.getElementById('sig-meta').textContent = 'Phase 1 commitIntent — 0 sig bytes exposed';
    document.getElementById('calldata-pre').textContent = data.calldata;
    renderVault(data.vault);
    flash('Phase 1 commitment mined. You can now safely reveal your WOTS+-128 signature in Step 2.', 'ok');
  }} catch (e) {{
    flash(e.message, 'bad');
  }}
}}

async function executeTx() {{
  try {{
    const data = await postJson('/api/vault/execute', {{
      vault_id: vaultId,
      asset: document.getElementById('tx-asset').value,
      to: document.getElementById('tx-to').value,
      amount: document.getElementById('tx-amount').value,
      commit_salt: activeCommitSalt
    }});
    activeCommitSalt = null;
    document.getElementById('commit-box').style.display = 'none';
    document.getElementById('calldata-box').style.display = 'block';
    document.getElementById('sig-meta').textContent = `Leaf #${{data.leaf_index}} burned · ${{data.sig_bytes}} bytes · ~${{data.activity.estimated_evm_gas.toLocaleString()}} EVM gas`;
    document.getElementById('calldata-pre').textContent = data.calldata;
    renderVault(data.vault);
    flash(`Verified WOTS+-128 + XMSS proof (${{data.sig_bytes}} B) and burned leaf #${{data.leaf_index}}.`, 'ok');
  }} catch (e) {{
    flash(e.message, 'warn');
  }}
}}

async function rotateRoot() {{
  try {{
    const data = await postJson('/api/vault/rotate', {{ vault_id: vaultId }});
    renderVault(data.vault);
    flash('Rotated to a brand-new XMSS Merkle root — leaf budget reset with the same vault address.', 'ok');
  }} catch (e) {{ flash(e.message, 'bad'); }}
}}

async function freezeVault() {{
  try {{
    const data = await postJson('/api/vault/freeze', {{ vault_id: vaultId }});
    renderVault(data.vault);
    flash('Emergency Quantum Freeze active — all outgoing transfers are blocked.', 'bad');
  }} catch (e) {{ flash(e.message, 'bad'); }}
}}

async function recoverVault() {{
  try {{
    const data = await postJson('/api/vault/recover', {{ vault_id: vaultId }});
    renderVault(data.vault);
    flash('Cold-storage XMSS recovery completed — vault unfrozen with fresh spending keys.', 'ok');
  }} catch (e) {{ flash(e.message, 'bad'); }}
}}

async function exportKeystore() {{
  try {{
    const pass = document.getElementById('ks-pass').value;
    const ks = await postJson('/api/vault/export', {{ vault_id: vaultId, passphrase: pass }});
    const blob = new Blob([JSON.stringify(ks, null, 2)], {{ type: 'application/json' }});
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `qvault-${{vaultId}}-encrypted.json`;
    a.click();
    flash('Downloaded AES-256-GCM encrypted vault backup (PBKDF2-HMAC-SHA256, 200k iterations).', 'ok');
  }} catch (e) {{ flash(e.message, 'bad'); }}
}}
</script>
</body>
</html>
"##,
        version = env!("CARGO_PKG_VERSION")
    )
}
