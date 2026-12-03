use crate::web::ServeConfig;

#[derive(Debug, Clone)]
pub enum Command {
    Init {
        name: String,
        keystore_path: String,
        passphrase: String,
        chain_id: u64,
        depth: u8,
    },
    Sign {
        keystore_path: String,
        passphrase: String,
        asset: String,
        to: String,
        amount: String,
        commit_salt: Option<String>,
        deadline: u64,
    },
    Bench {
        depth: u8,
    },
    Serve(ServeConfig),
    Help,
    Version,
}

pub fn parse_args(args: &[String]) -> Result<Command, String> {
    if args.is_empty() {
        return Ok(Command::Help);
    }
    match args[0].as_str() {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "-V" | "--version" | "version" => Ok(Command::Version),
        "init" => parse_init(&args[1..]),
        "sign" => parse_sign(&args[1..]),
        "bench" => parse_bench(&args[1..]),
        "serve" => parse_serve(&args[1..]),
        other => Err(format!(
            "Unknown subcommand `{other}`. Run `qvault --help` for usage."
        )),
    }
}

fn parse_init(args: &[String]) -> Result<Command, String> {
    let mut name = "Primary QVault".to_string();
    let mut keystore_path = "qvault-keystore.json".to_string();
    let mut passphrase = String::new();
    let mut chain_id = 1u64;
    let mut depth = 10u8;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--name" => name = next_val(args, &mut i, "--name")?,
            "-o" | "--out" => keystore_path = next_val(args, &mut i, "--out")?,
            "--passphrase" => passphrase = next_val(args, &mut i, "--passphrase")?,
            "--chain-id" => {
                chain_id = next_val(args, &mut i, "--chain-id")?
                    .parse()
                    .map_err(|_| "--chain-id must be an integer".to_string())?;
            }
            "--depth" => {
                depth = next_val(args, &mut i, "--depth")?
                    .parse()
                    .map_err(|_| "--depth must be 2..=16".to_string())?;
            }
            other => return Err(format!("Unknown option `{other}` for `init`")),
        }
        i += 1;
    }
    if passphrase.len() < 8 {
        return Err("Provide `--passphrase <min 8 chars>` to encrypt the keystore".to_string());
    }
    Ok(Command::Init {
        name,
        keystore_path,
        passphrase,
        chain_id,
        depth,
    })
}

fn parse_sign(args: &[String]) -> Result<Command, String> {
    let mut keystore_path = "qvault-keystore.json".to_string();
    let mut passphrase = String::new();
    let mut asset = "ETH".to_string();
    let mut to = String::new();
    let mut amount = String::new();
    let mut commit_salt = None;
    let mut deadline = 0u64;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-k" | "--keystore" => keystore_path = next_val(args, &mut i, "--keystore")?,
            "--passphrase" => passphrase = next_val(args, &mut i, "--passphrase")?,
            "--asset" => asset = next_val(args, &mut i, "--asset")?,
            "--to" => to = next_val(args, &mut i, "--to")?,
            "--amount" => amount = next_val(args, &mut i, "--amount")?,
            "--commit-salt" => commit_salt = Some(next_val(args, &mut i, "--commit-salt")?),
            "--deadline" => {
                deadline = next_val(args, &mut i, "--deadline")?
                    .parse()
                    .map_err(|_| "--deadline must be a unix timestamp".to_string())?;
            }
            other => return Err(format!("Unknown option `{other}` for `sign`")),
        }
        i += 1;
    }
    if to.is_empty() || amount.is_empty() || passphrase.is_empty() {
        return Err("Required: --keystore, --passphrase, --to <0x...>, --amount <decimal>".to_string());
    }
    Ok(Command::Sign {
        keystore_path,
        passphrase,
        asset,
        to,
        amount,
        commit_salt,
        deadline,
    })
}

fn parse_bench(args: &[String]) -> Result<Command, String> {
    let mut depth = 10u8;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--depth" {
            depth = next_val(args, &mut i, "--depth")?
                .parse()
                .map_err(|_| "--depth must be 2..=14".to_string())?;
        }
        i += 1;
    }
    Ok(Command::Bench { depth })
}

fn parse_serve(args: &[String]) -> Result<Command, String> {
    let mut cfg = ServeConfig::default();
    if let Ok(port_env) = std::env::var("PORT") {
        if let Ok(p) = port_env.parse::<u16>() {
            cfg.port = p;
            cfg.host = "0.0.0.0".to_string();
        }
    }
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--host" => cfg.host = next_val(args, &mut i, "--host")?,
            "-p" | "--port" => {
                cfg.port = next_val(args, &mut i, "--port")?
                    .parse()
                    .map_err(|_| "--port must be 1..65535".to_string())?;
            }
            other => return Err(format!("Unknown option `{other}` for `serve`")),
        }
        i += 1;
    }
    Ok(Command::Serve(cfg))
}

fn next_val(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    if *i + 1 >= args.len() {
        return Err(format!("Missing value after `{flag}`"));
    }
    *i += 1;
    Ok(args[*i].clone())
}

pub fn help_text() -> String {
    format!(
        r#"qvault v{} — Zero-Curve, Zero-Lattice Post-Quantum Crypto Vault (WOTS+-128 + XMSS)

USAGE:
  qvault init --passphrase <PASS> [--name NAME] [--chain-id 1] [--depth 10] [-o qvault.json]
  qvault sign -k <KEYSTORE> --passphrase <PASS> --to <0xADDR> --amount <VAL> [--asset ETH|USDC] [--commit-salt <0x32B>]
  qvault bench [--depth 10]
  qvault serve [--host 127.0.0.1] [--port 8090]
"#,
        env!("CARGO_PKG_VERSION")
    )
}
