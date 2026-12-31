//! swarmqwallet-cli - key management and transaction signing for SWARMQuantum.
//!
//! Keys are ML-DSA-44. A key file holds the raw public and secret key bytes;
//! guard it like any other wallet file.

use serde_json::json;
use std::io::Write;
use std::path::PathBuf;
use swq_chain::{Transaction, TxKind, CHAIN_ID_MAINNET, CHAIN_ID_TESTNET, COIN};
use swq_crypto::{Address, KeyPair};

fn key_path(name: &str) -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    let dir = PathBuf::from(format!("{}/.swarmquantum/wallets", home));
    let _ = std::fs::create_dir_all(&dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    dir.join(format!("{}.key", name))
}

fn save_key(name: &str, kp: &KeyPair) -> std::io::Result<PathBuf> {
    let p = key_path(name);
    let pk = kp.public_bytes();
    let sk = kp.secret_bytes();
    // Created 0600 from the start: create-then-chmod leaves the secret readable in between.
    let mut f = {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        o.open(&p).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                std::io::Error::new(e.kind(), format!("{} already exists; refusing to overwrite a key", p.display()))
            } else { e }
        })?
    };
    writeln!(f, "swq-key-v1")?;
    writeln!(f, "address {}", kp.address())?;
    writeln!(f, "public {}", hex::encode(&pk))?;
    writeln!(f, "secret {}", hex::encode(&sk))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
    }
    Ok(p)
}

fn load_key(name: &str) -> Option<KeyPair> {
    let text = std::fs::read_to_string(key_path(name)).ok()?;
    let mut pk = Vec::new();
    let mut sk = Vec::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("public ") {
            pk = hex::decode(v.trim()).ok()?;
        } else if let Some(v) = line.strip_prefix("secret ") {
            sk = hex::decode(v.trim()).ok()?;
        }
    }
    KeyPair::from_bytes(&pk, &sk)
}

fn usage() {
    println!("swarmqwallet-cli <command>");
    println!();
    println!("  new [name]                         create a key and print its address");
    println!("  address [name]                     show the address of a stored key");
    println!("  show [name]                        show key details and quantum state");
    println!("  sign <name> <to> <amount> <fee> <nonce> [--testnet]");
    println!("                                     build and sign a transfer, print raw hex");
    println!();
    println!("Keys are stored in ~/.swarmquantum/wallets/<name>.key");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        return;
    }
    match args[0].as_str() {
        "new" => {
            let name = args.get(1).cloned().unwrap_or_else(|| "default".into());
            if key_path(&name).exists() {
                eprintln!("key '{}' already exists at {}", name, key_path(&name).display());
                eprintln!("refusing to overwrite it");
                std::process::exit(1);
            }
            let kp = KeyPair::generate();
            match save_key(&name, &kp) {
                Ok(p) => {
                    println!("created key '{}'", name);
                    println!("  address  {}", kp.address());
                    println!("  file     {}", p.display());
                    println!("  scheme   ML-DSA-44 (FIPS 204)");
                    println!();
                    println!("Back this file up. Without it the funds are unrecoverable.");
                }
                Err(e) => {
                    eprintln!("could not save key: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "address" => {
            let name = args.get(1).cloned().unwrap_or_else(|| "default".into());
            match load_key(&name) {
                Some(kp) => println!("{}", kp.address()),
                None => {
                    eprintln!("no key '{}'", name);
                    std::process::exit(1);
                }
            }
        }
        "show" => {
            let name = args.get(1).cloned().unwrap_or_else(|| "default".into());
            match load_key(&name) {
                Some(kp) => {
                    println!("key '{}'", name);
                    println!("  address          {}", kp.address());
                    println!("  public key       {} bytes", kp.public_bytes().len());
                    println!("  secret key       {} bytes", kp.secret_bytes().len());
                    println!("  state dimension  {}", swq_crypto::HILBERT_DIM);
                    println!("  state entropy    {} millibits of a possible {}",
                        kp.state.entropy_millibits(),
                        (swq_crypto::HILBERT_DIM as f64).log2() as i64 * 1000);
                    println!("  state commitment {}", hex::encode(kp.state.commitment()));
                }
                None => {
                    eprintln!("no key '{}'", name);
                    std::process::exit(1);
                }
            }
        }
        "sign" => {
            if args.len() < 6 {
                usage();
                std::process::exit(1);
            }
            let name = &args[1];
            let to = match Address::parse(&args[2]) {
                Some(a) => a,
                None => {
                    eprintln!("bad destination address");
                    std::process::exit(1);
                }
            };
            let amount: u64 = args[3].parse().unwrap_or(0);
            let fee: u64 = args[4].parse().unwrap_or(0);
            let nonce: u64 = args[5].parse().unwrap_or(0);
            let testnet = args.iter().any(|a| a == "--testnet");
            let chain_id = if testnet { CHAIN_ID_TESTNET } else { CHAIN_ID_MAINNET };

            let Some(kp) = load_key(name) else {
                eprintln!("no key '{}'", name);
                std::process::exit(1);
            };
            let mut tx = Transaction {
                kind: TxKind::Transfer,
                pubkey: kp.public_bytes(),
                to,
                amount,
                fee,
                nonce,
                signature: Vec::new(),
            };
            let msg = tx.signing_message(chain_id);
            tx.signature = kp.sign(&msg);
            let raw = hex::encode(tx.encode());
            println!("{}", json!({
                "txid": hex::encode(tx.txid()),
                "from": kp.address().to_string(),
                "to": args[2],
                "amount_sqt": format!("{}.{:08}", amount / COIN, amount % COIN),
                "hex": raw,
            }));
        }
        _ => usage(),
    }
}
