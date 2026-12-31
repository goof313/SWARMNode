//! SWARMNode - the SWARMQuantum full node.

mod chain;
mod p2p;
mod rpc;
mod store;

use chain::Chain;
use p2p::P2p;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use swq_chain::{CHAIN_ID_MAINNET, CHAIN_ID_TESTNET};

fn main() {
    let mut datadir = PathBuf::from(
        std::env::var("SWQ_DATADIR").unwrap_or_else(|_| {
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
            format!("{}/.swarmquantum", home)
        }),
    );
    let mut rpc_addr = "127.0.0.1:19777".to_string();
    let mut p2p_addr = "0.0.0.0:19778".to_string();
    let mut peers: Vec<String> = Vec::new();
    let mut testnet = false;
    // The one website allowed to call the RPC from a browser (the hosted wallet).
    // "none" turns browser access off. Requests that name any other Origin are refused.
    let mut cors_origin: Option<String> = Some("https://lifecompute.ai".to_string());

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--datadir" => { i += 1; datadir = PathBuf::from(&args[i]); }
            "--rpc" => { i += 1; rpc_addr = args[i].clone(); }
            "--p2p" => { i += 1; p2p_addr = args[i].clone(); }
            "--peer" => { i += 1; peers.push(args[i].clone()); }
            "--testnet" => { testnet = true; }
            "--rpc-cors-origin" => {
                i += 1;
                cors_origin = if args[i] == "none" { None } else { Some(args[i].clone()) };
            }
            "--help" | "-h" => {
                println!("swarmnode [--datadir DIR] [--rpc ADDR] [--p2p ADDR] [--peer HOST:PORT] [--testnet] [--rpc-cors-origin ORIGIN|none]");
                return;
            }
            other => {
                eprintln!("unknown argument: {}", other);
                return;
            }
        }
        i += 1;
    }

    let chain_id = if testnet { CHAIN_ID_TESTNET } else { CHAIN_ID_MAINNET };

    println!("SWARMQuantum node  (Swarm Proof-of-Training)");
    println!("  swarm            {} nanos x {} steps, {} spins",
        swq_core::NANOS, swq_core::STEPS, swq_core::N_SPINS);
    println!("  energy gate      {}", swq_core::ENERGY_GATE);
    println!("  network          {}", if testnet { "testnet" } else { "mainnet" });
    println!("  premine          {} SQT", swq_chain::PREMINE_SQT);
    println!("  block subsidy    {} SQT, flat, no halving", swq_chain::BLOCK_SUBSIDY / swq_chain::COIN);
    if swq_chain::premine_unconfigured() {
        println!();
        println!("  !! PREMINE_ADDRESS is not set in swq-chain.");
        println!("  !! The {} SQT premine is being sent to the unspendable null", swq_chain::PREMINE_SQT);
        println!("  !! address, so it can never be spent. This is fine for testing.");
        println!("  !! Set PREMINE_ADDRESS and restart from an empty datadir before");
        println!("  !! launching a real network.");
        println!();
    } else {
        println!("  premine paid to  {}", swq_chain::premine_recipient());
    }
    println!("  datadir          {}", datadir.display());

    let _ = std::fs::create_dir_all(&datadir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&datadir, std::fs::Permissions::from_mode(0o700));
    }
    let chain = match Chain::open(&datadir, chain_id) {
        Ok(c) => Arc::new(Mutex::new(c)),
        Err(e) => {
            eprintln!("failed to open chain: {}", e);
            std::process::exit(1);
        }
    };
    {
        let c = chain.lock().unwrap_or_else(|e| e.into_inner());
        println!("  height           {}", c.height());
        println!("  tip              {}", hex::encode(c.tip().header.hash()));
    }

    let p2p = P2p::new(Arc::clone(&chain), p2p_addr, Some(PathBuf::from(&datadir)));
    p2p.start_listener();
    for p in &peers {
        p2p.remember_peer(p);
        p2p.connect(p);
    }
    // Keeps outbound connections topped up, gossips addresses, and persists
    // the address book so the node can find the network again by itself.
    p2p.start_manager();

    if let Err(e) = rpc::serve(&rpc_addr, chain, p2p, cors_origin) {
        eprintln!("rpc server failed: {}", e);
        std::process::exit(1);
    }
}
