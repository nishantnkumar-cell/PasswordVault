//! The Docker sync server's only program besides workerd (server/sync,
//! user guide chapter 16, docs/cloud-sync.md):
//!
//! 1. gets `/data` ready: admin key, own certificate authority, server
//!    certificate, workerd's configuration (`setup`);
//! 2. starts workerd, serving plain HTTP on 127.0.0.1 only;
//! 3. serves the port devices connect to with post-quantum TLS only, TLS 1.3
//!    with X25519MLKEM768 and nothing else, passing requests and live-update
//!    WebSockets to workerd (`front`).
//!
//! Run as `show` (`docker compose exec vault-sync show`) it prints the
//! address, admin key and fingerprint again. The image has no shell.

// Only the Docker image (Linux) runs it; elsewhere it is built for the
// workspace's tests and checks.
#[cfg_attr(not(unix), allow(dead_code))]
mod front;
#[cfg(unix)]
mod setup;

#[cfg(not(unix))]
fn main() {
    eprintln!("vault-sync-front runs in the Docker image (Linux) only");
    std::process::exit(2);
}

#[cfg(unix)]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let called = args
        .first()
        .and_then(|a| std::path::Path::new(a).file_name())
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_owned();
    let code = if called == "show" || args.get(1).map(String::as_str) == Some("show") {
        show()
    } else {
        match serve() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("vault-sync-front: {e}");
                1
            }
        }
    };
    std::process::exit(code);
}

#[cfg(unix)]
fn show() -> i32 {
    let data = std::env::var("DATA_DIR").unwrap_or_else(|_| "/data".into());
    match std::fs::read_to_string(std::path::Path::new(&data).join("run/show")) {
        Ok(s) => {
            print!("{s}");
            0
        }
        Err(_) => {
            eprintln!("the server has not started yet");
            1
        }
    }
}

#[cfg(unix)]
fn serve() -> Result<(), String> {
    use std::sync::Arc;

    let s = setup::Settings::from_env()?;
    let p = setup::prepare(&s)?;
    for line in p.show.lines().filter(|l| !l.contains("admin key:")) {
        println!("{line}");
    }
    println!("  admin key:    docker compose exec vault-sync show");

    let tls = vault_pqtls::server_config(p.chain, p.key).map_err(|e| format!("TLS: {e}"))?;
    let groups: Vec<_> = tls
        .crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    if groups != [rustls::NamedGroup::X25519MLKEM768] {
        return Err("post-quantum key exchange is not available in this build".into());
    }
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let workerd = std::env::var("WORKERD").unwrap_or_else(|_| "/usr/local/bin/workerd".into());
    let upstream = std::net::SocketAddr::from(([127, 0, 0, 1], s.internal_port));

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind(("0.0.0.0", s.port))
            .await
            .map_err(|e| format!("listening on port {}: {e}", s.port))?;
        let mut child = tokio::process::Command::new(&workerd)
            .arg("serve")
            .arg(&p.workerd_config)
            .env("ADMIN_KEY", &p.admin_key)
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("starting {workerd}: {e}"))?;
        println!(
            "Listening on port {} (TLS 1.3, post-quantum key exchange X25519MLKEM768 only).",
            s.port
        );
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|e| e.to_string())?;
        tokio::select! {
            r = child.wait() => Err(format!("workerd stopped: {}", r.map(|s| s.to_string()).unwrap_or_else(|e| e.to_string()))),
            r = front::serve(listener, acceptor, upstream, front::Limits::default()) => r.map_err(|e| e.to_string()),
            _ = term.recv() => { let _ = child.kill().await; Ok(()) }
            _ = tokio::signal::ctrl_c() => { let _ = child.kill().await; Ok(()) }
        }
    })
}
