//! gryonixnexusd — control-plane agent for a single gryonixNexus deployment

mod access;
mod agent_removal;
mod agent_update;
mod compose_drift;
mod api;
mod app_modules;
mod audio_outputs;
mod odio_api;
mod mcp;
mod mcp_access;
mod modules;
mod awg_kernel;
mod backup;
mod backup_leftovers;
mod backup_drive;
mod drive_watch;
mod container_backup;
mod container_backup_run;
mod container_ops;
mod container_removal;
mod container_schedule;
mod container_update;
mod containers;
mod cert_watch;
mod control;
mod discover;
mod dkim;
mod exposure;
mod docker_assets;
mod docker_networks;
mod health;
mod history;
mod install;
mod jobs;
mod language;
mod lockdown;
mod mailbox;
mod mail_migration;
mod native;
mod security;
/// Dynamic DNS — the host keeps its own A records current
mod ddns;
mod dns_records;
mod device_keys;
mod mesh;
mod metrics;
mod models;
mod mods;
mod open_api;
mod move_run;
mod move_transfer;
mod move_upstream;
mod health_watch;
mod live;
mod live_tunnel;
mod live_system;
mod notify;
mod messages;
mod notify_send;
mod panel_broker;
mod pre_restore;
mod ssh_watch;
mod storage_array;
mod storage_cache;
mod storage_task;
mod system_ctl;
mod system_settings;
mod restore;
mod serial;
mod service_names;
mod app_settings_store;
mod setup_guard;
mod shared_ca;
mod post_quantum;
mod trusted_sources;
mod state;
mod uninstall;
mod vpn_clients;
mod vpn_dns;
mod home_dns;
mod local_names;
mod vpn_dns_priority;
mod vpn_dns_relay;
mod vpn_state;
mod update;
mod widget_feed;
mod wrapper_stop;
mod service_users;
mod util;
/// The deployment's own service passwords, sealed at rest
mod vault;
mod vaultwarden_2fa;
mod wake;
mod watchdog;

/// Types generated from ../proto/gryonixnexusd/v1/gryonixnexusd.proto at build time.
pub mod pb {
    include!(concat!(env!("OUT_DIR"), "/gryonixnexusd.v1.rs"));
}

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;

const SOCKET_PATH: &str = "/run/gryonixnexusd.sock";
const STATE_DIR: &str = "/var/lib/gryonixnexus/agent";
const PAIRING_CODE_TTL_SECS: i64 = 600;

const COMMANDS: [&str; 6] = ["bridge", "version", "--version", "-V", "pair-code", "mcp"];

fn ensure_socket_free(path: &str) -> std::io::Result<()> {
    if std::os::unix::net::UnixStream::connect(path).is_ok() {
        return Err(std::io::Error::new(std::io::ErrorKind::AddrInUse, format!("another agent is serving {path}")));
    }
    Ok(())
}

fn bind_socket(path: &str) -> std::io::Result<tokio::net::UnixListener> {
    ensure_socket_free(path)?;
    let _ = std::fs::remove_file(path);
    let listener = tokio::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(listener)
}

fn main() -> anyhow::Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads())
        .enable_all()
        .build()?
        .block_on(run())
}

/// Two workers are plenty for a control plane
fn worker_threads() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get()).clamp(1, 2)
}

async fn run() -> anyhow::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("mcp") {
        tracing_subscriber::fmt().with_writer(std::io::stderr).init();
    } else {
        tracing_subscriber::fmt::init();
    }

    let socket_path = std::env::var("GRYONIXNEXUSD_SOCKET").unwrap_or_else(|_| SOCKET_PATH.to_string());
    let state_dir = std::env::var("GRYONIXNEXUSD_STATE_DIR").unwrap_or_else(|_| STATE_DIR.to_string());
    let command = std::env::args().nth(1);
    if let Some(unknown) = command.as_deref().filter(|c| !COMMANDS.contains(c)) {
        eprintln!("unknown command {unknown:?}; known: {}", COMMANDS.join(", "));
        std::process::exit(2);
    }

    if command.as_deref() == Some("mcp") {
        return mcp::serve(&state_dir).await;
    }

    if !matches!(command.as_deref(), Some("bridge") | Some("version") | Some("--version") | Some("-V")) {
        agent_update::guard_startup();
    }

    if command.as_deref() == Some("bridge") {
        return run_bridge(&socket_path).await;
    }

    if matches!(command.as_deref(), Some("version") | Some("--version") | Some("-V")) {
        println!("gryonixnexusd {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    if command.is_none() {
        ensure_socket_free(&socket_path)?;
    }
    let store = open_state(&state_dir)?;

    if command.as_deref() == Some("pair-code") {
        let code = store.issue_pairing_code(PAIRING_CODE_TTL_SECS)?;
        println!("Pairing code (valid 10 minutes): {}-{}", &code[..4], &code[4..]);
        return Ok(());
    }

    let store = Arc::new(Mutex::new(store));
    health::mark_start();
    spawn_background_work(&store);
    watchdog::spawn(store.clone());

    let listener = bind_socket(&socket_path)?;
    tracing::info!(socket = %socket_path, "gryonixnexusd listening");
    serve_forever(listener, store).await
}

fn open_state(state_dir: &str) -> anyhow::Result<state::Store> {
    std::fs::create_dir_all(state_dir)?;
    std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(0o700))?;
    let store = state::Store::open(Path::new(state_dir).join("state.db"))?;
    install::journal::sweep_abandoned();
    jobs::sweep_abandoned();
    Ok(store)
}

/// Starts the timers and watchers that run beside the API
fn spawn_background_work(store: &Arc<Mutex<state::Store>>) {
    container_schedule::spawn(store.clone());
    notify::spawn(store.clone());
    wake::spawn();
    device_keys::spawn();
    panel_broker::spawn();
    vpn_dns::spawn();
    home_dns::spawn();
    local_names::spawn();
    tokio::spawn(access::release_mail_delivery());
    setup_guard::spawn();
    tokio::spawn(async {
        loop {
            match security::keep_trusted_sources().await {
                Ok(0) => {}
                Ok(changed) => tracing::info!(changed, "kept the pair and the VPN trusted"),
                Err(err) => tracing::warn!(%err, "could not keep the trusted sources"),
            }
            tokio::time::sleep(std::time::Duration::from_secs(600)).await;
        }
    });
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        loop {
            if let Err(err) = install::execute::reconcile_home_network().await {
                tracing::warn!(%err, "home network access not in step");
            }
            tokio::time::sleep(std::time::Duration::from_secs(600)).await;
        }
    });
    agent_update::reconcile_on_startup();
    tokio::spawn(install::execute::keep_panel_without_module_right());
    tokio::spawn(install::execute::keep_doh_bridges_current());
    tokio::spawn(compose_drift::heal_at_startup());
    tokio::spawn(async {
        loop {
            install::execute::keep_mesh_node_joined().await;
            tokio::time::sleep(std::time::Duration::from_secs(600)).await;
        }
    });
    tokio::task::spawn_blocking(backup_drive::upgrade_fstab);
    tokio::task::spawn_blocking(install::host::backup_ctl_store::refresh_on_startup);
    agent_update::spawn();
    let tools_store = store.clone();
    tokio::spawn(async move {
        loop {
            keep_host_tools(&tools_store).await;
            tokio::time::sleep(std::time::Duration::from_secs(600)).await;
        }
    });
}

async fn serve_forever(listener: tokio::net::UnixListener, store: Arc<Mutex<state::Store>>) -> anyhow::Result<()> {
    let allowed_uid = unsafe { libc::geteuid() };
    loop {
        let (stream, _addr) = listener.accept().await?;
        match stream.peer_cred() {
            Ok(cred) if cred.uid() == allowed_uid => {}
            Ok(cred) => {
                tracing::warn!(uid = cred.uid(), "rejected connection from an unexpected local uid");
                continue;
            }
            Err(err) => {
                tracing::warn!(?err, "could not read the peer's credentials — rejecting the connection");
                continue;
            }
        }
        let io = TokioIo::new(stream);
        let store = store.clone();
        tokio::spawn(async move {
            let service = service_fn(move |req| api::serve(req, store.clone()));
            if let Err(err) = http1::Builder::new().serve_connection(io, service).await {
                tracing::warn!(?err, "connection error");
            }
        });
    }
}

async fn run_bridge(socket_path: &str) -> anyhow::Result<()> {
    bridge(socket_path, tokio::io::stdin(), tokio::io::stdout()).await
}

async fn bridge<R, W>(socket_path: &str, mut input: R, mut output: W) -> anyhow::Result<()>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;

    let stream = tokio::net::UnixStream::connect(socket_path).await?;
    let (mut socket_read, mut socket_write) = stream.into_split();
    let activity = Activity::new();
    let seen = activity.clone();

    tokio::spawn(async move {
        let _ = copy_noting(&mut input, &mut socket_write, &seen).await;
        socket_write.forget();
    });

    tokio::select! {
        copied = copy_noting(&mut socket_read, &mut output, &activity) => { copied?; }
        _ = activity.idle_for(bridge_idle_limit()) => {}
    }
    output.flush().await?;
    Ok(())
}

/// A silent channel is closed after this long
fn bridge_idle_limit() -> std::time::Duration {
    let secs = std::env::var("GRYONIXNEXUSD_BRIDGE_IDLE_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(30 * 60);
    std::time::Duration::from_secs(secs)
}

/// When bytes last moved through a bridge
#[derive(Clone)]
struct Activity(std::sync::Arc<std::sync::Mutex<tokio::time::Instant>>);

impl Activity {
    fn new() -> Self {
        Activity(std::sync::Arc::new(std::sync::Mutex::new(tokio::time::Instant::now())))
    }

    fn touch(&self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = tokio::time::Instant::now();
    }

    /// Resolves once nothing moved for `limit`
    async fn idle_for(&self, limit: std::time::Duration) {
        loop {
            let last = *self.0.lock().unwrap_or_else(|e| e.into_inner());
            let due = last + limit;
            if tokio::time::Instant::now() >= due {
                return;
            }
            tokio::time::sleep_until(due).await;
        }
    }
}

/// Copies until EOF, noting each chunk
async fn copy_noting<R, W>(reader: &mut R, writer: &mut W, activity: &Activity) -> std::io::Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        activity.touch();
        writer.write_all(&buffer[..read]).await?;
        writer.flush().await?;
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn a_silent_bridge_ends_and_a_busy_one_waits() {
        let activity = super::Activity::new();
        let limit = std::time::Duration::from_millis(600);
        let toucher = activity.clone();
        let started = tokio::time::Instant::now();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            toucher.touch();
        });
        activity.idle_for(limit).await;
        assert!(started.elapsed() >= std::time::Duration::from_millis(1100), "a touch pushes the end out");
    }

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn stdin_reaching_eof_does_not_close_the_agent_side_of_the_socket() {
        let path = std::env::temp_dir().join(format!("gryonixnexusd-bridge-test-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 4];
            stream.read_exact(&mut request).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let mut probe = [0u8; 1];
            let peer_hung_up = matches!(stream.try_read(&mut probe), Ok(0));
            stream
                .write_all(if peer_hung_up { b"GONE" } else { b"HERE" })
                .await
                .unwrap();
        });

        let mut reply = Vec::new();
        super::bridge(path.to_str().unwrap(), std::io::Cursor::new(b"PING".to_vec()), &mut reply)
            .await
            .unwrap();
        server.await.unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(
            String::from_utf8_lossy(&reply),
            "HERE",
            "the agent saw the bridge hang up while it was still working"
        );
    }

    #[tokio::test]
    async fn the_socket_is_locked_to_owner_only_regardless_of_umask() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("gryonixnexusd-mode-test-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let wide_umask = unsafe { libc::umask(0o000) };
        let listener = super::bind_socket(path.to_str().unwrap()).unwrap();
        unsafe {
            libc::umask(wide_umask);
        }
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        drop(listener);
        let _ = std::fs::remove_file(&path);
        assert_eq!(mode, 0o700, "the socket must be owner-only no matter the process umask");
    }

    #[tokio::test]
    async fn a_socket_another_agent_answers_on_is_left_alone() {
        let path = std::env::temp_dir().join(format!("gryonixnexusd-busy-test-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let running = super::bind_socket(path.to_str().unwrap()).unwrap();
        let second = super::bind_socket(path.to_str().unwrap());
        let still_answers = std::os::unix::net::UnixStream::connect(&path).is_ok();
        drop(running);
        let _ = std::fs::remove_file(&path);
        assert_eq!(second.err().map(|e| e.kind()), Some(std::io::ErrorKind::AddrInUse));
        assert!(still_answers, "the running agent's socket must survive a second start");
    }

    #[test]
    fn cargo_lock_records_the_crate_version_the_manifest_declares() {
        let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock"))
            .expect("Cargo.lock sits beside Cargo.toml");
        let locked = lock
            .split("[[package]]")
            .find(|block| block.contains("name = \"gryonixnexusd\""))
            .and_then(|block| {
                block
                    .lines()
                    .find_map(|line| line.trim().strip_prefix("version = "))
            })
            .map(|value| value.trim().trim_matches('"').to_string())
            .expect("Cargo.lock has an entry for this crate");
        assert_eq!(
            locked,
            env!("CARGO_PKG_VERSION"),
            "Cargo.lock says {locked}, Cargo.toml says {} — run `cargo update -p gryonixnexusd`",
            env!("CARGO_PKG_VERSION")
        );
    }
}

async fn keep_host_tools(store: &Arc<Mutex<state::Store>>) {
    cert_watch::retry_missing().await;
    match system_ctl::install_if_needed() {
        Ok(true) => tracing::info!("wrote the system updater"),
        Ok(false) => {}
        Err(err) => tracing::warn!(%err, "could not write the system updater"),
    }
    match install::execute::add_host_grants_if_missing().await {
        Ok(true) => tracing::info!("added host permissions to the sudoers whitelist"),
        Ok(false) => {}
        Err(err) => tracing::warn!(%err, "could not add host permissions"),
    }
    match install::relay_routes::refresh_script() {
        Ok(true) => tracing::info!("refreshed the relay route sync"),
        Ok(false) => {}
        Err(err) => tracing::warn!(%err, "could not refresh the relay route sync"),
    }
    match install::host::ddns::refresh_script() {
        Ok(true) => tracing::info!("refreshed the dynamic DNS updater"),
        Ok(false) => {}
        Err(err) => tracing::warn!(%err, "could not refresh the dynamic DNS updater"),
    }
    match install::mail::mailcow::refresh_dkim_dump_script() {
        Ok(true) => tracing::info!("refreshed the mailcow DKIM wrapper"),
        Ok(false) => {}
        Err(err) => tracing::warn!(%err, "could not refresh the mailcow DKIM wrapper"),
    }
    match install::execute::refresh_portal_split_sites().await {
        Ok(true) => tracing::info!("rebuilt the mail sites: calendars and contacts sync without the VPN"),
        Ok(false) => {}
        Err(err) => tracing::warn!(%err, "could not rebuild the webmail sites"),
    }
    if awg_kernel::refresh_udp_buffers().await {
        tracing::info!("raised the UDP socket buffers for the VPN");
    }
    awg_kernel::refresh().await;
    let tuned = install::vpn::mtu::refresh().await;
    if !tuned.is_empty() {
        tracing::info!(interfaces = ?tuned, "VPN interfaces set to MTU {}", install::vpn::mtu::MTU);
    }
    let removed = backup_leftovers::sweep();
    if !removed.is_empty() {
        tracing::info!(folders = ?removed, "removed what interrupted backups left");
    }
    refresh_host_rules(store).await;
}

async fn refresh_host_rules(store: &Arc<Mutex<state::Store>>) {
    match install::mark_restore::refresh().await {
        Ok(true) => tracing::info!("the mark restore leaves WireGuard's own mark alone"),
        Ok(false) => {}
        Err(err) => tracing::warn!(%err, "could not guard the mark restore"),
    }
    match install::vpn::port_share::refresh().await {
        Ok(true) => tracing::info!("AmneziaWG on the shared port bypasses docker-proxy"),
        Ok(false) => {}
        Err(err) => tracing::warn!(%err, "could not refresh the shared VPN port"),
    }
    let language = install::execute::language_from_code(&notify::load(store).language);
    match install::execute::refresh_mesh_root_page(language).await {
        Ok(true) => tracing::info!("the mesh address shows a page now"),
        Ok(false) => {}
        Err(err) => tracing::warn!(%err, "could not add the mesh page"),
    }
    match install::execute::refresh_mail_autoconfig_site().await {
        Ok(true) => tracing::info!("mail apps can now configure themselves"),
        Ok(false) => {}
        Err(err) => tracing::warn!(%err, "could not add the mail autoconfig site"),
    }
    match lockdown::refresh_guard().await {
        Ok(true) => tracing::info!("refreshed the admin lockdown"),
        Ok(false) => {}
        Err(err) => tracing::warn!(%err, "could not refresh the admin lockdown"),
    }
    match install::host::update_ctl::refresh_current_check() {
        Ok(true) => tracing::info!("scheduled updates skip services with nothing new"),
        Ok(false) => {}
        Err(err) => tracing::warn!(%err, "could not refresh the update wrapper"),
    }
    match install::host::update_ctl::refresh_mailcow_updater() {
        Ok(true) => tracing::info!("mailcow updates through its own updater"),
        Ok(false) => {}
        Err(err) => tracing::warn!(%err, "could not refresh the update wrapper for mailcow"),
    }
    match install::host::uninstall::refresh_image_reclaim() {
        Ok(true) => tracing::info!("removals now reclaim their images"),
        Ok(false) => {}
        Err(err) => tracing::warn!(%err, "could not refresh the removal wrapper"),
    }
    match install::firewall_base::refresh_home_masquerade().await {
        Ok(true) => tracing::info!("the host reaches its own names through the tunnel"),
        Ok(false) => {}
        Err(err) => tracing::warn!(%err, "could not refresh the home firewall"),
    }
}
