//! Private, app-only overlay. No system Tailscale account, host routes or DNS changes.
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ownmesh_ssh::client::LocalBridge;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};

pub(in crate::core) struct Node {
    child: Child, // owns the stdin pipe; EOF shuts the helper down even if the app crashes
    pub(super) addresses: Vec<IpAddr>,
    pub(super) proxy: reqwest::Proxy,
    pub(super) ssh: LocalBridge,
}

pub(super) fn executable() -> Result<PathBuf, CommandError> {
    let path = std::env::current_exe()
        .map_err(|_| unavailable())?
        .with_file_name(format!("ownmesh-overlay{}", std::env::consts::EXE_SUFFIX));
    if !path.symlink_metadata().is_ok_and(|m| m.is_file()) {
        return Err(unavailable());
    }
    Ok(path)
}

pub(super) fn unavailable() -> CommandError {
    CommandError::coded("NETWORK_ENGINE_UNAVAILABLE", true)
}

#[derive(Serialize)]
struct Request<'a> {
    dir: &'a Path,
    control_url: &'a str,
    hostname: String,
    auth_key: &'a str,
    control_ip: Ipv4Addr,
    domains: [String; 2],
    password: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ready {
    port: u16,
    addresses: Vec<IpAddr>,
}

impl Node {
    pub(super) fn running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub(super) async fn start(
        dir: &Path,
        record: &InstanceRecord,
        key: &str,
    ) -> Result<Self, CommandError> {
        let overlay = record.overlay.as_ref().ok_or_else(invalid)?;
        if !overlay.isolated || record.device.kind != "client" || !overlay_ip(overlay.control) {
            return Err(invalid());
        }
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut *bytes).map_err(|_| unavailable())?;
        let password = Zeroizing::new(URL_SAFE_NO_PAD.encode(&*bytes));
        let config = Request {
            dir,
            control_url: record.headscale_url.as_deref().ok_or_else(invalid)?,
            hostname: record.device.id.replace('_', "-"),
            auth_key: key,
            control_ip: overlay.control,
            domains: dns_names(&record.origin, &record.internal_origin)?,
            password: &password,
        };
        let mut raw = Zeroizing::new(serde_json::to_vec(&config).map_err(|_| invalid())?);
        raw.push(b'\n');
        let mut cmd = Command::new(executable()?);
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000);
        // Do not inherit unrelated proxy credentials, TS_* overrides or log settings.
        cmd.env_clear();
        for var in [
            "SystemRoot",
            "WINDIR",
            "LOCALAPPDATA",
            "USERPROFILE",
            "TEMP",
            "TMP",
            "HOME",
        ] {
            if let Some(value) = std::env::var_os(var) {
                cmd.env(var, value);
            }
        }
        let mut child = cmd
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| unavailable())?;
        let join_failed = || CommandError::coded("NETWORK_JOIN_FAILED", true);
        let ready = async {
            child
                .stdin
                .as_mut()
                .ok_or_else(unavailable)?
                .write_all(&raw)
                .await
                .map_err(|_| unavailable())?;
            drop(raw);
            let stdout = child.stdout.take().ok_or_else(unavailable)?;
            let mut line = Vec::new();
            BufReader::new(stdout.take(1024))
                .read_until(b'\n', &mut line)
                .await
                .map_err(|_| unavailable())?;
            if line.last() != Some(&b'\n') {
                return Err(join_failed());
            }
            serde_json::from_slice::<Ready>(&line).map_err(|_| join_failed())
        };
        // Enrollment spends a one-use key. A paired node has its own
        // reconnect loop, bounded by the caller's deadline and cancellation.
        let info = if overlay.addresses.is_empty() {
            tokio::time::timeout(Duration::from_secs(30), ready)
                .await
                .map_err(|_| join_failed())??
        } else {
            ready.await?
        };
        if info.port == 0 || !(1..=2).contains(&info.addresses.len()) {
            return Err(join_failed());
        }
        let proxy = reqwest::Proxy::https(format!("http://127.0.0.1:{}", info.port))
            .map_err(|_| unavailable())?
            .basic_auth("ownmesh", &password);
        Ok(Self {
            child,
            addresses: info.addresses,
            proxy,
            ssh: LocalBridge::new(info.port, password),
        })
    }
}
