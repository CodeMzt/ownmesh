//! Minimal native Tailscale CLI integration for first-device onboarding.
//! No shell, no auth key in argv/env/logs/disk, fails closed on any bound service.

use std::net::IpAddr;
use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use zeroize::Zeroizing;

use super::CommandError;

#[cfg(target_os = "linux")]
const TAILSCALE_BIN: &str = "/usr/bin/tailscale";
#[cfg(windows)]
const TAILSCALE_BIN: &str = r"C:\Program Files\Tailscale\tailscale.exe";
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const STATUS_TIMEOUT: Duration = Duration::from_secs(10);
const JOIN_TIMEOUT: Duration = Duration::from_secs(35);
const MAX_STATUS_BYTES: u64 = 1024 * 1024;

fn unavailable() -> CommandError {
    CommandError::coded("NETWORK_SERVICE_UNAVAILABLE", true)
}
fn in_use() -> CommandError {
    CommandError::coded("NETWORK_IN_USE", false)
}
fn join_failed() -> CommandError {
    CommandError::coded("NETWORK_JOIN_FAILED", true)
}

fn is_empty(v: Option<&Value>) -> bool {
    matches!(v, None | Some(Value::Null))
        || matches!(v, Some(Value::Array(a)) if a.is_empty())
        || matches!(v, Some(Value::Object(m)) if m.is_empty())
        || matches!(v, Some(Value::String(s)) if s.is_empty())
}

fn parse_ips(v: Option<&Value>) -> Vec<IpAddr> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .filter_map(|s| s.parse().ok())
                .collect()
        })
        .unwrap_or_default()
}

fn parse_status_json(bytes: &[u8]) -> Result<Option<Vec<IpAddr>>, CommandError> {
    let doc: Value = serde_json::from_slice(bytes).map_err(|_| unavailable())?;
    let obj = doc.as_object().ok_or_else(unavailable)?;
    let state = obj
        .get("BackendState")
        .and_then(Value::as_str)
        .ok_or_else(unavailable)?;
    let me = obj.get("Self").and_then(Value::as_object);
    match state {
        "NeedsLogin" => {
            let uid = me.and_then(|s| s.get("UserID"));
            let clean = matches!(obj.get("CurrentTailnet"), None | Some(Value::Null))
                && (matches!(uid, None | Some(Value::Null))
                    || matches!(uid, Some(Value::Number(n)) if n.as_u64() == Some(0)))
                && [
                    obj.get("TailscaleIPs"),
                    me.and_then(|s| s.get("TailscaleIPs")),
                    me.and_then(|s| s.get("DNSName")),
                    obj.get("User"),
                    obj.get("Peer"),
                    obj.get("MagicDNSSuffix"),
                    obj.get("AuthURL"),
                ]
                .into_iter()
                .all(is_empty);
            if clean {
                Ok(None)
            } else {
                Err(in_use())
            }
        }
        "Running" => {
            let mut ips = parse_ips(obj.get("TailscaleIPs"));
            if ips.is_empty() {
                ips = parse_ips(me.and_then(|s| s.get("TailscaleIPs")));
            }
            Ok(Some(ips))
        }
        "NoState" | "Starting" => Err(unavailable()),
        _ => Err(in_use()),
    }
}

fn status_from_output(stdout: &[u8], exit_ok: bool) -> Result<Option<Vec<IpAddr>>, CommandError> {
    // Some Tailscale versions exit non-zero while emitting structured BackendState JSON.
    if exit_ok
        || serde_json::from_slice::<Value>(stdout)
            .ok()
            .and_then(|v| v.get("BackendState").and_then(Value::as_str).map(|_| ()))
            .is_some()
    {
        return parse_status_json(stdout);
    }
    Err(unavailable())
}

fn bad(s: &str) -> bool {
    s.is_empty() || s.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn validate_join_inputs(server: &str, hostname: &str, key: &str) -> Result<(), CommandError> {
    if bad(server)
        || !server.starts_with("https://")
        || server.len() <= 8
        || bad(hostname)
        || bad(key)
    {
        return Err(join_failed());
    }
    Ok(())
}

fn build_up_args(server: &str, hostname: &str, auth_key_path: &str) -> Vec<String> {
    vec![
        "up".into(),
        format!("--login-server={server}"),
        format!("--hostname={hostname}"),
        "--accept-dns=false".into(),
        "--accept-routes=false".into(),
        "--timeout=25s".into(),
        format!("--auth-key=file:{auth_key_path}"),
    ]
}

#[cfg(any(target_os = "linux", windows))]
fn base_command() -> Command {
    let mut cmd = Command::new(TAILSCALE_BIN);
    cmd.kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

/// Returns `Ok(None)` only for an unused `NeedsLogin` service, `Ok(Some(ips))` when
/// `Running`, and fails closed with `NETWORK_IN_USE` or `NETWORK_SERVICE_UNAVAILABLE`.
pub(super) async fn status() -> Result<Option<Vec<IpAddr>>, CommandError> {
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        Err(unavailable())
    }
    #[cfg(any(target_os = "linux", windows))]
    {
        let (bytes, ok) = query(["status", "--json"]).await?;
        status_from_output(&bytes, ok)
    }
}

#[cfg(any(target_os = "linux", windows))]
async fn query(args: [&str; 2]) -> Result<(Zeroizing<Vec<u8>>, bool), CommandError> {
    tokio::time::timeout(STATUS_TIMEOUT, async {
        let mut child = base_command()
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| unavailable())?;
        let mut stdout = child.stdout.take().ok_or_else(unavailable)?;
        let mut buf = Zeroizing::new(Vec::new());
        (&mut stdout)
            .take(MAX_STATUS_BYTES + 1)
            .read_to_end(&mut buf)
            .await
            .map_err(|_| unavailable())?;
        if buf.len() as u64 > MAX_STATUS_BYTES {
            return Err(unavailable());
        }
        let exit = child.wait().await.map_err(|_| unavailable())?;
        Ok((buf, exit.success()))
    })
    .await
    .map_err(|_| unavailable())?
}

// Preserve an existing operator explicitly. On a new profile, "up" can otherwise
// clear it midway through enrollment and reject subsequent CLI calls.
#[cfg(target_os = "linux")]
pub(super) async fn linux_operator() -> Result<Option<String>, CommandError> {
    #[derive(serde::Deserialize)]
    struct Prefs {
        #[serde(rename = "OperatorUser")]
        operator: Option<String>,
    }
    let (buf, ok) = query(["debug", "prefs"]).await?;
    if !ok {
        return Err(unavailable());
    }
    let prefs: Prefs = serde_json::from_slice(&buf).map_err(|_| unavailable())?;
    let operator = prefs.operator.filter(|s| !s.is_empty());
    if operator.as_deref().is_some_and(bad) {
        return Err(unavailable());
    }
    if !rustix::process::geteuid().is_root()
        && operator.as_deref().map(std::ffi::OsStr::new) != Some(gtk::glib::user_name().as_os_str())
    {
        return Err(CommandError::coded("NETWORK_OPERATOR_REQUIRED", true));
    }
    Ok(operator)
}

/// Re-checks the service is unused, then streams the auth key over stdin (Linux) or a
/// PID-verified single-instance named pipe (Windows). Errors map to `NETWORK_JOIN_FAILED`.
pub(super) async fn join(server: &str, hostname: &str, key: &str) -> Result<(), CommandError> {
    validate_join_inputs(server, hostname, key)?;
    if status().await?.is_some() {
        return Err(in_use());
    }
    let secret = Zeroizing::new(key.as_bytes().to_vec());
    #[cfg(target_os = "linux")]
    {
        join_linux(server, hostname, &secret).await
    }
    #[cfg(windows)]
    {
        join_windows(server, hostname, &secret).await
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = secret;
        Err(join_failed())
    }
}

#[cfg(target_os = "linux")]
async fn join_linux(
    server: &str,
    hostname: &str,
    secret: &Zeroizing<Vec<u8>>,
) -> Result<(), CommandError> {
    let mut args = build_up_args(server, hostname, "/dev/stdin");
    if let Some(operator) = linux_operator().await? {
        args.push(format!("--operator={operator}"));
    }
    tokio::time::timeout(JOIN_TIMEOUT, async {
        let mut child = base_command()
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| join_failed())?;
        let mut stdin = child.stdin.take().ok_or_else(join_failed)?;
        stdin
            .write_all(secret.as_slice())
            .await
            .map_err(|_| join_failed())?;
        stdin.flush().await.map_err(|_| join_failed())?;
        drop(stdin); // Close pipe write end so Go os.ReadFile("/dev/stdin") hits EOF.
        let exit = child.wait().await.map_err(|_| join_failed())?;
        if exit.success() {
            Ok(())
        } else {
            Err(join_failed())
        }
    })
    .await
    .map_err(|_| join_failed())?
}

#[cfg(windows)]
fn pipe_client_pid(pipe: &tokio::net::windows::named_pipe::NamedPipeServer) -> Option<u32> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    let mut pid: u32 = 0;
    let ok = unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) };
    if ok != 0 && pid != 0 {
        Some(pid)
    } else {
        None
    }
}

#[cfg(windows)]
async fn join_windows(
    server: &str,
    hostname: &str,
    secret: &Zeroizing<Vec<u8>>,
) -> Result<(), CommandError> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use tokio::net::windows::named_pipe::ServerOptions;
    let mut rnd = [0u8; 16];
    getrandom::getrandom(&mut rnd).map_err(|_| join_failed())?;
    let pipe_name = format!(r"\\.\pipe\ownmesh-ts-{}", URL_SAFE_NO_PAD.encode(rnd));
    let mut pipe = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .access_inbound(false)
        .access_outbound(true)
        .max_instances(1)
        .in_buffer_size(0)
        .out_buffer_size(4096)
        .create(&pipe_name)
        .map_err(|_| join_failed())?;
    let args = build_up_args(server, hostname, &pipe_name);
    tokio::time::timeout(JOIN_TIMEOUT, async {
        let mut child = base_command()
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| join_failed())?;
        let expected_pid = child.id().ok_or_else(join_failed)?;
        tokio::select! {
            res = pipe.connect() => res.map_err(|_| join_failed())?,
            _ = child.wait() => return Err(join_failed()),
        }
        if pipe_client_pid(&pipe) != Some(expected_pid) {
            let _ = child.start_kill();
            drop(pipe);
            return Err(join_failed());
        }
        pipe.write_all(secret.as_slice())
            .await
            .map_err(|_| join_failed())?;
        drop(pipe);
        let exit = child.wait().await.map_err(|_| join_failed())?;
        if exit.success() {
            Ok(())
        } else {
            Err(join_failed())
        }
    })
    .await
    .map_err(|_| join_failed())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_idle_running_and_occupied_states() {
        let idle =
            br#"{"BackendState":"NeedsLogin","Self":{"UserID":0,"TailscaleIPs":[]},"User":{}}"#;
        assert_eq!(status_from_output(idle, false).unwrap(), None);
        for busy in [
            br#"{"BackendState":"NeedsLogin","CurrentTailnet":{"Name":"x"}}"#.as_slice(),
            br#"{"BackendState":"NeedsLogin","Self":{"UserID":1}}"#.as_slice(),
            br#"{"BackendState":"NeedsLogin","Peer":{"p":{}}}"#.as_slice(),
            br#"{"BackendState":"Stopped"}"#.as_slice(),
        ] {
            assert_eq!(parse_status_json(busy).unwrap_err().code, "NETWORK_IN_USE");
        }
        let running = br#"{"BackendState":"Running","TailscaleIPs":["100.64.0.10","bad"]}"#;
        assert_eq!(
            parse_status_json(running).unwrap(),
            Some(vec!["100.64.0.10".parse().unwrap()])
        );
        assert_eq!(
            status_from_output(b"err", false).unwrap_err().code,
            "NETWORK_SERVICE_UNAVAILABLE"
        );
        assert_eq!(
            parse_status_json(br#"{"BackendState":"NoState"}"#)
                .unwrap_err()
                .code,
            "NETWORK_SERVICE_UNAVAILABLE"
        );
    }

    #[test]
    fn validates_join_inputs_and_builds_safe_args() {
        assert!(validate_join_inputs("https://hs.example.test", "laptop", "dummy").is_ok());
        assert_eq!(
            validate_join_inputs("http://hs.example.test", "laptop", "dummy")
                .unwrap_err()
                .code,
            "NETWORK_JOIN_FAILED"
        );
        assert_eq!(
            validate_join_inputs("https://hs.example.test", "a b", "dummy")
                .unwrap_err()
                .code,
            "NETWORK_JOIN_FAILED"
        );
        assert_eq!(
            validate_join_inputs("https://hs.example.test", "laptop", "a\nb")
                .unwrap_err()
                .code,
            "NETWORK_JOIN_FAILED"
        );
        assert_eq!(
            build_up_args("https://hs.example.test", "laptop", "/dev/stdin"),
            [
                "up",
                "--login-server=https://hs.example.test",
                "--hostname=laptop",
                "--accept-dns=false",
                "--accept-routes=false",
                "--timeout=25s",
                "--auth-key=file:/dev/stdin"
            ]
        );
    }
}
