//! Reusable Go host-agent loopback peer adapter for the opt-in Rust integration tests.

use super::{DEVICE_ID, TARGET_ID, TEST_PASSPHRASE};
use ownmesh_rfb::credential::derive_credential;
use ownmesh_ssh::client::SshClientConfig;
use ownmesh_ssh::signer::SoftwareP256Signer;
use ownmesh_ssh::DeviceSigner;
use serde_json::{json, Value};
use std::io::{BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

pub struct GoPeer {
    child: Child,
    lines: mpsc::Receiver<String>,
}

impl GoPeer {
    pub fn start(dir: &Path, signer: &SoftwareP256Signer, tiger: bool) -> (Self, SshClientConfig) {
        let (peer, cfg, _hello) = Self::start_with_hello(dir, signer, tiger, 45);
        (peer, cfg)
    }

    /// Start the Go host-agent loopback peer with an explicit child timeout and return the
    /// initial hello as well.
    pub fn start_with_hello(
        dir: &Path,
        signer: &SoftwareP256Signer,
        tiger: bool,
        timeout_s: u64,
    ) -> (Self, SshClientConfig, Value) {
        Self::start_with_hello_motion(dir, signer, tiger, timeout_s, false)
    }

    /// Start the loopback peer with an explicit opt-in controlled screen-update
    /// fixture. Only the GUI E2E enables motion; every other test keeps the static
    /// first-frame and existing RFB assertions unchanged.
    pub fn start_with_hello_motion(
        dir: &Path,
        signer: &SoftwareP256Signer,
        tiger: bool,
        timeout_s: u64,
        motion: bool,
    ) -> (Self, SshClientConfig, Value) {
        Self::launch(dir, signer, tiger, timeout_s, motion, None)
    }

    /// Start the loopback peer with a real clipboard helper. The helper touches the
    /// interactive desktop clipboard, so only explicitly ignored tests use this.
    pub fn start_with_clipboard_helper(
        dir: &Path,
        signer: &SoftwareP256Signer,
        helper: &Path,
    ) -> (Self, SshClientConfig) {
        let (peer, cfg, _hello) = Self::launch(dir, signer, false, 60, false, Some(helper));
        (peer, cfg)
    }

    fn launch(
        dir: &Path,
        signer: &SoftwareP256Signer,
        tiger: bool,
        timeout_s: u64,
        motion: bool,
        clipboard_helper: Option<&Path>,
    ) -> (Self, SshClientConfig, Value) {
        let executable = dir.join(format!("host-test{}", std::env::consts::EXE_SUFFIX));
        let host = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../services/host-agent");
        assert!(Command::new("go")
            .current_dir(host)
            .args(["test", "-c", "-o"])
            .arg(&executable)
            .arg("./internal/agent")
            .status()
            .expect("Go toolchain is required for this test")
            .success());
        let mut command = Command::new(executable);
        command.env_remove("OWNMESH_DESKTOP_LOOPBACK_CLIPBOARD_HELPER");
        if let Some(helper) = clipboard_helper {
            command.env("OWNMESH_DESKTOP_LOOPBACK_CLIPBOARD_HELPER", helper);
        }
        let mut child = command
            .env("OWNMESH_DESKTOP_LOOPBACK", "1")
            .env(
                "OWNMESH_DESKTOP_LOOPBACK_MOTION",
                if motion { "1" } else { "0" },
            )
            .arg("-test.run=^TestDesktopLoopbackPeer$")
            .arg(format!("-test.timeout={timeout_s}s"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (line_tx, line_rx) = mpsc::channel();
        std::thread::spawn(move || {
            use std::io::BufRead;
            for line in BufReader::new(stdout).lines() {
                match line {
                    Ok(line) => {
                        if line_tx.send(line).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        let mut peer = Self {
            child,
            lines: line_rx,
        };
        // Synthetic VncAuth fixture travels only through the anonymous pipe.
        let credential = derive_credential(TEST_PASSPHRASE, TARGET_ID).unwrap();
        let hello = peer.exchange(json!({
            "public": signer.public_key_b64url(),
            "credential": credential.as_bytes(),
            "tigerVNC": tiger,
        }));
        let fingerprint = hello["fingerprint"].as_str().unwrap();
        let mut cfg = SshClientConfig::new("127.0.0.1", DEVICE_ID, fingerprint);
        cfg.port = hello["port"].as_u64().unwrap().try_into().unwrap();
        (peer, cfg, hello)
    }

    /// Send one control operation with a bounded wait. A stuck/killed Go child must not
    /// block the test worker or leave an Xtigervnc process behind.
    pub fn try_exchange(&mut self, request: Value) -> Result<Value, &'static str> {
        let stdin = self.child.stdin.as_mut().ok_or("peer_stdin_closed")?;
        writeln!(stdin, "{request}").map_err(|_| "peer_write")?;
        stdin.flush().map_err(|_| "peer_flush")?;
        let line = match self.lines.recv_timeout(Duration::from_secs(15)) {
            Ok(line) => line,
            Err(RecvTimeoutError::Timeout) => {
                // Close stdin first so Drop can let Go exit cleanly and run t.Cleanup.
                drop(self.child.stdin.take());
                return Err("peer_timeout");
            }
            Err(RecvTimeoutError::Disconnected) => return Err("peer_eof"),
        };
        serde_json::from_str(&line).map_err(|_| "peer_json")
    }

    pub fn exchange(&mut self, request: Value) -> Value {
        self.try_exchange(request)
            .expect("loopback peer did not complete its step")
    }
}

impl Drop for GoPeer {
    fn drop(&mut self) {
        if let Some(mut input) = self.child.stdin.take() {
            let _ = writeln!(input, "\"quit\"");
            let _ = input.flush();
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    if !std::thread::panicking() {
                        assert!(status.success(), "Go peer failed");
                    }
                    return;
                }
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    if !std::thread::panicking() {
                        assert!(false, "Go peer failed");
                    }
                    return;
                }
            }
        }
    }
}
