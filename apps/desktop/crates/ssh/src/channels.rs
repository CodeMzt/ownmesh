//! Fixed SSH channel allowlist (`03` §6.1/§7, `04` §5.6/§6.6, ADR-0011).
//!
//! The desktop core can open session channels and request ONLY:
//! * subsystems `ownmesh-rfb`, `sftp`, `ownmesh-transfer`;
//! * fixed exec requests `ownmesh-fileop-v1`, `ownmesh-clipboard-v1`, `ownmesh-rotate-v1` (no caller-supplied
//!   command or arguments; the host agent executes fixed helpers).
//!
//! There is no API for shell, arbitrary exec, PTY, X11, agent forwarding, remote
//! forwarding, or direct-tcpip. Session channels are opened without a PTY.

use crate::SshError;

pub const HOST_AGENT_SSH_PORT: u16 = 22380;
pub const SUBSYSTEM_OWNMESH_RFB: &str = "ownmesh-rfb";
pub const SUBSYSTEM_SFTP: &str = "sftp";
pub const SUBSYSTEM_OWNMESH_TRANSFER: &str = "ownmesh-transfer";

/// Fixed exec request names understood by the host agent. These carry no arguments.
pub const EXEC_FILE_OP: &str = "ownmesh-fileop-v1";
pub const EXEC_CLIPBOARD_STDIO: &str = "ownmesh-clipboard-v1";
pub const EXEC_ROTATE_PASSWORD: &str = "ownmesh-rotate-v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnmeshSubsystem {
    OwnmeshRfb,
    Sftp,
    OwnmeshTransfer,
}

impl OwnmeshSubsystem {
    pub const ALL: [OwnmeshSubsystem; 3] = [
        OwnmeshSubsystem::OwnmeshRfb,
        OwnmeshSubsystem::Sftp,
        OwnmeshSubsystem::OwnmeshTransfer,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            OwnmeshSubsystem::OwnmeshRfb => SUBSYSTEM_OWNMESH_RFB,
            OwnmeshSubsystem::Sftp => SUBSYSTEM_SFTP,
            OwnmeshSubsystem::OwnmeshTransfer => SUBSYSTEM_OWNMESH_TRANSFER,
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            SUBSYSTEM_OWNMESH_RFB => Some(OwnmeshSubsystem::OwnmeshRfb),
            SUBSYSTEM_SFTP => Some(OwnmeshSubsystem::Sftp),
            SUBSYSTEM_OWNMESH_TRANSFER => Some(OwnmeshSubsystem::OwnmeshTransfer),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixedExec {
    FileOp,
    ClipboardStdio,
    RotatePassword,
}

impl FixedExec {
    pub const ALL: [FixedExec; 3] = [
        FixedExec::FileOp,
        FixedExec::ClipboardStdio,
        FixedExec::RotatePassword,
    ];

    /// Fixed request name; the client never appends caller-supplied arguments.
    pub fn command(&self) -> &'static str {
        match self {
            FixedExec::FileOp => EXEC_FILE_OP,
            FixedExec::ClipboardStdio => EXEC_CLIPBOARD_STDIO,
            FixedExec::RotatePassword => EXEC_ROTATE_PASSWORD,
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            EXEC_FILE_OP => Some(FixedExec::FileOp),
            EXEC_CLIPBOARD_STDIO => Some(FixedExec::ClipboardStdio),
            EXEC_ROTATE_PASSWORD => Some(FixedExec::RotatePassword),
            _ => None,
        }
    }

    /// The only arguments ever appended to a fixed exec request (none today).
    pub fn fixed_arguments(&self) -> &'static [&'static str] {
        match self {
            FixedExec::FileOp | FixedExec::RotatePassword | FixedExec::ClipboardStdio => &[],
        }
    }
}

/// The complete set of channel requests the desktop may issue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelRequest {
    Subsystem(OwnmeshSubsystem),
    FixedExec(FixedExec),
}

impl ChannelRequest {
    pub fn rfb() -> Self {
        ChannelRequest::Subsystem(OwnmeshSubsystem::OwnmeshRfb)
    }
    pub fn sftp() -> Self {
        ChannelRequest::Subsystem(OwnmeshSubsystem::Sftp)
    }
    pub fn transfer() -> Self {
        ChannelRequest::Subsystem(OwnmeshSubsystem::OwnmeshTransfer)
    }
    pub fn exec(exec: FixedExec) -> Self {
        ChannelRequest::FixedExec(exec)
    }

    /// Wire request name (subsystem name or fixed exec command).
    pub fn wire_name(&self) -> &'static str {
        match self {
            ChannelRequest::Subsystem(s) => s.as_str(),
            ChannelRequest::FixedExec(e) => e.command(),
        }
    }

    /// Model the host-agent allowlist: a request is allowed only if it is one of the
    /// fixed subsystems or fixed exec names. Anything else (shell, arbitrary exec, pty,
    /// x11, agent/remote forwarding, direct-tcpip, unknown subsystem) is rejected.
    pub fn parse_wire(
        kind: ChannelRequestKind,
        name: &str,
    ) -> Result<ChannelRequest, SshError> {
        match kind {
            ChannelRequestKind::Subsystem => OwnmeshSubsystem::parse(name)
                .map(ChannelRequest::Subsystem)
                .ok_or_else(|| SshError::ForbiddenChannel(format!("subsystem {name:?}"))),
            ChannelRequestKind::FixedExec => FixedExec::parse(name)
                .map(ChannelRequest::FixedExec)
                .ok_or_else(|| SshError::ForbiddenChannel(format!("exec {name:?}"))),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelRequestKind {
    Subsystem,
    FixedExec,
}

/// Host-agent-side allowlist check (also used by tests' fake server).
pub fn is_allowed_channel_request(kind: ChannelRequestKind, name: &str) -> bool {
    ChannelRequest::parse_wire(kind, name).is_ok()
}

/// Connection request names that are forbidden at the API level and must never be sent.
pub const FORBIDDEN_REQUEST_KINDS: [&str; 8] = [
    "shell",
    "pty-req",
    "x11-req",
    "auth-agent-req@openssh.com",
    "env",
    "direct-tcpip",
    "tcpip-forward",
    "arbitrary-exec",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_allowlist_is_exact() {
        assert!(is_allowed_channel_request(ChannelRequestKind::Subsystem, "ownmesh-rfb"));
        assert!(is_allowed_channel_request(ChannelRequestKind::Subsystem, "sftp"));
        assert!(is_allowed_channel_request(ChannelRequestKind::Subsystem, "ownmesh-transfer"));
        assert!(is_allowed_channel_request(ChannelRequestKind::FixedExec, "ownmesh-fileop-v1"));
        assert!(is_allowed_channel_request(ChannelRequestKind::FixedExec, "ownmesh-clipboard-v1"));
        assert!(is_allowed_channel_request(ChannelRequestKind::FixedExec, "ownmesh-rotate-v1"));
        for bad in [
            "ownmesh-rfb ", "SFTP", "ownmesh-rfb;rm", "shell", "exec", "sftp2", "", "../sftp",
            "posix-rename@openssh.com", "ownmesh-rfb\n",
        ] {
            assert!(!is_allowed_channel_request(ChannelRequestKind::Subsystem, bad), "subsystem {bad:?}");
            assert!(!is_allowed_channel_request(ChannelRequestKind::FixedExec, bad), "exec {bad:?}");
        }
        for bad in ["sh", "/bin/sh", "rm -rf /", "file-op --force", "rotate-password extra", ""] {
            assert!(!is_allowed_channel_request(ChannelRequestKind::FixedExec, bad), "exec {bad:?}");
            assert!(!is_allowed_channel_request(ChannelRequestKind::Subsystem, bad), "subsystem {bad:?}");
        }
        // Every fixed exec carries no arguments: commands are agent-fixed.
        for e in FixedExec::ALL {
            assert!(e.fixed_arguments().is_empty());
            assert!(!e.command().contains(' '));
            assert_eq!(FixedExec::parse(e.command()), Some(e));
        }
        for s in OwnmeshSubsystem::ALL {
            assert_eq!(OwnmeshSubsystem::parse(s.as_str()), Some(s));
        }
        assert_eq!(ChannelRequest::rfb().wire_name(), "ownmesh-rfb");
        assert_eq!(ChannelRequest::transfer().wire_name(), "ownmesh-transfer");
        assert_eq!(HOST_AGENT_SSH_PORT, 22380);
    }
}
