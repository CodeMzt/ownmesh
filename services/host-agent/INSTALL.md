# 开启远程访问 · Set up remote access

## 普通用户快速启动 · Quick start

在被控电脑的普通桌面账号下操作。已有系统安装请看[重启与升级](#restart)。仅应用内组网无法接收其他设备的连接，新电脑须先完成下方的系统组网步骤。

Work as the regular desktop user on the computer you want to access. For existing system installations see [Restart and upgrade](#restart). New computers need the system mesh enrollment described below. An app-only connection cannot host incoming sessions.

1. 在管理台「设备 → 开启远程访问」选择本机**已存在、可写的专用目录**。把下载的 `host-agent.json` 放在解压目录，程序和配置留在共享目录外。只使用自己管理台下载的文件。
   Choose an **existing, writable, dedicated folder** under **Devices → Set up remote access**. Put `host-agent.json` from your own console beside the extracted program, outside the share.
2. Windows 双击 **Start-OwnMesh.cmd**。Linux 在解压目录运行 **`./start-ownmesh`**。不要使用管理员权限或 `sudo`。
   On Windows double-click **Start-OwnMesh.cmd**. On Linux run **`./start-ownmesh`** from the extracted folder. No administrator privileges or `sudo`.
3. 首次运行请核对共享目录，把 `ssh_host_fingerprint=` 开头的整行粘贴到管理台登记，回到终端按 Enter。看到 `policy_applied` 后按[验证连接](#verify)授权。保持窗口打开，按 Ctrl+C 停止。
   On first use check the folder, register the complete `ssh_host_fingerprint=` line in the console, then press Enter in the terminal. After `policy_applied`, [grant access](#verify). Keep the window open. Press Ctrl+C to stop.

**再次启动**用原账号运行同一启动器。可选剪贴板需从终端运行 `.\Start-OwnMesh.cmd -clipboard` 或 `./start-ownmesh -clipboard`。远控另需下方的本机 VNC。更新时先停止，将原 JSON 放到新解压目录。下载文件不被改写。每个账号保留一套身份，勿删除、共享或迁移私有目录（Windows `%LOCALAPPDATA%\OwnMesh-host`，Linux `~/.ownmesh-host`）。更换设备、控制服务或共享目录时，启动器会拒绝沿用旧身份。

**Restart** with the same account and launcher. For optional clipboard support use `.\Start-OwnMesh.cmd -clipboard` or `./start-ownmesh -clipboard` in a terminal. Remote desktop also needs local VNC as described below. To upgrade, stop and put the original JSON beside the new launcher. It stays unchanged. Keep the account’s private state outside the share and intact (Windows `%LOCALAPPDATA%\OwnMesh-host`, Linux `~/.ownmesh-host`). The launcher rejects a different device, control origin or share.

## 系统组网与手工安装 · System enrollment and manual installation

在**被控电脑**上操作。已有系统组网地址可跳过入网。新电脑先启动尚未绑定账号的系统 Tailscale（Linux 桌面用户需有 operator 权限），在 OwnMesh 桌面首次设置中导入「受管主机」配置包并核对指纹。仅在应用内组网时，主机程序无法监听组网地址。
在管理台的「设备 → 开启远程访问」选择桌面用户可写的专用共享目录。下载 `host-agent.json`，放到解压后的主机程序旁边。程序、配置和私有状态都应在共享目录外。

Work on **the computer you want to access**. Skip enrollment if it already has a system mesh IP. Otherwise start the unbound system Tailscale service (Linux requires operator access), import the **Managed host** bundle in OwnMesh desktop's first setup and verify its fingerprint. App-only networking cannot host this listener.
Under **Devices → Set up remote access**, choose a dedicated folder writable by the desktop user. Put the downloaded `host-agent.json` beside the extracted program. Keep the program, config and private state outside the share.

以下手工安装步骤仅适用于系统路径，快速启动用户直接跳到[验证连接](#verify)。
The manual steps below use system paths. Quick-start users can skip to [Check the connection](#verify).

## Windows

首次安装时，用管理员 PowerShell **切换到解压目录**。若提权时换了账号，把下方 `$user` 的值改成普通桌面用户运行 `whoami` 得到的账号名。若已有 `C:\ProgramData\OwnMesh`，请先确认只有管理员和 SYSTEM 能写入该目录。

For the first install, **change to the extracted folder** in an elevated PowerShell. If you elevated with another account, set `$user` to the desktop user's `whoami` result. If `C:\ProgramData\OwnMesh` already exists, first confirm only Administrators and SYSTEM can write to it.

```powershell
& {
  $ErrorActionPreference = 'Stop'
  $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
  $bin = 'C:\Program Files\OwnMesh\host-agent'
  $data = 'C:\ProgramData\OwnMesh'
  Get-Item -LiteralPath .\host-agent.exe, .\ownmesh-clipboard.exe, .\host-agent.json | Out-Null
  if (!(Test-Path -LiteralPath $data)) {
    New-Item -ItemType Directory -Path $data | Out-Null
    icacls $data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
    if ($LASTEXITCODE) { throw 'Cannot protect the configuration folder' }
  }
  icacls $data /grant "${user}:RX"
  if ($LASTEXITCODE) { throw 'Cannot read the configuration folder' }
  foreach ($dir in $bin, "$data\host-agent") {
    if (!(Test-Path -LiteralPath $dir -PathType Container)) {
      New-Item -ItemType Directory -Path $dir | Out-Null
    }
  }
  icacls "$data\host-agent" /grant:r "${user}:(OI)(CI)F"
  if ($LASTEXITCODE) { throw 'Cannot grant access to private state' }
  Copy-Item -LiteralPath .\host-agent.exe, .\ownmesh-clipboard.exe -Destination $bin
  Copy-Item -LiteralPath .\host-agent.json -Destination $data
  icacls "$data\host-agent.json" /grant:r "${user}:R"
  if ($LASTEXITCODE) { throw 'Cannot read the host configuration' }
}
```

切回普通用户的 PowerShell 获取指纹。 / Get the fingerprint in the desktop user's **non-elevated** PowerShell.

```powershell
& 'C:\Program Files\OwnMesh\host-agent\host-agent.exe' -config 'C:\ProgramData\OwnMesh\host-agent.json' -print-fingerprint
```

将 `ssh_host_fingerprint=` 开头的整行粘贴到管理台，确认后启动。 / Paste the whole `ssh_host_fingerprint=` line into the console. Confirm it, then start the host.

```powershell
& 'C:\Program Files\OwnMesh\host-agent\host-agent.exe' -config 'C:\ProgramData\OwnMesh\host-agent.json'
```

## Linux

用普通桌面用户在解压目录打开终端。如果使用默认共享目录 `/srv/ownmesh` 且该目录尚不存在，先创建它。自选目录请跳过第一条命令。

Open a terminal in the extracted folder as the desktop user. Run the first command only for a **new** default share at `/srv/ownmesh`. Skip it for a custom or existing folder.

```sh
[ -d /srv/ownmesh ] || sudo install -d -m 700 -o "$(id -u)" -g "$(id -g)" /srv/ownmesh
sudo install -m 755 ownmesh-host-agent ownmesh-clipboard-linux /usr/local/bin/
sudo install -Dm644 host-agent.json /etc/ownmesh/host-agent.json
sudo install -d -m 700 -o "$(id -u)" -g "$(id -g)" /var/lib/ownmesh/host-agent
/usr/local/bin/ownmesh-host-agent -config /etc/ownmesh/host-agent.json -print-fingerprint
```

将 `ssh_host_fingerprint=` 开头的整行粘贴到管理台，确认后启动。 / Paste the whole `ssh_host_fingerprint=` line into the console. Confirm it, then start the host.

```sh
/usr/local/bin/ownmesh-host-agent -config /etc/ownmesh/host-agent.json
```

<a id="verify"></a>

## 验证连接 · Check the connection

保持终端开启。看到 `policy_applied` 后，在「权限」里允许另一台设备访问，先从那台设备打开「文件」。用 Ctrl+C 停止主机程序。

Keep the terminal open. Once `policy_applied` appears, grant access under **Permissions** and open **Files** on the other device. Stop the host agent with Ctrl+C.

## 可选远控 · Optional remote desktop

主机包不含 VNC。只共享自己的桌面，仅监听 `127.0.0.1:5900`，使用 RFB 3.8、VncAuth 和独立的 8 位可打印 ASCII 密码。关闭免密、网页访问、VNC 文件传输和自动剪贴板同步。未授剪贴板权限时，VNC 推送剪贴板会断开远控。若版本无法满足这些条件，请只用「文件」。停止主机程序后还要单独关闭 VNC。

VNC is separate. Share only your own desktop. Listen only on `127.0.0.1:5900` with RFB 3.8, VncAuth and a dedicated eight-character printable ASCII password. Disable unauthenticated access, web access, VNC file transfer and automatic clipboard sync. Unsolicited clipboard data disconnects sessions without clipboard access. Use Files alone if these settings are unavailable. Stop VNC separately when finished.

**Windows · [TightVNC Server](https://www.tightvnc.com/download/)**

按[应用模式说明](https://www.tightvnc.com/doc/win/TightVNC_2.7_for_Windows_Server_Command-Line_Options.pdf)先用 `tvnserver.exe -configapp` 离线配置，选择[仅限回环](https://www.tightvnc.com/doc/win/TightVNC_2.7_for_Windows_Installing_from_MSI_Packages.pdf)（LoopbackOnly）。确认满足上述条件后再用 `tvnserver.exe -run`，结束时用 `tvnserver.exe -controlapp -shutdown`。

Use application mode. Configure offline with `tvnserver.exe -configapp` and select LoopbackOnly. Check all settings above before starting with `tvnserver.exe -run`. Stop with `tvnserver.exe -controlapp -shutdown`.

**Debian · X11 · [TigerVNC](https://manpages.debian.org/trixie/tigervnc-scraping-server/X0tigervnc.1.en.html)**

从系统软件源安装 `tigervnc-scraping-server` 和 `tigervnc-tools`。在自己的 X11 桌面另开终端，首次用第一条命令[设置密码](https://manpages.debian.org/trixie/tigervnc-tools/tigervncpasswd.1.en.html)，密码文件须在共享目录外。第二条命令共享当前桌面，Ctrl+C 停止。此例不适用 Wayland。

Install `tigervnc-scraping-server` and `tigervnc-tools` from Debian. Open another terminal on your own X11 desktop. Run the first command once, keeping the password file outside the share. The second shares your current X11 session until Ctrl+C. This example does not cover Wayland.

```sh
tigervncpasswd "$HOME/.ownmesh-vnc-passwd"
X0tigervnc -display "$DISPLAY" -interface 127.0.0.1 -rfbport 5900 -SecurityTypes VncAuth \
  -PasswordFile "$HOME/.ownmesh-vnc-passwd" -SendCutText=0 -AcceptCutText=0 -SendPrimary=0 -SetPrimary=0
```

以上示例参考了链接中的文档。本包尚未在这两种真实桌面上验证。 / These examples follow the linked documentation. This build has not been tested on these live desktops.

**文本剪贴板**可选。在启动命令末尾加 `-clipboard`，并授予控制和剪贴板权限。Linux 还需 `wl-clipboard`（Wayland）或 `xclip`（X11）。

**Text clipboard** is optional. Append `-clipboard` to the start command and grant control and clipboard permissions. Linux needs `wl-clipboard` on Wayland or `xclip` on X11.

<a id="restart"></a>

## 手工安装的重启与升级 · Restart and upgrade a manual installation

**重启后**，程序不会自动运行。用原桌面账号登录，等系统组网就绪，重新运行上方对应平台的启动命令（不加 `-print-fingerprint`）。需要剪贴板时仍要加 `-clipboard`。无需重新登记指纹。

**After a reboot**, sign in as the same desktop user. The agent does not start automatically. Once the system mesh is ready, run the start command above without `-print-fingerprint`. Include `-clipboard` if needed. Keep the existing fingerprint.

**升级**时按 Ctrl+C 停止程序，在新版解压目录只替换两个程序，保留配置和私有状态目录，然后按上文重启。

**To upgrade**, stop the agent with Ctrl+C. From the newly extracted folder, replace only the two programs. Keep the configuration and private state directory, then restart as above.

Windows · 管理员 PowerShell / Elevated PowerShell

```powershell
Copy-Item -LiteralPath .\host-agent.exe, .\ownmesh-clipboard.exe -Destination 'C:\Program Files\OwnMesh\host-agent\'
```

Linux

```sh
sudo install -m 755 ownmesh-host-agent ownmesh-clipboard-linux /usr/local/bin/
```

仅在控制节点地址等配置变更时，从管理台为**同一设备**重新下载 `host-agent.json`。核对原共享目录后，以管理员身份替换原文件，确认桌面用户仍能读取配置且只有管理员或系统能写入。

Only if settings such as the control node address change, download `host-agent.json` for the **same device**. Check the original share path before replacing the installed file as administrator. Verify that the desktop user can read it and only administrators or the system can write it.
