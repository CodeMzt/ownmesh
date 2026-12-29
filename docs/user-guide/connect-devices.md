# Reach your computer from a phone or another computer

English · [简体中文](../zh-CN/user-guide/connect-devices.md)

If your server is already running, ask the administrator for a separate one-time setup bundle for **each new device**. From a device that can already sign in, use **Devices → Add device**. [Check your installer](install-and-verify.md) before you begin.

- Choose **Access device** for a phone, tablet or computer you use to reach other computers. The desktop app’s built-in mesh is enough.
- Choose **Managed host** for a Windows or Linux computer you want to reach. It needs a system mesh address. If it already has one on this server, go straight to setting up remote access.

## Join for the first time

**Phone or tablet** — Use the full Android build or a HarmonyOS trial build with both VPN and remote desktop engines. On HarmonyOS, tap **Scan QR code**. On Android, use the system scanner to open the setup link or paste it in **Start setup**. Check the portal address and fingerprint against the console before tapping **Fetch bundle**.

**Computer** — Choose **Import setup bundle** in OwnMesh desktop and select the signed JSON file. For a new managed host, start the system Tailscale service and leave it signed out first. If this computer already uses the app-only mesh, [check the existing setup](first-run.md) before changing its identity.

On each new device, check the name and full fingerprint, confirm, and allow VPN access if prompted. Once connected, sign in with the admin password and the verification code if enabled. Pair only personal devices. On Android, tap **Pair this device**. On HarmonyOS, register the device key under **Security**. You can then sign in with that device. Sensitive actions still require verification.

Keep setup bundles and QR codes out of chat. If the bundle expired, was already used or has a different fingerprint, stop and check with the administrator.

## Set up the computer you want to reach

1. Choose an **existing, dedicated shared folder writable by the desktop user**. Enter its full path under **Devices → Set up remote access** in the console. Download `host-agent.json` and put it beside the extracted host program. Keep the entire program folder outside the share.
2. Start the host as the regular desktop user. On Windows, double-click `Start-OwnMesh.cmd`. On Linux, run `./start-ownmesh` in the extracted folder. For packages without a launcher, follow the [host installation guide](../../services/host-agent/INSTALL.md). Check the host fingerprint on that computer, paste the entire `ssh_host_fingerprint=` line into the wizard and confirm. Keep the window open and wait for `policy_applied`.
3. In **Permissions**, choose **your phone → this computer** and save read-only file access. On the phone’s home screen, select the computer and open **Files**. If the shared folder opens, file access works. Uploads require read/write permission.

## Everyday use and troubleshooting

- **Mesh and exit** have separate switches. The mesh is enough to reach your computers. Enable an available exit only when you want to route other internet traffic through it.
- **Remote desktop** also needs a loopback-only VNC server as described in the host guide and permission to view or control the desktop. Enter that computer’s VNC password when prompted. Release control and return home to switch computers.
- **Signed in but unable to open files?** Check the host window, the direction of the grant and the [remote desktop and files key](remote-desktop-and-files.md). Restart the host program after a reboot.
- **To stop access to one computer**, remove that directional grant and save. If you lose the phone, [disable it](devices-and-access.md) from another trusted device.
