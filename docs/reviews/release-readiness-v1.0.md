# OwnMesh v1.0 Release Readiness Checklist (`G2-15`)

Product status: **DEVELOPMENT**

Field trials cover part of the installed product. Keep existing networks in service.
The [launch checklist](../zh-CN/development/milestones-and-evidence.md) defines the remaining
outcomes. This record tracks evidence and release procedures.
[Design 14 §3](../design/14-delivery-roadmap.md) maps the dependencies.
[ADR-0012](../adr/0012-solo-maintainer-gates.md) changes staffing and test environments.
It moves real client work out of M0.5 into M3–M5. It does not waive those clients.

## Product acceptance before a release candidate

Use the normal installer, clean app state, real credentials and an isolated network.
A developer may run the entire exercise. Keep accounts, endpoints, raw logs and secrets
out of Git. One Windows/Linux pair can swap roles. Use the same Linux target for mobile.

| Path | State | Evidence | Required observation and current gap |
|---|---|---|---|
| ADMIN | OPEN | - | The overlay console served its SPA and session API. Unknown and off-overlay routes returned 404. Devices have joined through local issuance and API enrollment. Edge added a second computer and saved the intended grant against a local control plane with simulated Headscale registration. Repeat on the candidate with a real joining device. |
| HOST | OPEN | - | Both agents accepted generated IPv4 and IPv6 configuration. The isolated Linux target retained policy keys and fetched signed policy after restart. Complete the Windows host setup and exercise host key updates. |
| DESKTOP | OPEN | - | Both installed clients exercised the other OS over the mesh. Recheck Windows cold start and the normal Windows host with TightVNC, clipboard and resume on the release candidate. |
| HARMONY | OPEN | - | Separate trial builds cover tablet routing and phone access to a real desktop and file. Integrate these capabilities into the distributed build. Confirm touch, typing, upload and recovery in ordinary use. |
| ANDROID | OPEN | - | The local full arm64 package includes SSH and VPN. Verify consent, Keystore signing, routing, remote input and file transfer on a physical device. |
| RECOVERY | OPEN | - | Check DNS and routing across network changes, tunnel loss, disable and re-enrollment. Restore the previous network while retaining an independent management path. |

### Cross-platform desktop trials · 2026-12-27 UTC

The two physical machines
used the deployed mesh and signed policies. These are unsigned local builds.
The following identifiers are SHA-256 prefixes of the installers.

- On Windows, NSIS `f08672111ed6` drove TigerVNC and an xterm on an isolated
  Linux desktop. The terminal acknowledged input. Test text moved both ways,
  changing the desktop password invalidated the remembered value, and revocation
  closed the channel. A 1 MiB file with a Chinese name matched on upload and
  download. The old list needed a manual refresh.
- On Linux, the installed Debian client used its own display and keyring. It
  controlled a private Win32 window through the Windows host agent, an isolated
  network adapter and a test RFB server. The window recorded the click and text.
  File round trips and conflict preservation passed. The updated list refreshed
  on upload. Opening the picker once showed an expiry warning, then worked on retry.
- A two-second host interruption originally yielded either an authorization
  error during simultaneous refreshes or a failed early reconnect. After the
  changes, `8e290f7bd699` and `bb96425b45f9` each restored a live picture once in
  view-only mode. Input no longer reached the window. Revoking a live grant
  cleared the picture and prevented reconnection. On exit both the SSH and RFB
  sockets closed. The earlier long stall has no single proven cause.
- NSIS `84f7a1022641` retained the pairing but timed out joining on three attempts.
  A trace showed TCP connections opening while registration stalled during TLS.
  Separately, a cached network map reported Running before the private control
  route existed. These observations do not identify the cause of the TLS stalls.
- On the same Windows host, skipping automatic proxy discovery cut median local
  engine initialization from 7,169 ms to 127 ms over three starts per build.
  This excludes registration and relay setup. The Windows helper requires direct
  HTTPS access to Headscale. With one cancellable resume, the packaged helper
  reached the assigned addresses after 37,875 ms and returned a valid HTTPS
  session response 875 ms later. Both previous startup deadlines would have
  interrupted this run. Only first enrollment retains a fixed startup deadline.
- In NSIS `6dc30a656054`, cancelling a paired startup left no helper running.
  Checking again started one helper. That same process was still waiting after
  two minutes, then reached device login and opened the home page. An offline
  Linux host gave an explicit file error. Starting the host agent with a
  temporary private control address restored read-only browsing on retry with
  no client restart or DNS edits. Both Windows processes stopped on exit.
- The deployed portal returned 404 for host configuration. With synthetic
  deployment data, `meshctl host-agent init-config --resolve-internal` and
  the admin renderer produced equivalent configurations. The native Windows
  and Linux agents accepted both variants for their platform. Live provisioning,
  the Windows system desktop, TightVNC, Windows clipboard integration, sleep
  and system routing changes remain outside this result.

**Where cold startup stalled.** Both machines resolved the same public
coordination address. Five fresh HTTPS reads per client targeted its root
without cookies. A 404 there is expected and demonstrates a completed TLS
handshake, not a successful registration. During this sample Windows curl
and both Linux clients reached HTTP on every read. Windows Go timed out
during TLS on all five. In a separate test with the packaged Go version,
both default negotiation and explicit HTTP/1.1 stalled before HTTP.

Windows used a TUN interface with MTU 1400. In two failed connections the
client wrote 1,598 bytes and read none. Two new server sockets in the same
interval had zero received bytes. These observations lack end-to-end socket
correlation. They do not identify which hop stalled or establish an MTU fault.
The installed helper subsequently joined in 6.11 seconds, matched the saved
addresses and read the authenticated-state endpoint over HTTPS. A successful
retry does not establish a reliable cold start.

**Transport decision.** Keep the screen and file channels unchanged for this
failure. [RustDesk](https://rustdesk.com/docs/en/self-host/) keeps its address
registration current while running. Its availability is a useful experience
baseline. [Device relays](https://tailscale.com/docs/reference/connection-types)
cannot complete an earlier coordination handshake. [WebRTC](https://webrtc.org/getting-started/peer-connections)
also needs signaling. Consider video transport changes only after measuring
input-to-frame delay on an already connected pair. The tested Headscale
[v0.27.0 policy](https://github.com/juanfont/headscale/blob/v0.27.0/hscontrol/policy/v2/types.go#L1486-L1498)
does not provide the node attributes needed for [upstream map caching](https://tailscale.com/blog/netmap-caching).
No second routing cache or changes to machine-wide proxy settings were introduced.

**Cross-client recovery checks · 2026-12-27 UTC.** The host forwards an RFB
Bell as one byte. Both mobile platforms used to read a second byte. An isolated
Bell and a Bell immediately followed by a frame reproduced a blocked or
misaligned stream in the shared Go client. Both cases pass after removing the
extra read. The previous phone trace does not establish whether a Bell occurred.

Mobile and desktop clients retain only unexpired grants during a temporary
outage. Explicit denial withdraws access. The session checks discard responses
from an earlier login. The Web and desktop query cache schedules one fresh read
when a save or event invalidates an in-flight read. HarmonyOS now uses the
step-up expiry returned by the server.

These earlier unsigned trial builds have the following SHA-256 prefixes.
The Windows upgrade (`15fca3ae9616`) preserved pairing. The Debian package
(`9ec5f64cfc01`) installed, exited and
reopened on an isolated Linux display. Linux native tests covered an inventory
outage, an explicit denial and restore quarantine. The Android APK
(`f7b436b21785`) and HarmonyOS HAP (`d91cb6bf9a6c`) include the corrected
shared decoder. Physical phone checks are still pending for these builds.

**Earlier recovery builds · 2026-12-27 UTC.**

- Windows `785a41570989` upgraded the trial installation without changing its
  pairing. The slow-connection hint appeared, the same attempt reached login
  and device sign-in opened My computers. Cancelling a second startup returned
  to Check connection with pairing intact. Neither process remained after exit.
  Losing the engine at login now returns to connection setup without replaying
  credentials. Repeated identical inventory reads still verify and recheck
  access, but no longer rewrite the trust file.
- Linux `494cafc46e6f` installed in a network-disabled container on the
  workstation. The desktop entry, dependencies and bundled engine matched.
  The two-way desktop and file trials above used earlier packages.
- HarmonyOS `a43ecffa1aca` passed a simulated recovery on the same foreground
  mesh-only tunnel after two consecutive session timeouts. Exit routing retains
  its rollback deadline. Android `b2c4a0fb9e47` no longer reports a password
  error when a device sign-in creates no session. Both packages contain the
  corrected decoder. Neither has been installed on a phone in this round.

**Paired startup and NAT traversal · 2026-12-27 UTC.** On the test control host,
Headscale answered a local STUN binding request. Windows and Linux both timed
out externally. Adding one inbound rule for UDP 3478 on the test server's
public IPv4 address restored mapped responses on both clients. Deployment
reports now name the configured port and leave external reachability unverified.

- The unsigned Windows upgrade (`c4a0a0bd03d6`) retained pairing. Login fields
  appeared during reconnection. Once ready, device login opened My computers.
  The control peer reported a direct endpoint with traffic increasing both ways.
  Browsing the isolated Linux host's read-only share, opening Documents and
  returning to the root succeeded. That peer recorded bidirectional traffic
  without a direct endpoint. Four subsequent path probes all used DERP.
  Both clients exited and the Linux test container returned to its stopped state.
- Debian `cf6a6420de49` installed in a separate offline container with the
  expected overlay binary and shared libraries. Android `d5fee8ec9d96` and
  HarmonyOS `c327ea9e9ed7` skip an anonymous session read on cold launch.
  These mobile packages passed build checks only on the development host.
- In three more paired HTTPS attempts, Windows curl reached HTTP every time.
  The Go client reached HTTP once and stalled in TLS twice. For both stalls
  Windows TCP statistics showed 1,598 bytes sent, no bytes in flight, no
  retransmission and no response bytes at the last sample. These are local
  observations. They do not establish delivery to the server or a cause.

**Isolated restart experiment.** With Headscale 0.29.9, tsnet 1.104.7,
map caching and a local DERP, a paired client restarted without control and
received a TCP echo if the pair had never exchanged data. After prior traffic,
the same test with the peer continuously online restored the route but got
no handshake or echo within 12 seconds. When control returned after 2.5 seconds,
the original dial succeeded. Each case used a fresh test database and one run.
Keep the engine alive during recovery and verify a real response. The deployed
Headscale version and cache policy remain unchanged.

**Integration snapshot · 2026-12-24 UTC.** These trials span different builds and
local edits around `144027f`. The artifact hashes identify the trials only. Keep
the rows open until a common candidate satisfies their outstanding requirements.

- A debug-signed HarmonyOS phone HAP (71,854,309 bytes, SHA-256
  `11ff91fd49ae7a4d7c11df0e84ef9b7e42e121ae37229747f3800fcd2797d4c9`)
  joined in mesh-only mode, registered both HUKS keys, read a directory and downloaded
  a 14-byte file with a matching digest. A real Linux frame reached the native viewer.
  The user could enter and leave control mode. Scrolling to the input controls moved
  the frame out of sight. Successful pointer, text and upload operations remain open.
- Linux desktop trials used a Debian package and a native Ubuntu session with a
  separate keyring and network engine. Observations include typing, two-way clipboard
  with test text and revocation. A 14 MiB upload paused at 1,900,544 bytes, resumed
  across a client restart and upgrade, and matched the source.
- On Windows the NSIS installer supplied the network engine. A native test entry
  used the OS vault, reconnected, listed files and read a 32 × 32 pixel block from
  a real session. Revoking control closed the session and prevented reconnect.
  At that point neither the installed Windows GUI nor its host role had been tested.
- The unsigned Android full arm64 APK (23,721,109 bytes, SHA-256
  `895ed640e9e608fadeb061ab448efb3fbbe971a0b6f23d8af930d910b77aa3eb`)
  includes compressed native libraries. The APK plus extracted libraries occupies
  about 87.41 MiB before ART and app data. Hardware behavior remains unverified.

**Tablet network trial · 2026-12-23.** The isolated deployment accepted one client,
assigned IPv4 and IPv6, and reported both nodes online. The installed debug build
retained identity through an in-place update. After disconnect, reconnect used the
stored subscription. Both routing modes reached the overlay session API (HTTP 200).
This endpoint permits anonymous reads. The first password login succeeded but the
overview returned 401. After fixing session cookie handling, the installed tablet
logged in and fetched overview, devices, permissions and trusted devices (HTTP 200).
The tablet registered separate HUKS login and SSH access keys (201). After sign-out,
device-key login returned 200, created a `trusted_key` session and loaded the overview.
That tablet build did not exercise SSH to a target.

A diagnostic build also read the public portal and an independent HTTPS site (both 200) with the exit
enabled. The server recorded bidirectional HY2 traffic for that device. The final
trial HAP removed the diagnostic requests and temporary counters. It is 70,109,202
bytes, SHA-256 `e8ff50d21f2c435e40b59c377eff40c4fb489c959d66df3cc38fbb44cf46de15`.
This signature is for local testing only. Switching modes immediately after disconnect
failed once before the subscription request reached the server. A second attempt worked without re-enrollment.

**Shared session test.** From a clean install, resolve a target through verified inventory.
View blocks input. Control allows typing. Clipboard works only when granted. Read allows
download and rejects upload. Write allows interrupted upload, resume and matching readback.
On a healthy policy path, revoke during use and observe disconnect and cleared display within
30 s, then denied reconnect. Separately exercise lease expiry offline. No seeded vault, test
signer, preview engine, hand-edited output or direct database writes count.

For a completed row replace `-` with a link to a sanitized Markdown report in this
directory. Use the tested commit as link text. Include the path ID and commit in the report,
along with build identity, environment, steps, observed outcome and limitations. Reuse one
report across paths if appropriate. Reopen affected rows when behavior or packaging changes.
Use OPEN for missing work, BLOCKED for an unavailable environment and PASS for a reviewed run.

Run `python tools/check_repo.py --require-rc` before declaring a candidate. Normal CI
checks consistency while development continues. The stricter check requires every row
to pass and the status to be **RC**. It checks references, not the truth of an observation.
Review the results against the proposed build and rerun affected paths before changing status.
CI runs this check on `v1.0.0-rc.*` and `v1.0.0` tags. It cannot prevent tag creation.
Passing this table alone does not authorize signing or publication.

## Connection and transfer checks · 2026-12-28 UTC

The four passes below used a development checkout. Product acceptance remains open.

| Operation | Observation and change | Evidence and limits |
|---|---|---|
| Open a computer | Session and device reads reuse one unpinned client connection. Pinned connections still require a fresh handshake. The mobile home screen no longer waits for unrelated statistics. | Loopback connection IDs confirmed reuse and separation across clients. Ten devices in a local SQLite run took 6 device-list queries, down from 35. Edge with simulated IPC kept the login field still at 840×580 and 1280×800 in both locales. |
| Stay connected | Signed-device checks stay active while off-screen traffic charts stop polling. Hextile colours now carry across eligible tiles within a rectangle. The host batches small writes and flushes before waiting for the next rectangle header or message. | Unobserved desktop traffic reads fell from 30 to zero in one simulated minute. The permissions matrix for ten devices took 7 queries, down from 41. The [RFB Hextile rules](https://www.rfc-editor.org/rfc/rfc6143.html#section-7.7.4) and cross-row decoder test cover the colour change. |
| Lose and regain connectivity | A paired desktop session can recover from two timeouts followed by a dropped connection. Late GET replies cannot replace newly fetched data. Background refresh on mobile must respect the latest grant decision. | Loopback and controlled clocks. With a 15 s Headscale circuit and 2 s dispatch ticks, cleanup after local revocation went from 30 s to 16 s in simulation. No failed claims while the circuit was open. Reconnect and invalidation respect [Retry-After](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.3). |
| Change state mid-operation | A late restore no longer reopens a disconnected folder. An address change excludes the mismatched target from newly generated inventory. Other targets stay usable. | Local signed inventory and policy tests covered both recheck and re-enable, Fresh certificate reissue via API, and revocation. Previously issued inventory follows existing renewal rules. |

An isolated Linux run used the current remote-go client, SSH host guard and real
Xtigervnc (`TestRealHostGuard`). A separate 1280×720 test screen produced identical
decoded pixels with three encoding preferences. The existing preference and Tight
first both took 3,522 bytes. Replaying the same update and control messages through
the host reduced client writes from 71 to 5 with identical bytes. This counts
writer calls, not network packets. A 1920×1080 synthetic Hextile benchmark in
`services/host-agent/internal/rfb` went from 40,801 to 6 writes per frame.

Three sets of three public endpoint probes on Windows saw four Go TLS stalls after
TCP connected. System curl received all nine expected HTTP responses. The probes
used no account, never reached session login on stalled attempts and cannot
identify the failing hop. Keep this separate from in-session decoder failures.
See the [full-stack review](full-stack-iterations.md) for paired device checks.
A physical mobile handover and a sustained cross-network session remain open.

## HarmonyOS phone connection · 2026-12-27 UTC

A paired phone started signed out with the exit off. The two isolated
trials used the same physical connection. In an instrumented build, the
first five management reads reached the overlay before it had an IPv4
address. Two boots reached the backend's running state after 13.8 s and
28.7 s. A 48 s probe window alone did not recover either session.

On the same phone, sending overlay TCP through the endpoint stream dialer
instead of forwarding raw TCP packets produced an HTTP 200 in 7.0 s on
the fifth read, followed by device sign-in and the computer list. This
shows a working path under those conditions. It does not isolate packet
forwarding as the only cause. The development build keeps packet forwarding
for UDP and ICMP. The first read now has up to 7.5 s within the existing
16 s session budget. Cold startup waits for both an advancing heartbeat
and an assigned address. A first dial can precede an active peer or relay.

With the development build from unsigned input `c352125b`, the first
attempt timed out during startup, and the second during profile fetch.
On the third, the client cancelled one stalled management read and the
next returned HTTP 200. Device sign-in and the computer list worked.
For two desktop attempts the isolated Linux host recorded SSH authentication
and channel open, then an unexpected EOF during the RFB handshake. The
phone reported a connection timeout. Both handshakes shared an eight-second
budget in this build. No desktop password rejection was observed.

Build `7ca82ba6` (development signature) prepared the pinned SSH channel
before password submission and rechecked the session, pairing and grant.
Despite separate SSH and RFB budgets, two of three startup attempts failed.
On a remote attempt at 06:42:05 UTC the phone timed out before the host
saw an established socket. The host later logged two SSH timeouts. At
06:43:41 the next attempt reached SSH authentication and channel open, then
ended with EOF while the host awaited the client RFB version at 06:43:49.
A host writing the SSH success reply does not prove the phone received it.

On the same network, development build `74fa3b5d` completed device
sign-in after the first management read timed out and the second succeeded.
The first desktop attempt still failed during SSH authentication. On the
next attempt the phone initiated setup at 06:56:33 UTC. The host logged
SSH authentication at 06:56:38, channel open at 06:56:41 and RFB open
at 06:56:42. TCP acknowledgement counters advanced, then retransmissions
appeared. The last observed phone screen was waiting for pixels. HDC
became unavailable and the phone subsequently appeared offline. The
isolated host was stopped, its hosts file restored and temporary credentials
removed. The phone's final overlay switch could not be checked.

### Cross-platform connection corrections

Two independent regressions were reproduced locally. A simulated three-second
TCP connection used two sockets because the first was cancelled at two
seconds. A real loopback SSH connection with a delayed dial and a delayed
subsystem acknowledgement failed even though each phase made progress
within its own budget. Both regressions now pass. The HarmonyOS TUN also
limits its independent overlay TCP dial to eight seconds. This limit ends
at connect and does not apply to an established file transfer.

The following corrections were built **after** the last phone trial.

- Both mobile clients prepare a verified SSH channel before submitting a
  password. TCP, SSH authentication and subsystem acceptance each have
  an eight-second limit within a sixteen-second prepare budget. A prepared
  RFB handshake gets more time only on incoming data. A missing first
  frame has a ten-second idle limit and a thirty-second absolute limit.
  A static desktop can remain open while the SSH peer answers idle checks.
- Mobile cancellation closes the native handle directly. A callback change
  on Android or an extra close request on HarmonyOS used to queue behind
  the very operation being cancelled. During a blocked frame request or
  input write the engine now interrupts the stream before waiting for the
  operation lock. A loopback test blocked the first update write and
  reproduced the cancellation stall before this fix. The UI bounds a missed first
  frame notification and ignores stale session events.
- The desktop viewer tracks SSH and RFB setup separately, discards obsolete
  connection results and checks the SSH peer during silence. An empty
  OpenSSH keepalive still receives a negative reply from the host. Other
  global requests remain denied and audited.
- The web client keeps cancellation active while reading HTTP bodies.
  Re-entering a view releases an abandoned read and starts a fresh one.
  Recovery does not automatically replay writes.

Release acceptance remains open. Verify several cold and warm connections
on the same route, a displayed and changing desktop, a quiet desktop,
a real interruption, and cancellation followed by immediate reconnect.
Observe both endpoints, confirm view-only recovery and recheck revocation
and expiry. The source of the intermittent relay stalls remains unconfirmed.

## Incremental display and input · 2026-12-27 UTC

On an isolated Linux desktop, the Go client connected to a loopback TigerVNC
server. Two windows appeared at different positions and closed in sequence.
The first frame covered 1920 × 1080. Each of the next four snapshots reported
a 342 × 222 change. Pixel samples in both windows and the background matched
all five states. Separate tests cover skipped frames and a resize.

Against `dc874371` on Windows amd64, median time in µs for the same 1080p buffer
was measured with one Go CPU, six alternating runs of 100 operations per case.

| Changed area | Publish | Publish, poll and copy all pixels |
|---|---:|---:|
| 64 × 64 | 418.35 → 1.12 | 1145.49 → 431.74 |
| 960 × 540 | 459.79 → 171.64 | 1168.20 → 780.89 |
| 1920 × 1080 | 436.41 → 435.57 | 1190.00 → 1123.88 |

Run `go test -run '^$' -bench BenchmarkFrameRegions -benchmem -benchtime=100x -count=6 -cpu=1 ./internal/transport`
from `packages/remote-go`. Use the same benchmark with `PublishFrame` in place
of `PublishUpdate` on the baseline. Network latency, decoding and screen
presentation are outside this comparison. In `BenchmarkBalancedPacingWait`,
reusing the timer removed 12 allocations per wait after warmup.

- Android API 35 emulator, 2400 × 1080 landscape. The same 24 pointer moves
  caused zero screen or viewport recompositions, down from 24 each. Cursor
  movement was checked in screenshots. A 100 px pan in a zoomed view moved
  the document by 100 px instead of 5. With the keyboard open, all twelve
  shortcuts fit and the visible area grew from 1358 × 496 to 1547 × 496.
- HarmonyOS. While the first write was pending, 60 moves across a six-device
  fixture invoked the sender twice instead of 62 times. Authorization checks
  still guarded each operation. The production presenter omits the fixture
  pixel checksum. Device frame rate remains unmeasured.
  On a physical phone, a local RFB bridge displayed a 1440 × 900 reference
  grid through the same remote page and native surface. Across eight crops
  in portrait and landscape, 783 visible markers were within 1.27 physical
  pixels of the expected fit or fill position. Returning to fit reproduced
  the portrait pixels exactly. Landscape markers moved by at most 0.5 px.
  Filling around a simulated cursor placed it within 0.18 px of the predicted
  position. This checks local geometry only. The bridge bypasses mesh
  connectivity and does not establish that the host received input.
- A browser running the desktop bundle with simulated Tauri calls switched
  computers six times and modes once. The verified device list stayed mounted
  and the old file session closed. Revocation removed the remote workspace.
  With the bundled noVNC renderer and a loopback RFB server, pressing A
  immediately after capture sent both key events. Right Ctrl released both
  Shift and the held mouse button during a drag.
- Web navigation inserted no loading placeholders across five visits after
  hover or focus preloaded the routes, down from three. This measures
  transitions with the route code already available.

## Frame and interaction costs · 2026-12-27 UTC

The same two Go benchmarks ran on Windows amd64 against the prior worktree
(`5166d2b`) and this change. Each side ran six times in alternating order
with one Go CPU, 30 operations per run and preallocated inputs. These medians
cover the decoder or snapshot store in isolation. Socket latency, display
time and phone frame rate are outside the measurement.

| Operation on a 1920 × 1080 desktop | ms per operation | Heap bytes allocated per operation |
|---|---:|---:|
| Scroll 24 rows | 2.202 → 0.549 | 8,110,242 → 149 |
| Decode full raw frame | 5.141 → 2.507 | 8,298,651 → 145 |
| Decode a 960 × 540 raw region | 1.255 → 0.672 | 2,080,916 → 145 |
| Publish, poll and copy a frame | 1.248 → 1.099 | 8,298,566 → 35 |

Reproduce from `packages/remote-go` with the same `frame_bench_test.go` files on
both revisions. Run `go test -run '^$' -bench 'Benchmark(FramePublishCopy|FramebufferUpdate)' -benchmem -benchtime=30x -count=6 -cpu=1 ./internal/rfb ./internal/transport`.

- Android API 35 handled 32 same-size bitmap replacements without a full
  remote screen recomposition. The test sampled changed pixels and a cleared
  image. In landscape with the keyboard up the visible desktop grew from
  1332 × 433 to 1358 × 495 on the same 2400 × 1080 emulator.
- The HarmonyOS replay requested the overview, devices and signed inventory
  once apiece across login and the first polling tick. On a phone with
  development build `07ad1367` (unsigned input) the exit and device login
  recovered. The file list loaded after the isolated host came online.
  Refresh kept the folder visible. A changing clock on the Linux desktop
  reached the phone, which switched between fit and fill.
- A second HarmonyOS build (unsigned input `185d563a`, development-signed
  `db415964`) retained the pairing. The password switch started off.
  Selecting it on the isolated target allowed the next connection to reach
  the desktop without a prompt. After Forget, the prompt returned. The phone
  returned to the home page with its original exit. The isolated host was
  stopped and its temporary credentials removed.
  The subsequent unsigned HAP (`507056df`) distinguishes an SSH identity
  rejection and an unknown result from a wrong desktop password. This last
  change was built and tested locally. The phone kept the preceding build.
- Android Keystore on API 35 rejected a ciphertext moved to another binding.
  A simulated engine covered the prepared SSH handle, reuse and forget paths.
  Desktop Rust tests covered saving only after success and clearing only a
  matching rejected entry. The Windows and Linux packages contained the same
  46 frontend assets. Native desktop password prompts and Android sign-in
  against a real host still need installed-client trials.
- In Edge, filtering six devices down to one no longer rerendered the matching
  device icon. The last row menu stayed fully visible. In the desktop webview
  fixture with 80 entries, typing five characters in the rename field created
  zero new date or number formatters, down from 800. The fixture used simulated
  native commands.

## Recovery and daily controls · 2026-12-27 UTC

The HarmonyOS phone kept its pairing across development-signed updates.
With the exit selected, both trials showed the same pattern. The first two
reads failed to connect (SDK `2300007`) before receiving response headers.
The third returned HTTP 200. The original tunnel remained current during
each sequence. The final unsigned HAP (`ebfe2980`) and the development-signed
update (`6cdfd649`) had identical application content except for the added
`.pages.info` entry. The password fields stayed collapsed. Device sign-in
opened the home page with the exit active.
An earlier timeout predates these diagnostics and its cause remains unknown.
A separate loopback test held the first request open. The app's read logic
closed it and succeeded on a fresh socket using a Node HTTP adapter. This
exercise did not simulate the phone's TLS stack or a physical network change.

- The initial session check has a shared 16 s limit. Only a transient failure
  of that read can trigger another probe. The mobile SSH client can retry one
  timed-out TCP dial before authentication within its existing deadline.
  Cancellation interrupts pending SSH handshakes and subsystem requests.
- The desktop viewer clears input and video on an offline event. After a
  connected session, an online event with freshly verified, unchanged access
  can reopen it once within five seconds. Input still needs explicit capture.
  Tests exercised cancel and withdrawal. The Windows and Linux trial packages
  embed the same frontend. Windows still reports a linker warning about
  duplicate manifests. The activation context loads with common controls.
- Android recovery after losing the service binding requires the preference,
  foreground use and unchanged network enrollment. It starts mesh-only.
  The first desktop frame has an eight-second limit. A new desktop login
  requires the user to supply the password again. The full unsigned arm64 APK
  (`218bf65f`) contains the rebuilt SSH library. API 35 emulator checks covered
  both orientations and selection transitions. On a short landscape screen
  the bottom settings may need scrolling.
- The web drawer puts access and permissions first. Registration data,
  rotation and destructive actions require explicit disclosure. The web
  checks used an isolated control plane. On the HarmonyOS phone we checked
  both appearances, the device list, permissions, settings and navigation
  to files and remote control. A signed list that expires no longer counts
  as evidence of an empty account.

Keep the acceptance rows open for real handovers, platform coverage and
signed release candidates.

## Theme integration · 2026-12-27 UTC

The development builds map Lines to light and Focus to dark. System appearance
remains the default. Selection feedback does not grant access. The [offline
study](../../design/product/README.md) remains a reference for the interaction
details that still need device trials.

- **Web** used a local control plane with simulated registration. The narrow
  viewport kept the selected device and its actions visible. Device details,
  permissions and the optional map remained reachable. The fixture did not
  supply live traffic samples.
- **Desktop** used the production frontend with isolated command responses for
  selecting computers, returning to the list, switching workspaces and opening
  file actions in a small window. The viewer also ran against a local noVNC
  fixture. On Linux the new Debian package was installed in a network-isolated
  container. A synthetic configuration could be previewed in the native app.
  Closing without confirming and restarting left the client unregistered.
  All 46 embedded frontend files matched the Windows installer. Its existing
  duplicate manifest warning persists. Windows created the activation context
  and selected the common controls manifest. Long paths, installation and the
  cross-machine trials remain open.
- **Android** ran Compose on an API 35 emulator with synthetic devices and a
  local desktop frame. The exercise covered selection, appearance changes,
  portrait and landscape layout, zoom with drag cancellation, keyboard and
  file actions. A physical phone still needs to verify actual remote input
  and keyboard placement during rotation.
- **HarmonyOS** used a development signature for an in-place phone update.
  The arm64 HUKS/VPN/SSH payload matched the unsigned HAP (`ff421078`).
  The signed HAP (`b7450f63`) added only `.pages.info` to the archive entries.
  Pairing survived. On this phone the network map button was clipped and the
  single-device connector was cramped. After the fix, both appearances showed
  the full button. The map opened and closed. In a live session to an isolated
  Linux desktop we switched to landscape, toggled fit and fill, took control
  and sent `317` with the keyboard open. The target echoed it. We released
  control, returned to system orientation, ended the session and listed a
  shared folder. The phone returned to system appearance with the test VPN off.
  The disposable desktop and temporary host mapping were removed.
- **Recovery remains open.** After updating, the phone reported a VPN loss,
  a timed-out session check and a failed session check on separate attempts.
  A later attempt succeeded. An independent client reached the service.
  The evidence does not identify the cause of the phone failures.

## Integration trials · 2026-12-26 UTC

These runs used local changes on top of `144027f`. Keep the acceptance rows open.

- The HarmonyOS phone retained its pairing across development-signed updates.
  In mesh-only mode it connected to an isolated TigerVNC display on Linux through
  the packaged host agent and a signed policy. X11 recorded clicks, scrolling and
  a drag with distinct press and release coordinates. Composing pinyin sent no
  remote letters. Choosing the candidate sent both Chinese characters once,
  followed by Backspace.
- The first save attempt mistook a new empty document from the system picker for a
  conflict. With the fix (unsigned HAP prefix `acad24ce` before local debug signing),
  a phone download and renamed upload matched all 88,060 bytes and the source
  SHA-256 digest. The original kept its identity. The test removed only its
  three matching files. Using landscape, fill and system rotation kept the same
  remote session. With the pointer out of frame, the first tap moved it and
  only the second tap sent a click.
- The tunnel heartbeat could precede management connectivity. On the same phone
  the next build (`afb8d3c3`) kept the UI pending until the session check
  completed. One attempt on cellular showed the phone online and a successful
  session request at the controller, yet the client timed out. This remains
  distinct from attempts that timed out while fetching the profile. A local replay
  of the revised session check accepted a delayed reply and handled cancellation.
  The latest unsigned HAP (`d3883766`) also waits for permissions before showing
  a draft and cancels the save if its target disappears during verification.
  The phone disconnected from the debugging host before the update.
- An offline Android API 35 test observed mesh routes and DNS on a real TUN interface
  in an emulator. Withdrawing VPN consent removed the interface and routes.
  The latest unsigned arm64 APK (`ff3a37ef`) limits the saved indicator to the
  original permission draft. That change passed the view model tests. Physical
  Android devices and real exit traffic remain untested on this build.
- The current Linux package (`efa74224`) installed in an isolated Debian container.
  In the 840 × 580 GUI a regular user previewed both device roles. Restarting
  after cancelling the client preview or encountering a missing system service on
  the host path left the device unenrolled. The Windows installer (`320a2a0f`) was
  unpacked. Both included the same 44 front-end files, with distinct prompts for
  revoking a login key and a remote access key. The front-end trial used simulated
  desktop commands on Windows. Finish the Windows GUI trial and connect both
  installed clients to one another.
- Separate Windows and Linux host trials exercised file transfer and revocation
  with test identities. Linux used an X11 session. The Windows host used a
  simulated display. A native desktop loopback trial with a test key store and
  a local controller replaced each revoked key while preserving its counterpart.
- Two isolated Edge profiles registered the same display name. Revoking one
  left the other able to sign in. Deleting one access rule preserved the reverse
  rule after reload. An unavailable source or target in the link caused no write.
  A failed download left the clipboard untouched. The control service was real,
  with simulated node adoption and host fingerprints.
- The [two interactive themes](../../design/product/README.md) use local examples.
  Browser measurements and recordings describe the prototype only. These
  installers retain their existing platform interfaces.
- After 52 hours of common uptime, six services still showed healthy. The test
  controller's Headscale credential had expired after 24 hours. Node reads returned
  401 even though `/readyz` answered 200 with a degraded dependency. Replacing the
  credential and restarting only the controller restored node reads. The gateway
  recorded a 502 during the restart. In a separate isolated VM, expiring the key
  reproduced the failure. `doctor` reported `NET004`, `first-boot --apply` restored the
  binding without changing the node, and a second run made no further change.
  The VM used the local code on cached images. The public trial server kept its
  existing images.

## Release review after product acceptance

- [ ] Green CI for the proposed revision, no open S0/S1, security and threat review,
  relevant G2/G3 checks, bilingual user paths, performance results and documented exceptions.
  Confirm clean install and rollback on the artifacts actually staged.
- [ ] Reconcile server, Web assets, host agent, installers, mobile builds, tool, image digest lock and
  source bundle with the final commit. Include installation instructions for unsigned artifacts.
  Verify licenses, rebuild comparison and release hashes. Complete the steps below.

## Single artifact classification and custody rule (v1.0)

| Artifact | Build stage | Classification / signing rule | Custody | v1.0 scope |
|---|---|---|---|---|
| Server OCI images (`amd64`: control, caddy, egress, overlay) | GitHub Actions `release-images.yml` | Reproducible digest-pinned manifest + `images.lock.toml`; covered by offline Ed25519 `release-manifest.v1.json` | Single maintainer offline Ed25519 key (no CI signing secret) | Required (`arm64` deferred post-1.0) |
| Web console and managed host agent | Ship Web assets with the control deployment and the agent for Windows/Linux | Hash in containing artifact or list separately in signed manifest | Required |
| `meshctl.pyz` + `.sha256` | `tools/release/build_meshctl_pyz.py` | `unsigned` zipapp binary covered by `SHA256SUMS` + offline Ed25519 manifest | Same offline key | Required |
| Desktop installers (Win / Linux) | Hosted build / manual Win11 run | Authenticode optional; if unsigned, MUST be labeled `unsigned` in manifest, filename, and release notes | Same offline key (no Authenticode cert required) | Required (1 Win + 1 Linux pair) |
| Android APK | Hosted / local Gradle build | Unsigned build -> offline signed (`apksigner`) OR labeled `unsigned` if community build | Offline signing environment / hardware token | Required (no emulator PR CI) |
| HarmonyOS HAP | Local Win11 DevEco Studio (`apps/harmony/tools/build-hap.ps1`) | Unsigned tag build labeled `unsigned`, recording commit, DevEco version, and `SHA256SUMS` | Local Win11 workstation (no permanent self-hosted runner) | Required for tag |
| Corresponding-source bundle (`ownmesh-1.0.0-source.tar.gz`) | `tools/release/build_source_bundle.py` | `source`; includes `LICENSE`, `THIRD_PARTY_NOTICES.md`, noVNC MPL-2.0 archive/patch/build script/notices, egress patches/licenses, `SOURCE_BUNDLE_MANIFEST.json` | Covered by `SHA256SUMS` + offline Ed25519 manifest | Required |
| `release-manifest.v1.json`, `.sig`, `SHA256SUMS` | Offline signing step (`sign_manifest.py`) | `metadata`; exact canonical JSON signed with domain `OwnMesh release-manifest v1\n` | Single offline key at launch; dormant two-person clause once a second maintainer joins | Required |

Deferred post-1.0 (not release blockers per ADR-0012): Sigstore/OIDC keyless image signing,
SLSA provenance, full per-artifact CycloneDX SBOM matrix, `arm64` server images, permanent
24 h soak runner, permanent Windows DevEco runner, privileged Windows WFP runner, and
rigid ≥90%/≥80% branch-coverage CI gates.

## Automated tool commands

Run from the repository root using the tooling venv Python 3.12+ (with `cryptography`):

```powershell
# 1. Verify license files, notices, and dependency manifests
python tools/release/check_notices.py

# 2. Build reproducible meshctl.pyz zipapp + .sha256
python tools/release/build_meshctl_pyz.py --out dist/release/meshctl.pyz

# 3. Build deterministic GPL/MPL corresponding-source bundle + .sha256
python tools/release/build_source_bundle.py --ref HEAD --out-dir dist/release

# 4. Generate offline Ed25519 signing key OUTSIDE the repository (mode 0400)
python tools/release/sign_manifest.py keygen `
  --out-key /secure-offline/ownmesh-release-2026.key `
  --out-pub /secure-offline/ownmesh-release-2026.pub `
  --kid release-2026-01

# 5. Finish any platform signing first. Assemble SHA256SUMS + canonical release-manifest.v1.json + detached .sig
python tools/release/sign_manifest.py sign `
  --artifacts-dir dist/release `
  --key /secure-offline/ownmesh-release-2026.key `
  --version 1.0.0 `
  --commit <40-char-commit-sha> `
  --kid release-2026-01

# 6. Verify release directory (fail-closed)
python tools/release/verify_release.py `
  --artifacts-dir dist/release `
  --pub /secure-offline/ownmesh-release-2026.pub `
  --expected-fingerprint <64-char-spki-sha256>

# 7. Reproducible image rebuild comparison (against unsigned workflow manifest)
python tools/release/rebuild-compare.py --manifest <image-manifest.json> --lock <images.lock.toml>

# 8. G2-14 one-shot soak dry-run sanity check (NOT release evidence)
python tools/release/run_soak.py --duration-seconds 2 --sample-interval-seconds 0.5 --dry-run --out-dir dist/soak-dry-run
```

## Build, operator and publication steps for `v1.0.0`

- [x] **Prepare the public registry transition before key generation.** The M0
  `check_security` assertions in `tools/check_contracts.py` require an empty key set and
  unpublished anchors. Keep those for pre-release. Add and test the launch-state check
  against the public PEM, SPKI fingerprint, key ID and validity interval before changing
  registry state. Reject mismatches. The initial key and a subsequent rotation have
  different requirements under ADR-0012. (Implemented via `release_keys_registry_errors`
  in `tools/check_contracts.py` and covered by `tools/tests/test_release_keys_registry.py`;
  `security/release-keys.json` remains `pre-release` until the offline key ceremony.)
- [ ] **Offline Ed25519 key ceremony:** run `sign_manifest.py keygen` on an offline /
  non-repo location (encrypted offline media or hardware token); store encrypted offline
  backups separately. Verify no private key enters Git, CI, or build runners.
- [ ] **Anchor public key in [`security/release-keys.json`](../../security/release-keys.json):**
  publish `security/release-key.pub` (public PEM only) and append the key entry with
  `kid`, SPKI SHA-256 fingerprint, validity window, and single-maintainer custody note
  (single-channel published fingerprint per ADR-0012; never claim two-person custody while
  only one maintainer exists). Record the ceremony note under `security/ceremonies/`.
- [ ] **G2-14 endurance.** Retain the smoke-loop report as repeated startup evidence.
  Record one sustained deployment with workload, elapsed time, service metrics, failures,
  logs, checksums and cleanup under ADR-0012. Confirm service identities and restarts.
  The sampling process RSS cannot demonstrate service memory stability.

- [x] **Pre-1.0 restore drill:** completed on `d825166` GHCR digests with matched
  `egress-ctl` verifier (`OWNMESH_SMOKE_DATAPLANE=1 OWNMESH_SMOKE_RESTORE=1`, **36/36
  `PASS`** lines covering TUN joins, nftables deny matrix, `meshctl doctor`, GOST/HY2
  TCP+UDP relay, Caddy admin SSE, live freeze, encrypted backup/restore, quarantine
  enforcement, and resumed key-epoch recovery; `restore.log` SHA-256
  `ffb5af2650c705222d0b2d8c5c406c96cf2033ada5d24e8f03c497dc093877cf`).
  **Upgrade lockstep note:** `egress.hy2_host` (added in `50e7c22`) is strictly rejected
  by pre-`50e7c22` `egress-ctl` binaries as an unknown key, so `meshctl` and `egress`
  must upgrade together for `v1.0.0`.
- [ ] **Installed desktop run.** Reuse the DESKTOP record if applicable to the final build.

- [x] **DevEco Studio HAP unsigned RC build (`d825166`):** built cleanly via
  [`apps/harmony/tools/build-hap.ps1`](../../apps/harmony/tools/build-hap.ps1)
  (`git_dirty: false`, `2,541,167` B, SHA-256
  `7f6dede93bcac0294a5bf1f01db20858d87ef3da771d3a6947a6ff213da06316`, DevEco Studio
  `26.0.1.450` / `261.23567.138.36.2601450`, zero `PATCH` warning; labeled `unsigned`).
  Re-run on the final `v1.0.0` tag commit at publish time.
- [ ] **`v1.0.0` tag publish:** collect all artifacts into an isolated staging directory,
  run `check_notices.py`, `build_meshctl_pyz.py`, `build_source_bundle.py`, offline
  `sign_manifest.py sign`, and clean-host `verify_release.py` (verifying zero hash drift
  across build -> sign -> publish), then publish the GitHub Release and release notes
  linking [`SECURITY.md`](../../SECURITY.md) and
  [`THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md).

## Historical component evidence

These results cover different commits. At the handover on 2026-12-23, `9f76103` run
`51346815399` was cancelled during Linux desktop testing. The older CI result below
belongs to its own revision.

| Gate | Status | Notes |
|---|---|---|
| Full CI (`7ac2b22`, run `51341254247`) | **PASS (13/13)** | Android arm64 release APK `68,142,241` B (limit `68,157,440` B / 65 MiB, headroom `15,199` B; `libmeshremote.so` `3,201,968` B with `-gcflags=all=-l` + `!ownmesh_no_ssh` gate + excluded duplicate license/metadata entries) |
| Unsigned GHCR server images (`d825166`, run `51330826885`) | **PASS (unsigned)** | Reproducible double-build, tagged `sha-d8251663ded5`: `control` `sha256:5198224f…91592`, `egress` `sha256:53023c4b…08cde`, `caddy` `sha256:d70d3f55…cbfa`, `overlay` `sha256:b8bfb541…2517`, `headscale` `sha256:7df60091…c2ce` (includes Wave 1 `egress.hy2_host` DNS-SAN fix) |
| Unsigned desktop installers (`d825166`, run `51329236977`) | **PASS (unsigned)** | Win11 NSIS `OwnMesh_1.0.0_x64-setup.exe` (`4,538,888` B, `d915e35e…`) & MSI `OwnMesh_1.0.0_x64_en-US.msi` (`6,746,112` B, `ac41825b…`); Linux `OwnMesh_1.0.0_amd64.deb` (`6,462,916` B, `6ad81475…`) & `OwnMesh_1.0.0_amd64.AppImage` (`84,724,216` B, `0a333f8c…`) |
| HarmonyOS unsigned HAP + dual-ABI native (`d825166`) | **PASS (unsigned)** | HAP `2,541,167` B (`7f6dede9…`, `git_dirty: false`, DevEco `26.0.1.450`); `build-native.ps1 -Abi both` clean (`x86_64` `e1f9d85b…`/`89a4edb9…`, `arm64-v8a` `8862bc81…`/`edf15618…`, `rfbfixture=0 marker=0`) |
| `sign_manifest.py` + `verify_release.py` | **READY (round-trip tested)** | Round-trip on `d825166` `meshctl.pyz` + source bundle `VERIFY_RC=0` with throwaway temp key (deleted); offline release key not yet generated |
| `build_meshctl_pyz.py` | **PASS (`d825166`)** | `meshctl.pyz` (`0171f7a1…`, 23 entries); dependency install documented (`tools/meshctl/requirements.txt`) |
| `build_source_bundle.py` | **PASS (`d825166`)** | `ownmesh-1.0.0-source.tar.gz` (`2c289da2…`, 11 notices/patches); GPL/MPL notices, noVNC archive/patch, egress patch/license |
| `check_notices.py` | **PASS (`0 errors`)** | 7 notice/license files, 9 manifests, 2 unpinned-line warnings (`services/control-plane`, `packages/guards`) |
| Pre-1.0 restore drill (`d825166`) | **PASS (36/36)** | Dataplane + encrypted restore + quarantine + resumed key-epoch recovery; `restore.log` SHA-256 `ffb5af26…` |
| `run_soak.py` (`G2-14`) | **PARTIAL** | Archived `d825166` repeated startup loop, 43,217.722 s, 522 samples, 521 iterations, zero errors. SHA-256 of `SHA256SUMS` is `80bde95c5d17ed9635f55bc43e5d1fc4d8603e34038d2093c9c6c14aa7f4d379`. [Six-service observation](#integration-trials--2026-12-26-utc) interrupted by expired service credentials and a controller restart. Repeat on one release candidate with workload checks. |
| Offline key ceremony & `release-keys.json` anchor | `OPEN` | Manual solo-maintainer step |
| Win11 desktop↔host run & final `v1.0.0` HAP tag build | `OPEN` | Manual solo-maintainer step |
| `v1.0.0` signed GitHub Release | `OPEN` | Requires product acceptance and release review above |
