<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# R15: Three-guest isolated KVM split GHCR acceptance (post-`ed03975`)

**Verdict: PASS (bounded).** Date: 2026-12-23 (UTC). Source commit:
`3891ad4b2ed4d822e9e2353892591bb044925a1f` (public CI run `51276766366` on
`3891ad4`, **success**). R15 re-verifies the full split-profile deployment on
three isolated QEMU/KVM guests running PID 1 systemd, using the published R14
unsigned GHCR image digests (`control`, `caddy`, `egress`, `overlay`) plus
upstream `headscale`, with the automated `ed03975` split firewall verifier
drop-in emitter (`split.conf`), outage retry (`pending -> failed -> active`),
counter-verified split firewall deny matrix, real Caddy `h1`/`h2` routes,
`eth1` Hysteria 2 TCP/UDP echo, overlay SOCKS5 TCP/UDP ASSOCIATE, and
simultaneous reboot recovery.

Under [ADR-0012](../adr/0012-solo-maintainer-gates.md) (solo-maintainer v1.0
gates), R15 completes the split-profile acceptance evidence for M0.5 `#1b`,
`#6`, `#8.4`, `#8.6`, `G2-06`, `G2-07`, `G3-04`, and `G3-06`.

No real VPS IP addresses, personal local paths, OS usernames, tokens, HMAC
values, or passwords are recorded here. All guests ran on a local Ubuntu
Docker/KVM host over isolated private links (`192.0.2.0/24` and
`198.51.100.0/24`). Temporary R15 QEMU guests and the workspace directory on
the local Ubuntu Docker/KVM host were cleaned up after archiving the evidence
pack.

## 1. Evidence pack identity (`SHA256SUMS`, 30 files)

All **30/30** entries in the repository-external R15 evidence pack
`SHA256SUMS` were re-computed with Python SHA-256 and matched byte-for-byte
(`ok=30, fail=0`).

### `build-meta.json` and `src.commit`

- `src.commit`: `3891ad4b2ed4d822e9e2353892591bb044925a1f`
- `src_tgz_sha256`: `0e6d2c88306f8594c50dca7e426ce4c8f10b3a72606f404fd912c357286df7a6`
- `base_gz_sha256`: `7539506aa0c9ac4823585dee445aba8cbbe572e24706503d6c783c454c7c68b0`
- `kernel_sha256`: `f29d6eafc13229291e8307476c66b623685800b5a9ff402302ce9623bd8e0a9e`
- `nft_sha256`: `a1d9f15b032dec49793b0b1106c36c2a3e8509da6b52aa547571fb40fd4c2a40`
- `pid1_systemd_sha256`: `39bbddd818ef6b4b9ae87e7cac22476f60a63efb8dfec77dd11f03672462931d`

### OCI tar hashes and published R14 GHCR digests

Images were pulled inside the isolated guests by digest from an ephemeral
loopback mirror serving the published R14 GHCR manifests (plus upstream
`headscale`):

| Image | OCI Tar SHA-256 (`build-meta.json`) | Index / Manifest Digest | AMD64 Manifest Digest | Config Digest | `diff_ids` |
|---|---|---|---|---|---|
| `control` | `ad5d6ca892a08aad2434905c6a842e3884a9f041c1ad9805ff137cd8fb16f7d8` | `sha256:0fd96cd6e3259646ff7a69b07bbc87cf4a10c7760a1463a351cf2b6388b4115e` | `sha256:0fd96cd6e3259646ff7a69b07bbc87cf4a10c7760a1463a351cf2b6388b4115e` | `sha256:330cbe16c7a19cda90f0560ef130d9bf3b5af840d3455a1d81dc44bc52c2bf14` | 12 |
| `caddy` | `0018fd3653b47bc53461c017281e7eb0699bbff85a4122bac2f30579c1a7242c` | `sha256:15975232d56ebf0d315a07026175527823987f3910ba37214ffa74cb12c0415d` | `sha256:15975232d56ebf0d315a07026175527823987f3910ba37214ffa74cb12c0415d` | `sha256:d826091c83da86143b786722cc2ed4accc09dadc16124f2e5027d72ab6030286` | 9 |
| `egress` | `9baa55f2dddf5ff9a597647341877114ee52f6fcefeebaaf2aae14156ce62187` | `sha256:60b3f24c731ea850a3e5aaef6733bc263e897328f46f15ef1bba31695f97c6eb` | `sha256:60b3f24c731ea850a3e5aaef6733bc263e897328f46f15ef1bba31695f97c6eb` | `sha256:307aae96593234b3ff04dc3a945253bb4b295443614e995ff1d5736c121670af` | 11 |
| `overlay` | `18868341e3f84bd9d88022d1f541f85e8af4376c377d649877facfd81cb567bd` | `sha256:280ba67993f043693ea12337bd091b5e0b4d1f8b3e3e2410ac5aba14ec730b6e` | `sha256:280ba67993f043693ea12337bd091b5e0b4d1f8b3e3e2410ac5aba14ec730b6e` | `sha256:8409976239c5fd6e5634f49fbbea1ea27224ac32c8dd415d639dbcad5e760ea8` | 10 |
| `headscale` (upstream) | `f9db5ca3d2d92b144517070b2a49ed53365155310bbcb8f62463356827d3c906` | `sha256:7df600913703726b2ff43ee36daf1d52d281623983469856666f7c001802c2ce` | `sha256:9e3d305746454e2bb19fadb95ede7e79caf6ad1824cf39a0db7235735b791fe0` | `sha256:8b4bc01eb621cc65aaea58be76c5cba076401bed748579655b52fc25fa29479c` | 16 |

## 2. Three-guest topology and baseline

From `ev/01_baseline_*.txt` (all guests PID 1 `systemd`, `FAILED=0`,
`TUN=666 0:0`, `UNPRIV=0`, `DOCKER_IMAGES=0`):

| Guest | Initial Boot ID | Interfaces | Default Routes |
|---|---|---|---|
| `control-guest` | `a24988f0-f472-4ec1-8297-b721cadcff67` | `eth0 192.0.2.1/24` | 1 |
| `egress-guest` | `1a19b4ae-b95f-4ce7-8f42-3d5f67d973be` | `eth0 192.0.2.2/24`, `eth1 198.51.100.2/24` | 2 |
| `client-guest` | `b0a95955-4ace-4baf-ab7b-0c604371f7f0` | `eth0 198.51.100.3/24` | 1 |

## 3. Control bootstrap, first-boot, egress phase 1, and adopt

- **Control bootstrap & first-boot** (`ev/04_control_firstboot.txt`,
  `ev/04b_control_state.txt`):
  - `bootstrap --apply --profile control` created 31 files with groups
    `ownmesh-http` (GID `21001`, members `[10001, 20001]`) and `ownmesh-egress`
    (GID `21002`, members `[10002, 10003]`).
  - `first-boot --apply`: `node=1`, `ipv4=100.64.0.1`,
    `ipv6=fd7a:115c:a1e0::1`, Headscale API key verified (`rotated=True`,
    `placeholder_rejected=True`), `dev_control` adopted.
  - **4/4 healthy**: `caddy`, `control-plane`, `headscale`, `overlay-client`
    (`migrate` exited `0`).
  - Control overlay: `Running True`,
    `nodekey:df900882c1f77a21b1a9ae368a976a0797121cd7942153717c8c1a36f1dfd76c`,
    `['100.64.0.1', 'fd7a:115c:a1e0::1']`.
  - Initial control DB state: `egress_registration` row `phase='pending'`,
    `node_id=None`, `addresses_json='[]'`, `metrics_url=None`,
    `spki_sha256=None`; `subscription_rev='1'`; `egress_join_tokens=[]`;
    `instance_id="inst_a601350b10b0"`.
- **Egress join bundle & phase 1** (`ev/05_control_bundle_meta.txt`,
  `ev/05_egress_phase1.txt`):
  - Control emitted `0700`/`0400` private bundle with 5 files:
    `control.ca.crt`, `egress.metrics_token`, `egress.service_token`,
    `join.token`, `overlay.auth_key`.
  - Egress `bootstrap --apply --profile egress` + `egress join` reached
    `status=overlay_ready profile=egress`,
    `overlay_ips=100.64.0.2,fd7a:115c:a1e0::2`.
  - Egress overlay: `Running True`,
    `nodekey:3845b5635ad415ea4cc1b079945b64ec40f3dcc1dc63776bbf41992c5af48541`,
    `['100.64.0.2', 'fd7a:115c:a1e0::2']`.
- **Control adopt** (`ev/06_control_adopt.txt`):
  - `status=adopted role=egress node_id=2 ipv4=100.64.0.2 ipv6=fd7a:115c:a1e0::2`
  - `adoption={'control': 'unchanged', 'egress': 'adopted'}`
  - Non-secret identity JSON (`schema: 1`, `kind: ownmesh-infrastructure-identity`)
    carries HMAC-SHA256 integrity keyed by `egress.service_token` (raw digest
    omitted here).

## 4. Automated `ed03975` `split.conf` drop-in check (`EGJ021`)

From `ev/07_egress_dropin_egj021.txt`:

- Extracted `egress-ctl` from the pulled R14 egress image (13.3 MB, mode
  `0755`, SHA-256
  `6f044bbc4540c4cf2a6f17648c3ee9e00fead538a268a735288fd44dd085ed9f`).
- Base `ownmesh-firewall@.service` carries `CollectMode=inactive-or-failed`.
- Running `meshctl egress join` **before** installing `split.conf` failed closed
  with `EGJ021_RC=1` (`error[EGJ021] egress firewall proof is not ok...`) and
  left `/etc/systemd/system` untouched (`ETC_SYSTEMD_UNTOUCHED=OK`).
- Emitted drop-in permissions: directory `755 root:root`, file `644 root:root`
  at `/srv/ownmesh/config/egress/ownmesh-firewall@.service.d/split.conf` with
  exact contents:

```ini
[Service]
ExecStart=
ExecStart=/usr/local/libexec/ownmesh/egress-ctl --config /srv/ownmesh/config/egress/egress-ctl.toml --attest-firewall /srv/ownmesh/config/egress/egress-proxy.toml --dns-resolver 192.0.2.1:53 --control-overlay-ip 100.64.0.1 --control-overlay-ip fd7a:115c:a1e0::1
```

- After installing `split.conf` (`0644`), loading `firewall.nft`, adding a
  no-`flush ruleset` include to `/etc/nftables.conf`
  (`NFTABLES_CONF_FLUSH_COUNT=0`), and enabling `ownmesh-firewall.socket`, the
  socket became `active`.

## 5. Clean split outage retry (`pending -> failed -> active`)

From `ev/08a_stop_control.txt`, `ev/08b_egress_join_outage.txt`,
`ev/08c_control_recover_active.txt`, and `ev/08d_egress_active_verify.txt`:

1. Before outage, `control-plane` was stopped (`Exited (0)`):
   `REG_BEFORE_OUTAGE [('pending', None, None, None)]`, `SUBREV=2`,
   `JT_BEFORE=(1, 0)`.
2. `meshctl egress join` during the outage failed cleanly with
   `JOIN_DURING_OUTAGE_RC=1` and
   `error[EGJ019] timed out waiting for egress registration (phase=failed attempts=5 last_error=control-plane /internal/v1/egress/register returned HTTP 502)`.
   `egress-ctl` retried with exponential backoff (`1s`, `2s`, `4s`, `8s`,
   `16s`) while all 3 egress containers stayed `healthy`.
3. After restarting `control-plane` (`CTRL_HEALTHY_AT=4`), control remained
   `pending` (`SUBREV=2`, `JT=(1, 0)`) through polls 1–13, then `egress-ctl`'s
   **automatic retry** (no new join token issued or supplied) succeeded on poll
   14: `('active', '2', 1798014383, None)`, `SUBREV=4`, `JT=(1, 1)`,
   `metrics_url='https://100.64.0.2:9100/traffic'`, `AUDIT_COUNT=6`,
   `hy2_pin='J5czsSWRxOzu5gDcw9BsFFRr4VxLDJWRY1NXoNXL_KU'`,
   `metrics_pin='sc_qO7xFMysa6SmnXXagvYPfZU_TCWGfneGuI1BGmnA'`.
4. Egress reported **3/3 healthy** (`egress-ctl`, `egress-proxy`,
   `overlay-client`) and **0 failed systemd units**; control reported **4/4
   healthy**.
5. Minor script note: at the end of `ev/08c_control_recover_active.txt`, an
   ad-hoc SQLite inspection referenced a nonexistent column `event_type` (`rc=1`);
   `ev/10_control_caddy_h1h2.txt` inspected `PRAGMA table_info(audit_log)` and
   read all 6 rows cleanly via column `action`.

## 6. Doctors and listener ownership

- **Control doctor** (`ev/10_control_caddy_h1h2.txt`):
  `doctor: ok (10 ok, 0 warn, 0 fail, 3 skip)` (skips: `CFG002`, `NET003`,
  `TLS001`).
- **Egress doctor** (`ev/08d_egress_active_verify.txt`):
  `doctor: ok (11 ok, 0 warn, 0 fail, 2 skip)` with
  `OK [NET003] /run/ownmesh/firewall/check.sock: host nftables policy and both raw configuration digests match`
  (skips: `CFG002`, `TLS001`).
- **Listener ownership** (`ev/08d`, `ev/10`):
  - Port `2019` (Caddy admin): **absent**.
  - `TCP 80/443`: solely `caddy` (UID `20001`).
  - `UDP 443`: solely `hysteria` (UID `10002`, `0.0.0.0:443`).
  - `TCP 21080` (`100.64.0.2`) and `TCP 21091` (`127.0.0.1`): `gost` (UID
    `10002`).
  - `TCP 21090` (`127.0.0.1`): `hysteria` (UID `10002`).
  - `TCP 9100` (`100.64.0.2`): `egress-ctl` (UID `10003`).
  - `TCP 8002/8003` (`127.0.0.1`): control-plane `python` (UID `10001`).

## 7. Caddy `h1`/`h2` route matrix (`ev/10_control_caddy_h1h2.txt`)

| Interface | Virtual Host & Path | HTTP/1.1 | HTTP/2 | `:80` Redirect |
|---|---|---|---|---|
| `192.0.2.1` (public) | `mesh.ownmesh.test/api/v1/well-known/mesh` | `1.1 200` | `2 200` | `308` → HTTPS |
| `192.0.2.1` (public) | `mesh.ownmesh.test/api/v1/users` | `1.1 404` | `2 404` | — |
| `192.0.2.1` (public) | `hs.ownmesh.test/key?v=100` | `1.1 200` | `2 200` | — |
| `192.0.2.1` (public) | `hs.ownmesh.test/api/v1/node` | `1.1 404` | `2 404` | — |
| `192.0.2.1` (public) | `admin.ownmesh.test/api/v1/devices` | `1.1 404` | `2 404` | — |
| `192.0.2.1` (public) | `internal.ownmesh.test/internal/v1/host-policy` | `1.1 404` | `2 404` | — |
| `100.64.0.1` (overlay) | `mesh.ownmesh.test/api/v1/well-known/mesh` | `1.1 200` | `2 200` | `308` → HTTPS |
| `100.64.0.1` (overlay) | `mesh.ownmesh.test/api/v1/users` | `1.1 404` | `2 404` | — |
| `100.64.0.1` (overlay) | `hs.ownmesh.test/key?v=100` | `1.1 200` | `2 200` | — |
| `100.64.0.1` (overlay) | `hs.ownmesh.test/api/v1/node` | `1.1 404` | `2 404` | — |
| `100.64.0.1` (overlay) | `admin.ownmesh.test/api/v1/devices` | `1.1 401` | `2 401` | — |
| `100.64.0.1` (overlay) | `internal.ownmesh.test/internal/v1/host-policy` | `1.1 400` | `2 400` | — |

## 8. Counter-verified split firewall matrix (`ev/09b_split_firewall_counters.txt`)

Initial probe `ev/09_split_firewall_matrix.txt` lacked routes to synthetic
blocked prefixes and therefore hit `ENETUNREACH` before `OUTPUT`. Adding
temporary dummy routes in `ev/09b_split_firewall_counters.txt` forced packets
through the `inet ownmesh_egress` `OUTPUT` hook and verified:

- **Summary:** `MATRIX_SUMMARY proxy_bad=0 ctl_bad=0` (20/20 proxy UID `10002`
  deny probes dropped/EPERM; 11/11 ctl UID `10003` narrow-allowlist probes
  passed — allowing `100.64.0.1:443`, `127.0.0.1:21090/21091`, and
  `192.0.2.1:53` UDP/TCP, denying 6 other destinations).
- **Exact `nft` counter deltas:**
  - `oifname "lo" drop`: `+7` pkts (`+460` bytes)
  - `fib daddr type != unicast drop`: `+0` pkts (`+0` bytes)
  - `ip daddr` blocked prefixes drop: `+8` pkts (`+449` bytes)
  - `ip6 daddr` blocked prefixes drop: `+1` pkts (`+80` bytes)
  - `tcp dport { 25, 465, 587 } drop`: `+3` pkts (`+180` bytes)
  - `udp dport { 25, 465, 587 } drop`: `+1` pkts (`+29` bytes)
  - `egress_proxy_out` final drop: `+0` pkts (`+0` bytes)
  - `egress_ctl_out` default drop: `+6` pkts (`+329` bytes)

## 9. Real device enrollment, `eth1` HY2, and overlay SOCKS5

- **Enrollment** (`ev/11_enroll_meta.json`): enrolled `dev_204eb60dd568` via
  Caddy HTTPS `/sub/<token>`: `egress_available=true`,
  `server=egress.ownmesh.test`, `port=443`, `profile_bytes=576`,
  `password_len=43`, matching `pins=["J5czsSWRxOzu5gDcw9BsFFRr4VxLDJWRY1NXoNXL_KU"]`.
- **`eth1` Hysteria 2 client** (`ev/11_client_hy2_eth1.txt`):
  - `HY2_POS_TCP= TCP_ECHO:r15-hy2-tcp`
  - `HY2_POS_UDP= UDP_ECHO:r15-hy2-udp`
  - `HY2_NEG_TESTNET= SOCKS_DENY rep=4`
  - `HY2_NEG_PORT25= SOCKS_DENY rep=4`
  - Wrong password: `HY2_NEG_WRONG_PW_LISTENER=0`,
    `FATAL failed to initialize client {"error": "authentication error, HTTP status code: 404"}`
  - Verdict: `CLIENT_HY2_ALL_PASS`
  - **Honest notes:**
    - `egress-ctl`'s initial self-signed HY2 leaf certificate sets
      `CommonName: ownmesh-egress-hy2` without SANs, so the isolated Hysteria 2
      client pinned the leaf using `insecure: true` + `pinSHA256`.
    - `echo_srv.py` logged `OSError: [Errno 98] Address already in use` because
      the synthetic echo listeners were already bound from an earlier attempt;
      all TCP/UDP echo checks succeeded against the active listeners.
- **Overlay SOCKS5 (`100.64.0.2:21080`)** (`ev/12_overlay_socks5.txt`):
  - `SOCKS_NOAUTH= 05ff`
  - `SOCKS_POS_TCP= TCP_ECHO:r15-socks-tcp`
  - `SOCKS_POS_UDP= UDP_ECHO:r15-socks-udp (relay=100.64.0.2:21132)`
  - `SOCKS_NEG_BADPW= AUTH_REJECT 0101`
  - `SOCKS_NEG_LO= ERR TimeoutError: timed out`
  - `SOCKS_NEG_CTRL= ERR TimeoutError: timed out`
  - `SOCKS_NEG_TESTNET= ERR TimeoutError: timed out`
  - `SOCKS_NEG_PORT25= ERR TimeoutError: timed out`
  - Verdict: `OVERLAY_SOCKS5_ALL_PASS`

## 10. Simultaneous reboot recovery and honest harness notes

From `ev/13_pre_reboot.txt`, `ev/13b_post_reboot_collectmode_proof.txt`,
`ev/14_post_reboot.txt`, `ev/15_post_reboot_caddy.txt`, and
`ev/15_post_reboot_doctor.txt`:

- **Harness caveat — shutdown binary:** `stage_r15.py` omitted
  `/lib/systemd/systemd-shutdown`, so systemd cleanly unmounted filesystems and
  reached `Reached target System Reboot`; QEMU was then stopped and relaunched
  on the exact same persistent ext4 disks (control boot
  `a24988f0…` → `73d55ff7-8c4d-4c21-83fb-7c36195a3aee`; egress boot
  `1a19b4ae…` → `173f77f9-20c1-451f-9c57-6b167eb50750`).
- **Live `CollectMode=inactive-or-failed` fail-closed proof (`ev/13b`):**
  `/usr/local/libexec/ownmesh/egress-ctl` resided on tmpfs in the R15 harness
  (not bound under `/persist`), so after reboot `egress-ctl` and `egress-proxy`
  failed closed across `SOCKET_ACCEPTED=26` failed verifier invocations while
  `SYS_STATE=running`, `FAILED_COUNT=0`, `COLLECTMODE=CollectMode=inactive-or-failed`,
  `NFTABLES_SVC=active`, and `NFT_TABLE=table inet ownmesh_egress {`. This
  directly proved `CollectMode=inactive-or-failed` behavior on systemd 249.11.
- **Immediate recovery after restoring binary (`ev/14`):** restoring
  `/usr/local/libexec/ownmesh/egress-ctl` from the pulled R14 egress image
  immediately brought egress **3/3 healthy** (`SOCKET_ACCEPTED=28`) and
  registration back to `active` (`SUBREV` `12` → `14` from the brief outage
  transition).
- **Identity & state persistence:** identical `CTRL_OV`
  (`nodekey:df900882…`, `['100.64.0.1', 'fd7a:115c:a1e0::1']`), identical
  `EG_OV` (`nodekey:3845b563…`, `['100.64.0.2', 'fd7a:115c:a1e0::2']`),
  identical `REG [('active', '2', 1798014383, 'J5czsSWRxOzu5gDcw9BsFFRr4VxLDJWRY1NXoNXL_KU')]`,
  identical `JT=(1, 1)`, identical `AUDIT_COUNT=23`, `FAILED=0` on both guests,
  `NFT_CONF_FLUSH=0`. (`EG_STATE_SHA` changed from `c5e05a31…` to `a09162e5…`,
  reflecting the mutable runtime state update during post-reboot recovery.)
- **Post-reboot Caddy (`ev/15_post_reboot_caddy.txt`):**
  `POST_CADDY_H1=1.1 200`, `POST_CADDY_H2=2 200`, `POST_ADMIN_PUB=404`.
- **Post-reboot egress doctor (`ev/15_post_reboot_doctor.txt`):**
  `doctor: ok (11 ok, 0 warn, 0 fail, 2 skip)` with `NET003` matching digests.

## 11. Boundaries (honest)

- Isolated three-guest QEMU/KVM environment on a local Ubuntu Docker/KVM host;
  internal CA only (public ACME DNS-01 is covered separately by single-host
  [R13](r13-public-acme-evidence.md) and [R14](r14-ghcr-cold-start-evidence.md)).
- Unsigned R14 GHCR image digests (`signed: false`, no cosign/SBOM/provenance —
  M6 per [ADR-0012](../adr/0012-solo-maintainer-gates.md)).
- Harness caveats above (`systemd-shutdown` omitted, `egress-ctl` on tmpfs,
  initial self-signed HY2 leaf CN-only cert pinned with `insecure: true` +
  `pinSHA256`, `echo_srv.py` port reuse, `ev/08c` `event_type` typo) are
  recorded plainly and did not bypass any OwnMesh security invariant.
