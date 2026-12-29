# OwnMesh · 单机部署 / Single server

**开发试用，镜像未签名。** 适用于新的 Ubuntu 24.04 amd64 服务器。保留原有 SSH 管理通道。已有安装请先备份，并使用原来的版本管理。不要把新包解压覆盖旧版本。

**Unsigned development build.** Use a fresh Ubuntu 24.04 amd64 server. Keep an independent SSH session. Back up an existing installation and manage it with its original tools. Unpack each version separately.

## 准备 / Prepare

- Python 3.12、Docker Engine 27+、本机 Compose v2.29+、systemd、可用的 `/dev/net/tun`。非特权进程须能绑定 80/443。运行时目录由 tmpfiles 管理。工具不会修改防火墙或内核参数。
- Install Python 3.12, Docker Engine 27+ and local Compose v2.29+. Use systemd with a working TUN device and allow the service account to bind ports 80/443. The installer leaves firewall and kernel settings unchanged.
- 以下以 `example.test` 演示。执行时换成自己的域名。公网只给 `mesh` 和 `hs` 配地址，开放 TCP 80/443，按需开放 STUN UDP 3478。不要把 `admin`、`internal` 或 VNC 暴露到公网。
- Replace the example domain. Point public DNS for `mesh` and `hs` at this host. Allow TCP 80/443 and optionally UDP 3478 for STUN. Keep `admin`, `internal` and VNC private.
- 需要能用 RFC 2136 更新通配符证书的 DNS 验证记录。把下面四项填入包外的 `/root/ownmesh-dns.env`，权限 0600，每行一个值，不加引号。不要发送此文件。
- For wildcard ACME DNS-01, put your RFC 2136 values in a private file outside the archive at `/root/ownmesh-dns.env` (mode 0600). Use one unquoted value per line. Keep it private.

```text
ACME_DNS_NAMESERVER=ns.example.test:53
ACME_DNS_TSIG_KEY_NAME=ownmesh-acme
ACME_DNS_TSIG_KEY=<base64 key supplied by DNS operator>
ACME_DNS_TSIG_ALGORITHM=hmac-sha256
```

## 安装 / Install

从同一次 [Release images 工作流](https://github.com/CodeMzt/ownmesh/actions/workflows/release-images.yml)取得压缩包、校验文件、清单和镜像锁。核对提交与镜像摘要。校验和只能检查传输完整性。确认来源后，在仅 root 可写的目录中解包。使用 root 运行以下命令。预演不写入服务器状态，也不联网。

Get the archive, checksum, manifest and image lock from the same Release images workflow. Review the commit and digests independently. A checksum only detects corruption. In a root-owned private directory, run as root. Preview is offline and read-only.

```sh
sha256sum -c ownmesh-server-linux-amd64.tar.gz.sha256
tar -xzf ownmesh-server-linux-amd64.tar.gz
cd ownmesh-server
./ownmesh up --domain example.test --email ops@example.test
```

替换域名和邮箱后运行一次。按提示输入初始管理员密码。只在已核对的开发环境中使用 `--allow-unsigned`。

Replace the domain and email, then run once. Enter the initial admin password when prompted. Use `--allow-unsigned` only for a reviewed trial build.

```sh
./ownmesh up --domain example.test --email ops@example.test \
  --dns-file /root/ownmesh-dns.env --allow-unsigned --apply
```

成功时显示组网地址和私有管理台入口。等第一台设备在手边再生成凭据，选择与该设备匹配的平台。私下传送、独立核对指纹、导入后删除文件。后续设备从管理台添加。

On success, check the adopted mesh address and private console URL. Issue the first enrollment only when the recipient is ready. Match the platform, transfer privately, verify the fingerprint independently and delete the file after import. Add later devices in the console.

```sh
./ownmesh device add --config /srv/ownmesh/config/deployment.toml \
  --name work-pc --platform windows --bundle-out /root/first.json
```

## 恢复 / Recovery

- 启动中断后用同一包、域名、邮箱和 DNS 文件重试。已存在且匹配的安装沿用密码、主机身份和本地镜像。遇到配置不一致或初始化残缺时停止，检查状态，保留数据和备份密钥。
- Retry an interrupted start with identical inputs. A matching installation retains credentials, identity and cached images. Stop on a mismatch or incomplete initialization. Keep the state and backup keys.
- 出口只准备材料。完成防火墙验证和注册才可启用。分离部署、升级和恢复沿用操作手册。
- Egress is staged only. Verify the firewall and complete registration before enabling it. Follow the operations guide for split deployments, upgrades and restores.

```sh
./ownmesh doctor --config /srv/ownmesh/config/deployment.toml --security
```

[中文手册](https://github.com/CodeMzt/ownmesh/tree/main/docs/zh-CN/self-hosting) · [Operator guide](https://github.com/CodeMzt/ownmesh/tree/main/docs/self-hosting)
