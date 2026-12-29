# 构建

[English](../../development/building.md) · 简体中文

按产物选择构建入口。构建结果、文件摘要和剩余验证统一记在[发布验收表](../../reviews/release-readiness-v1.0.md)。

## Web 控制台

在 [apps/web](../../../apps/web/README.md) 执行 `npm ci`、`npm run build`，生成 `apps/web/dist`。构建会生成设计令牌和翻译并检查体积。Caddy 镜像从源码构建控制台，只在组网内的管理站点提供静态资源。

## 桌面端（Windows、Linux）

在 [apps/desktop](../../../apps/desktop/README.md) 先执行 `npm --prefix ../web ci` 与 `npm --prefix ../web run prebuild`，再执行 `npm ci` 与 `npm run build`。这一步生成界面资源。原生外壳见 [Tauri 构建说明](../../../apps/desktop/src-tauri/README.md)，安装包见[桌面打包工作流](../../../.github/workflows/desktop-package.yml)。试用独立组网时核对安装包内的组网引擎和许可。

被控电脑还需要同一提交的 `ownmesh-host-unsigned-<提交号>` 产物。它包含 Windows 和 Linux 的 amd64 主机包及校验和。也可用 Go 1.24.5，在仓库根目录执行 `python services/host-agent/tools/package_host.py --out <输出目录>`。解压后按[主机安装指南](../../../services/host-agent/INSTALL.md)操作。

## 移动端

### Android

按 [Android 构建说明](../../../apps/android/README.md) 准备 SDK、JNI 与 libbox。在 `apps/android` 执行 `./gradlew -PownmeshNative=full :app:assembleRelease`。联调用含 SSH 和 VPN 的 arm64 包。分别记录下载大小与解压后占用。

### HarmonyOS

按[鸿蒙构建说明](../../../apps/harmony/README.md)使用 DevEco。标准 HAP 只加载引导验签器。独立 arm64 试用工程可加入 VPN 和 HUKS 远控库。调试签名仅用于设备联调，签名配置保留在仓库外。

## `meshctl` 与容器镜像

从仓库根执行 `python tools/release/build_meshctl_pyz.py --out dist/release/meshctl.pyz`，依赖见 [meshctl](../../../tools/meshctl/README.md)。使用和出口服务匹配的版本。部署需要真实镜像摘要，`deploy/images.lock.example.toml` 仅用于演示。

## 未签名 GHCR 镜像发布 workflow（M0.5）

`.github/workflows/release-images.yml` 仅手动触发（`workflow_dispatch`），使用固定
`docker/setup-buildx-action`、固定 buildx 版本与 BuildKit 镜像摘要，构建并发布四个未签名镜像：
`ghcr.io/codemzt/ownmesh-control-plane`、`ghcr.io/codemzt/ownmesh-caddy`、
`ghcr.io/codemzt/ownmesh-egress`（dataplane）与 `ghcr.io/codemzt/ownmesh-overlay`；Headscale
不重建/镜像，只记录上游 `docker.io/headscale/headscale` 索引摘要。流程使用提交时间的
`SOURCE_DATE_EPOCH`、revision/source 标签、`--provenance=false --sbom=false` 与
`rewrite-timestamp=true,oci-mediatypes=true`，每个镜像在两个全新 builder 上构建两次（第二次
`--no-cache`）并比较 manifest/config 摘要；egress core 作为内部 OCI layout 命名上下文构建、不推送；
推送按 digest 并只用 `imagetools inspect` 验证后打 `sha-<12>` 标签（不使用移动标签）。产物为
`release-manifest.json`（`status: unsigned-m0.5`，未签名、无 SBOM/溯源）与
`images.lock.toml`（`status = "release-unsigned"`, `resolved = true`，严格校验接受但有独立的
unsigned-release `CFG092` 警告、无错误）。普通 CI 不触发发布。真实镜像的冷启动记录见 [R14](../../reviews/r14-ghcr-cold-start-evidence.md)。

独立 Linux 主机可用 `python3 tools/release/rebuild-compare.py --manifest release-manifest.json
--lock images.lock.toml` 在同一 commit 的全新 builder 上以相同参数重建并比较摘要；R9 比较仅为
信息性（`python3 tools/release/r9-compare.py --kind <control-plane|caddy|egress|overlay>
--image <ghcr-ref@digest> --r9-tar <r9.oci.tar>`），不在 CI 运行。R9 使用 classic builder，摘要
不保证与 buildx OCI 输出一致。

## 发布产物与签名

构建时保留提交、工具版本和校验和。对照[产物分类与签名要求](../../reviews/release-readiness-v1.0.md)标明未签名包。清单离线签名，私钥不进源码或 CI。

## 延伸阅读

- [设计 12 · 质量、测试与发布](../design/12-quality-testing-release.md)
- [设计 13 · 开源治理与发布工程](../design/13-open-source-governance.md)
- [ADR-0010 · 发布签名托管](../adr/0010-release-signing-custody.md)
- [security/README.md](../../../security/README.md)
