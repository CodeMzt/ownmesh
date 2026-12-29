# OwnMesh 开发指南

[English](../../development/README.md) · 简体中文

本指南面向贡献者与维护者：工具链、仓库结构、测试、构建、contracts 与向量、贡献规则，以及
诚实的里程碑/证据状态。各组件的 README 仍是该组件当前行为与测试结果的权威来源；本指南只链接
它们，不复制全文。

> **开发中。** M0.5 与 M1 已按各自范围验收。当前工作见[上线前待办](milestones-and-evidence.md)，
> 构建与实测依据见[产品验收表](../../reviews/release-readiness-v1.0.md)。

## 指南地图

| 页面 | 内容 |
|---|---|
| [环境与仓库结构](environment-and-structure.md) | 工具链与固定版本、目录归属、组件 README 链接、环境说明 |
| [测试](testing.md) | 按风险选择验证方式、各组件命令和证据规则 |
| [构建](building.md) | Web、桌面端、Android、HarmonyOS、`meshctl`、容器与发布签名状态 |
| [Contracts 与向量](contracts-and-vectors.md) | `contracts/` 布局、`tools/check_contracts.py`、`tools/vectors/build_vectors.py`、`tools/check_repo.py`、变更规则 |
| [贡献](contributing.md) | 工作流、DCO、双语文档、提交规范、评审与归属 |
| [上线前待办](milestones-and-evidence.md) | 八项完成条件、实测范围及仍缺的证据 |

## 基本规则

- **先读再运行。** 各组件命令不同（Windows 与 Linux、虚拟环境路径、可选工具链）。以组件 README
  与 `--help` 为准；不要因为设计文档提到某命令就假设它存在。
- **绝不声称未运行的测试通过了。** 在 PR 或发布工单中记录确切命令、环境与输出。缺少运行器或环境
  属于 BLOCKED 证据（[设计 14 §1.2](../design/14-delivery-roadmap.md)），绝不被豁免。
- **仓库中只允许仅测试用密钥。** `tools/vectors/build_vectors.py` 与
  `contracts/protocol/vectors/test-keys.json` 中的固定种子是公开测试材料，绝不能在部署中出现。
- **不得包含个人数据。** 示例使用 `example.test`、`100.64.0.x` 与合成设备名。绝不提交真实域名、
  主机名、订阅、token、密钥、日志或个人路径。
- **组件 README：** [contracts](../../../contracts/README.md)、[tools](../../../tools/README.md)、
  [meshctl](../../../tools/meshctl/README.md)、
  [控制面](../../../services/control-plane/README.md)、
  [主机代理](../../../services/host-agent/README.md)、
  [出口代理](../../../services/egress-agent/README.md)、
  [remote-go](../../../packages/remote-go/README.md)、
  [守卫](../../../packages/guards/README.md)、
  [桌面端](../../../apps/desktop/README.md)、
  [Web 控制台](../../../apps/web/README.md)、
  [Android](../../../apps/android/README.md)、
  [HarmonyOS](../../../apps/harmony/README.md)、
  [部署](../../../deploy/README.md)、
  [品牌](../../../design/brand/README.md)。
