# ADR-0005 · Web/桌面前端技术栈与双语 i18n

状态：已采纳（2026-12）

## 背景

现有 React 19 + Vite UI 已符合期望的沉稳 warm-orbit 方向，但缺少路由、服务端状态管理、
组件边界、样式约束和 i18n；Web 首次加载会拉入仅 Tauri 使用的代码；服务端状态轮询导致整棵
组件树重新渲染。所有者要求文档和 UI 均为双语（英文 + 简体中文）。

## 决策

- Web 与桌面内嵌 UI 保持 **React 19 + Vite + TypeScript**。
- 添加 **TanStack Router**（Web 使用 browser history，Tauri 使用 hash/memory）以支持深链、
  前进/后退和路由级代码分割；添加 **TanStack Query** 用于服务端状态、变更、缓存以及感知
  可见性的重新验证。
- 保持 **CSS Modules + 由 `contracts/design/tokens.json` 生成的 CSS 自定义属性**；不引入
  运行时 CSS-in-JS，也不进行全局工具类框架重写。
- 对覆盖层/combobox 使用可访问的无头基础组件（Radix UI 或 React Aria），以替代脆弱的手写
  行为；已校验的现有基础组件迁移到 UI 套件 API 之后。
- 使用 **i18next + react-i18next**，提供 `en` 和 `zh-CN` 目录、`Intl` 格式化器，语言偏好
  持久化并以系统语言为默认，且无硬编码的用户可见字符串。在逻辑消息键 + 占位符层面检查
  一致性，复数形式符合语言区域（en `_one/_other`，zh `_other`）；测试零/一/多夹具。共享
  术语表位于 `contracts/i18n`。
- 实时流量隔离在带选择器订阅的外部 store 中；Web 以 SSE 为主，桌面通过 Tauri 适配器轮询；
  `@tauri-apps/api` 仅在桌面适配器中动态导入，绝不进入 Web 入口依赖图。
- Stylelint 和构建断言强制令牌使用、功能 CSS 中不使用原始十六进制颜色以及 bundle 预算。

## 后果

- 路由级加载状态和 mock 夹具取代临时的 `useState` 页面切换。
- 视觉方向（A/B/C）记录在 ADR-0008 中；令牌和组件规范随之调整。
- router/query/i18n 使 bundle 预算略有增加，但在从 Web 移除桌面 chunk 后，首屏 JS 仍低于
  110 KiB gzip。
