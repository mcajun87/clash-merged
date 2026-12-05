# clash-merged

桌面端用 **Clash Verge Rev** 的界面当基座，Android 用 **FlClash**，上游源码一行不改地拉下来，用 patch + overlay 叠加我们加的功能。外观、布局、交互全部沿用原版，只补功能。

## 结构

```
clash-merged/
├── upstream.json                 # 上游仓库 / 分支 / commit 锁定
├── patches/desktop/*.patch       # 改上游已有文件
├── overlay/desktop/              # 纯新增文件，覆盖进上游
├── overlay/android/
├── scripts/apply.sh              # clone → git apply → 覆盖 overlay
└── .github/workflows/build.yml
```

`desktop/`、`android/` 由 `apply.sh` 生成，已在 `.gitignore` 里。

## 锁定版本

| 端 | 上游 | 分支 | commit |
| --- | --- | --- | --- |
| 桌面 | `clash-verge-rev/clash-verge-rev` | `main` | `fc6503c` |
| Android | `chen08209/FlClash` | `main` | `deba70d` |

锁 commit 不跟 HEAD：补丁按行号落，上游一动就冲突。

## 桌面已完成：WSL 代理桥（后端）

`overlay/desktop/src-tauri/src/cmd/`：

- `wsl_logic.rs` — 纯逻辑，不依赖 tauri 与 Windows API：UTF-16LE 解码、`wsl -l -q` 输出清洗、`.wslconfig` 的 `networkingMode` 判定、`ipconfig` 里 `vEthernet (WSL)` 的 IPv4 提取、代理脚本生成、写/删/自检命令、mirrored 与 NAT 的主机地址决策。9 条单测。
- `wsl.rs` — 四个 `#[tauri::command]`：`wsl_status`、`wsl_enable`、`wsl_disable`、`wsl_check`。用 `-u root` 写 `/etc/profile.d/clash-verge-proxy.sh`，切换发行版时清掉其它发行版留下的脚本。
- `patches/desktop/0001-register-wsl-commands.patch` — 在 `cmd/mod.rs` 注册模块、在 `ipc.rs` 的 `collect_commands!` 挂上四个命令。

单测已验证：`cargo test --lib wsl` → 9 passed。

还没接的：前端页面与 `window.api` 契约类型（Verge 用 specta 生成 contract，要连 `pnpm gen:contract` 一起跑）；侧栏 tab 与 i18n key。硬塞一个没生成契约的页面会被 `pnpm typecheck` 和 `arch:check` 拦下，所以留到下一刀。

## 本地验证

```bash
# 离线调试：用已有上游工作树，跳过 clone
LOCAL_DESKTOP_DIR=/path/to/clash-verge-rev ./scripts/apply.sh desktop

# Rust 单测
cargo test --manifest-path desktop/src-tauri/Cargo.toml --lib wsl
```

## CI

`workflow_dispatch` 的 `target` 选 `desktop` / `android` / `all`。桌面依次跑 `pnpm install` → `pnpm typecheck` → `cargo test --lib wsl` → `pnpm build`，产物是 NSIS 安装包与 MSI；Android 跑 `flutter analyze` → `dart tool/package.dart android`，产物是 APK。任一门禁不过就不出包。

打 `v*` tag 时把安装包和 APK 汇总成一个 Release。

## 下一个里程碑

1. **桌面 UI 接线** — `src/services/wsl.ts` + `src/pages/wsl.tsx` + `_navigation` 注册 + 中英文 locale，再跑 `pnpm gen:contract` 与 `pnpm i18n:types`。
2. **真·下载测速** — Rust 侧对每个节点起临时 mihomo、下 25 MB、8 秒窗口算 MB/s；页面按速度排序、可中断。
3. **订阅格式兼容** — Base64/URI 与 sing-box JSON 转 mihomo YAML，接在 profile 导入判定之前。

## 说明

WSL 走 NAT 时要求内核开了 `allow-lan`，这是 mihomo 侧的限制，UI 会提示并给跳转入口。代理软件的使用受所在地法律法规约束，请自行确认合规。
