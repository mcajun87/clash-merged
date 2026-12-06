# v2ng-rs

Rust 重写的 Android 客户端：**UI 用 Rust(Slint)，控制面用 Rust，Kotlin 只留 VpnService 薄壳，协议栈复用 Xray/`libXray.so`。**

没有改动 `clash-merged`，也没有引入 mihomo 语义。

## 分层

| 层 | 实现 | 位置 |
|---|---|---|
| UI | Rust + Slint（Android 走 android-activity 后端） | `app/ui/main.slint`, `app/src/main.rs` |
| 控制面 | Rust：订阅解析、Xray 配置生成、并发测速、设置模型 | `crates/v2ctl/` |
| 服务壳 | Kotlin：`V2RayVpnService`、前台通知、开机自启 | `android/app/src/main/java/app/v2ng/rs/` |
| 内核 | `libXray.so`（vless/vmess/trojan/ss）+ hysteria2/tuic 走 sidecar | 待接入（从 v2rayNG 独立包取 `.so`） |

## 已验证（vm, rustc 1.100.1, xray 26.11.9）

订阅 `sub.txt`（单行 base64，4699 条 URI）：

```
input lines: 4699
parsed:      4694
failed:      5        (wireguard，两内核都不支持)
vless 2952 / vmess 799 / ss 461 / hysteria2 376 / trojan 105 / tuic 1
```

按内核归属：

- Xray 原生可用 **3922**（vless 2645 + vmess 799 + ss 373 + trojan 105）
- sidecar（hy2/tuic）**377**
- 不可用 **395**：ss 老加密 88（aes-256-cfb / rc4-md5 / aes-128-cfb，Xray 已移除）、vless 无 TLS 307（Xray 拒绝）
- `allowInsecure=1` 的节点 **390**：v2rayNG 自带的 Xray（25.x）支持，26.x 已移除该字段，接入内核时按 25.x 走

配置生成抽样校验（150 个分层抽样节点，`xray run -test`）：除上述「不可用」类别外全部 `Configuration OK`。

## 已知未完成

1. Android 启动入口（`android_main` + JNI `libv2core.so`）——下一版 APK 的阻塞项
2. `libXray.so` / `hev-socks5-tunnel.so` 装载与 tun fd 交接
3. 测速要走代理真连接（当前为 TCP 握手接近值）
4. 资源文件下载、订阅自动更新调度
