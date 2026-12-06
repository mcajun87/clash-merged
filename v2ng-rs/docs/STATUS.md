# 状态

引擎（`crates/v2ctl`）已在 vm 上以真实订阅验证：

- 解析 4699 -> 4694（5 条 wireguard 不支持）
- Xray 原生可用 3922，sidecar（hy2/tuic）377，不可用 395（ss 老加密 88、vless 无 TLS 307）
- 配置生成抽样 150 节点，`xray run -test` 除上述类别外全 OK

待办：Android 启动入口（android_main + libv2core.so）、内核 .so 装载、tun fd 交接、真连接测速。
