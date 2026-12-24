# FrpX Android 版

在 Android 上可以通过 Termux 运行 `frps` 和 `frpc`，也可以将程序集成到自己的应用中。请根据设备或模拟器的处理器架构选择对应的程序。

执行 `frps -V` 或 `frpc -V` 可查看 FrpX 版本 **1.4.5**。小写的 `-v` 显示兼容的上游 frp 版本 `0.72.1`。默认包包含 ARM64 与 x86_64 的 O3 版本。`frpx-android-arm64-min-size.zip` 仅包含 ARM64 的体积优化版，目录结构与默认包的 ARM64 部分一致。

## 包内结构

| 路径 | 说明 |
|---|---|
| `frpx-android-aarch64/frps` | 64 位 ARM 服务端 真机用 |
| `frpx-android-aarch64/frpc` | 64 位 ARM 客户端 真机用 |
| `frpx-android-x86_64/frps` | x86_64 服务端 模拟器用 |
| `frpx-android-x86_64/frpc` | x86_64 客户端 模拟器用 |

## 快速开始

推一个到设备上 加执行权限就能跑

```sh
adb push frpx-android-aarch64/frpc /data/local/tmp/frpc
adb shell chmod +x /data/local/tmp/frpc
adb shell /data/local/tmp/frpc -v
```

`-v` 应该输出裸 `0.72.1` 这一行就是兼容标识

配置文件格式与桌面版完全一样 参考同仓库 `assets/frpc.toml`

```sh
adb push frpc.toml /data/local/tmp/frpc.toml
adb shell /data/local/tmp/frpc -c /data/local/tmp/frpc.toml
```

## 注意事项

- Android 上没有 `/etc/frp` 这类目录 配置路径自己用 `-c` 给
- 非 root 设备只能监听 1024 以上的端口
- MuMu 这类 x86_64 模拟器用 `x86_64` 那套 真机用 `aarch64`
- 裸二进制后台运行会被系统回收 长期用建议放进 App 进程或者用 `nohup`

## 与桌面版的差异

内核是同一份源码 协议 加密 代理类型全部一致

唯一区别是编译目标平台的 CPU profile 与 Go execution `trace` 在 Android 上
返回结构有效的合成 pprof / Go 1.26 trace（与 Windows 一致；`go tool trace`
可正常打开，内容明确标注为 synthetic，不代表真实 Go 调度事件）。
不影响任何穿透功能。
