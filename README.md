# Sekai Xray / Naive 管理脚本（v8）

单文件 Debian/Ubuntu 管理脚本，支持：
- **Xray 与 NaiveProxy 分端口共存**（REALITY RAW Vision / REALITY XHTTP / CF XHTTP TLS + 原版 NaiveProxy Caddy）
- **Xray 多用户与月度双向流量配额**：本机回环 `StatsService` + `HandlerService` + `systemd timer`，超额即刻热踢出（不影响其他用户），按账单日（默认每月 1 号）自动清零并热恢复
- **安全与运维**：固定版本供应链、原子替换、按服务隔离备份与一键恢复（`sekai restore`）、出站 IP 优先级、UFW/证书/BBR 只读诊断

## VPS 一键下载并运行

```bash
curl -fsSL https://raw.githubusercontent.com/jantian3n/sekai-script/main/sekai.sh -o /tmp/sekai.sh && sudo bash /tmp/sekai.sh
```

> 首次运行会自动安装为 `/usr/local/bin/sekai`，之后直接在终端输入 `sekai` 即可打开管理面板。
> 如需更新到最新版脚本，重新执行上面同一行命令即可平滑覆盖 `/usr/local/bin/sekai`。

从 v8.0.1 起，Naive Caddy 的编译缓存和 Go 工具链下载包使用 `/var/tmp` 下的独立目录，操作结束后自动清理。编译前可用 `df -h /var/tmp` 查看可用空间。

## 常用命令

```bash
sekai                         # 打开交互管理面板
sekai users                   # 查看 Xray 多用户与本月双向流量进度
sekai user add friend1 50     # 新增朋友用户（每月 50 GB 双向流量）并生成专属链接与二维码
sekai user link friend1       # 查看指定用户的分享链接与二维码
sekai user quota friend1 100  # 修改用户月配额（0 表示不限）
sekai user reset friend1      # 清零某用户（或 all）本月流量并恢复超额暂停状态
sekai user disable friend1    # 手动停用用户（即时生效）
sekai user enable friend1     # 手动启用用户
sekai user del friend1        # 删除用户
sekai quota-day 15            # 设置每月流量重置日（1-28，对齐 VPS 账单日）
sekai link [xray|naive]       # 查看分享链接
sekai modify [xray|naive]     # 快速修改端口 / REALITY 目标 / 出站优先级
sekai status                  # 查看服务状态
sekai doctor                  # 只读诊断
sekai restore                 # 从历史备份一键恢复
```
