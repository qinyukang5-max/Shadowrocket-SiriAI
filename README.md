# Shadowrocket-SiriAI

> 安全优先、隐私保护、独立运行。源于探索，归于分享。

作者：KangShell | v1.1.1 / v1.2.1-test | [English](README_EN.md)

本项目源于作者对 Apple Intelligence 与 Siri AI 的长期抓包分析、网络研究及实际使用经验，希望免费分享研究成果，让有相同需求的人少走弯路。

- Siri AI、Apple 中继与 ChatGPT 精细化分流，保留常规 Apple 服务的直连策略。
- 单文件静态规则，无远程 RULE-SET；不配置 MITM 或 URL 重写。
- 不绑定节点服务商；用户自行提供可信兼容节点。
- 代理 DNS 使用 DoH；节点不支持 UDP 时拒绝代理 UDP。

配置不改变服务资格、账号地区或设备限制，也不是全局防泄漏方案。系统 DNS、局域网排除、GeoIP、IPv6 和节点故障均有边界。请阅读 [安装](docs/INSTALLATION.md)、[安全审计](docs/AUDIT_REPORT.md)、[测试](docs/TEST_GUIDE.md) 和 [来源](docs/SOURCES.md)。

本项目计划永久免费，不出售节点，不收集用户数据。

## v1.2.1 三节点分流测试版（2026-12-11）

[下载配置](Shadowrocket-SiriAI-v1.2.1-ThreeNodes-test.conf) · 原 v1.1.1 单节点版本继续保留。

| 策略组 | 示例节点名称 | 业务 |
|---|---|---|
| SiriAI | 洛杉矶自用 | Siri、Apple 中继相关服务 |
| HY2 | US-HY2 | ChatGPT、Claude、Gemini、Grok、YouTube、TikTok、X、Telegram、GitHub 等指定业务 |
| Global | 美国洛杉矶-2053 | 其他海外业务及 FINAL 兜底 |
| DIRECT | 无 | 原有国内及直连例外 |

新增三个固定 SELECT 策略组，按连接规则独立调度，无负载均衡、链式代理或自动故障切换。v1.2.1 将 TikTok 的 26 条专项规则由 Global 调整至 HY2，保留原 DNS、IPv6 和其他规则。

### 使用方法

1. 备份原配置，导入新版并启用，全局路由选择「配置」。
2. 自行提供可信节点，在代理分组中将三个策略组绑定到自己的节点；示例名称必须与本地节点一致，或修改配置中的名称。协议并非策略组的强制限制。
3. 检查代理日志及实际访问情况。节点故障时需手动处理。

### 测试情况与限制

作者在 iPhone 上确认三个策略组正确绑定，ChatGPT 正常使用、Telegram 视频播放正常、Siri 成功调用 ChatGPT；日志确认 TikTok、Apple 中继及海外兜底规则匹配。日志中的规则注释不等同于独立的出口抓包验证。

- Siri 与 ChatGPT 共用域名可能走 HY2，无法保证应用级完全隔离。
- 部分 Apple 裸 IP 的 UDP 请求命中 Global，具体用途尚未确认。
- DNS 的 #proxy 仍可能受首页节点选择影响；直连使用系统 DNS。
- 同一 VPS 上的多个协议共享服务器带宽；本配置不提供带宽聚合。
- 尚未完成长期稳定性、所有应用及不同网络环境的全面测试。本版本为测试版，不改变服务资格或地区政策，不提供节点或账号。
