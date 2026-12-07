# Shadowrocket-SiriAI

> 安全优先、隐私保护、独立运行。源于探索，归于分享。

作者：KangShell | v1.0.0-rc.1（内部审核候选版，暂勿公开） | [English](README_EN.md)

本项目源于作者对 Apple Intelligence 与 Siri AI 的长期抓包分析、网络研究及实际使用经验，希望免费分享研究成果，让有相同需求的人少走弯路。

- Siri AI、Apple 中继与 ChatGPT 精细化分流，保留常规 Apple 服务的直连策略。
- 单文件静态规则，无远程 RULE-SET；不配置 MITM 或 URL 重写。
- 不绑定节点服务商；用户自行提供可信兼容节点。
- 代理 DNS 使用 DoH；节点不支持 UDP 时拒绝代理 UDP。

配置不改变服务资格、账号地区或设备限制，也不是全局防泄漏方案。系统 DNS、局域网排除、GeoIP、IPv6 和节点故障均有边界。请阅读 [安装](docs/INSTALLATION.md)、[安全审计](docs/AUDIT_REPORT.md)、[测试](docs/TEST_GUIDE.md) 和 [来源](docs/SOURCES.md)。

本项目计划永久免费，不出售节点，不收集用户数据。当前授权审查未完成，尚未授予开源许可证，不得将候选包视为正式开源版本。
