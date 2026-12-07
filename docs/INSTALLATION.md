# 安装与回滚

1. 保留当前配置与节点设置的本地备份。
2. 在 Shadowrocket 配置页导入 Shadowrocket.conf，选择使用配置，首页选择可信兼容节点，路由选择配置模式。
3. 检查独立模块是否改变规则、DNS 或重写；先在隔离测试条件下禁用额外模块。
4. 按 TEST_GUIDE.md 验收；出现异常时切回原配置并重连。
5. 本配置不提供节点，不保证 Apple Intelligence 的设备或账号资格。

电脑离线校验：Python 3.10+ 执行 `python tools/validate_config.py`；Linux 可执行 `sha256sum -c SHA256SUMS`。校验值用于完整性检查，不是作者身份签名。
