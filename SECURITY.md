# 安全策略

[简体中文](#安全策略) · [English](#english)

## 支持的版本

我们仅为最新发布的版本线以及默认主分支提供安全修复：

| 版本线 | 是否维护 |
| --- | --- |
| `0.3.x` / `main` | 支持安全更新 |
| `<= 0.2.x` | 仅做历史归档，请升级至最新稳定版 |

## 报告安全漏洞

如果您发现认证绕过、越权、SSRF、密文/凭据泄露、XSS 或其他安全问题，请勿在公开 Issue 中披露完整利用细节。

请通过以下私密渠道联系维护者：

1. **GitHub Security Advisories（推荐）**：在仓库的 **Security → Advisories → Report a vulnerability** 页面提交私密报告（`https://github.com/t508708/icloud-mail/security/advisories/new`）。
2. 如无法访问 GitHub Advisories，请通过项目维护者的私密渠道联系并建立安全沟通通道后，再发送技术细节。

提交报告时建议附带：
- 受影响的版本号或提交哈希；
- 最小可复现步骤与影响范围说明；
- 脱敏后的日志片段（**请务必隐去** `.env`、主密钥、管理员路径/密码、API Key、OAuth Token、Apple Cookie、真实邮箱地址与生产域名）。

我们将在收到报告后 **72 小时内** 确认受理，并在修复验证完成后与您同步披露节奏。

## 安全设计与运维参考

- 数据加密、密钥轮换、凭据隔离与邮件沙箱机制见 [安全、隐私与数据可迁移承诺](docs/SECURITY-AND-PRIVACY.md)。
- 公网反向代理、HTTPS 与 IMAPS 证书部署规范见 [公网与 HTTPS 部署指南](docs/PUBLIC.md)。
- 非公开敏感凭据严禁提交至 Git 仓库或粘贴至公开 Issue。

---

## English

### Supported Versions

Security fixes are provided for the latest release line and the default branch:

| Version | Supported |
| --- | --- |
| `0.3.x` / `main` | Supported |
| `<= 0.2.x` | End of life; please upgrade |

### Reporting a Vulnerability

If you discover an authentication bypass, authorization bug, SSRF, credential/ciphertext exposure, XSS, or any other security issue, please do not disclose exploit details in public Issues.

Use one of the following private channels:

1. **GitHub Security Advisories (Preferred)**: Submit a private report via **Security → Advisories → Report a vulnerability** (`https://github.com/t508708/icloud-mail/security/advisories/new`).
2. If you cannot use GitHub Advisories, contact the maintainer through a private channel before sharing technical details.

Please include:
- Affected version or commit SHA;
- Minimal reproduction steps and impact assessment;
- Redacted logs only (**never include** `.env`, master keys, admin paths/passwords, API keys, OAuth tokens, Apple cookies, personal email addresses, or private domains).

We aim to acknowledge reports within **72 hours** and coordinate disclosure once a fix is verified.

### Security Architecture References

- Encryption, key rotation, credential scoping, and email sandboxing: [Security, Privacy & Portability](docs/SECURITY-AND-PRIVACY.md)
- Public HTTPS / IMAPS reverse proxy setup: [Public Deployment Guide](docs/PUBLIC.md)
