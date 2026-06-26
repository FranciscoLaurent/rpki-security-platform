# 安全策略

## 报告漏洞

RPKI 网络安全管理平台重视安全。若你发现安全漏洞，请按以下方式私密报告，**请勿公开提交 GitHub Issue**：

- **首选**：使用 [GitHub Security Advisory](../../security/advisories/new) 的 "Report a vulnerability" 功能
- **备选**：发送邮件至项目维护者（通过 GitHub 个人资料页获取联系方式）

报告时请包含：

- 漏洞类型与受影响组件（文件路径/端点）
- 复现步骤（最小化 PoC）
- 影响评估
- 建议的修复方案（可选）

## 响应 SLA

- **确认收到**：3 个工作日内
- **初步评估**：7 个工作日内
- **修复发布**：根据严重程度，高危 30 天内、中危 90 天内

## 适用范围

以下情形属于安全漏洞：

- 认证/授权绕过（JWT、API Key、RBAC、租户隔离）
- 注入漏洞（SQL 注入、命令注入、XSS）
- 密码学缺陷（CMS 验签、字段加密、密钥管理）
- 路径遍历、SSRF、不安全的反序列化
- 敏感信息泄露

以下不属于安全漏洞（请提交普通 Issue）：

- 已知第三方依赖漏洞（请报告依赖项）
- 仅在 DEBUG 模式下可复现的问题
- 社会工程学攻击
- 拒绝服务（除非有明确缓解措施可加）

## 安全配置提醒

部署时**必须**覆盖以下默认值（开发态占位，生产不安全）：

- `SECRET_KEY`：JWT 签名密钥，用 `openssl rand -hex 32` 生成
- `DEFAULT_ADMIN_PASSWORD`：初始超管密码
- `ENCRYPTION_KEY` / `FIELD_ENCRYPTION_KEY`：Fernet 字段加密密钥
- `POSTGRES_PASSWORD` / `REDIS_PASSWORD` / `CLICKHOUSE_PASSWORD`：基础设施密码

非 DEBUG 模式下，若 `SECRET_KEY` 或 `DEFAULT_ADMIN_PASSWORD` 仍为默认值，应用将拒绝启动。详见 [部署指南](docs/deployment-guide.md)。

## 致谢

感谢负责任披露的安全研究者。已修复的漏洞将在 CHANGELOG 中致谢（除非报告者要求匿名）。
