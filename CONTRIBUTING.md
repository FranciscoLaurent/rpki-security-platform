# 贡献指南

感谢你对 RPKI 网络安全管理平台的关注！本文档说明如何参与贡献。

## 开发环境搭建

```bash
# 1. 克隆仓库
git clone <repo-url>
cd RPKI_software

# 2. 启动基础设施（PostgreSQL/Redis/Kafka/ClickHouse）
cp deploy/env.production.example deploy/.env  # 按提示填写密码
make up

# 3. 后端
cd backend
pip install -e ".[dev]"
make migrate

# 4. 前端
cd ../frontend
npm install
```

详见 [README 快速开始](README.md#快速开始) 与 [CLAUDE.md](CLAUDE.md)。

## 开发工作流

1. **Fork & 分支**：从 `main` 拉取，新建分支 `feat/xxx` 或 `fix/xxx`
2. **编码**：遵守下方代码风格
3. **测试**：确保 `make lint` 与 `make test` 通过
4. **提交**：使用 Conventional Commits 格式
5. **PR**：提交 PR 至 `main`，描述变更与测试方式

## 提交规范（Conventional Commits）

```
<type>: <description>

<可选 body>
```

类型：`feat`（新功能）、`fix`（修复）、`refactor`（重构）、`docs`（文档）、`test`（测试）、`chore`（杂项）、`perf`（性能）、`ci`（CI）。

示例：`feat: 实现 RRDP delta 增量同步`、`fix: 修正 APNIC RRDP notification URI`。

## 代码风格

### 后端（Python）

- **格式化**：`black`（line-length 100）
- **检查**：`ruff`（E/W/F/I/B/C4/UP/N/SIM）+ `mypy` strict
- **类型注解**：所有函数签名必须带类型注解
- **注释**：默认中文，面向小白友好

```bash
cd backend
make format-backend    # ruff --fix + black
make lint-backend      # ruff + black --check + mypy
```

### 前端（TypeScript）

- **ESLint**：`--max-warnings 0`
- **Prettier** 格式化
- TypeScript strict 模式

```bash
cd frontend
npm run lint
npm run typecheck
```

## 测试

- 后端：`pytest`，`asyncio_mode = "auto"`，AAA 模式，目标覆盖率 80%+
- 新功能须附带测试
- 运行单个测试：`cd backend && pytest tests/test_xxx.py::test_name -v`

## 数据库迁移

新增模型变更生成新迁移，**不回改已有迁移**（0001-0010）：

```bash
make migrate-create m="新增 xxx 表"
make migrate
```

## 报告问题

- 普通缺陷与功能建议：[GitHub Issues](../../issues)
- **安全漏洞**：请勿公开 issue，按 [SECURITY.md](SECURITY.md) 私密报告

## 行为准则

参与贡献即表示同意遵守 [行为准则](CODE_OF_CONDUCT.md)。请保持尊重与友善。
