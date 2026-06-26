# 常见问题（FAQ）

## 安装与启动

### Q: `make up` 报错 "POSTGRES_PASSWORD ... variable is not set"

docker-compose 要求 `POSTGRES_PASSWORD` 环境变量。在 `deploy/` 下创建 `.env`：
```
POSTGRES_PASSWORD=你的强密码
```
或用 demo 配置（已内置弱密钥）：`make demo-up`。

### Q: 后端启动报 "生产安全校验失败，拒绝启动"

非 DEBUG 模式下默认密钥会触发校验（`validate_production_secrets`）。设置环境变量覆盖：
```
DEBUG=false
SECRET_KEY=$(openssl rand -hex 32)
DEFAULT_ADMIN_PASSWORD=你的强密码
```
开发态设 `DEBUG=true` 跳过校验。

### Q: 端口被占用（8000/5173/8080/5432）

- 后端默认 8000，前端 5173，demo 前端 8080，PostgreSQL 5432（demo 用 5433 避免冲突）
- 修改 `Makefile` 端口或 `docker-compose` 端口映射

### Q: Windows 下 asyncio 信号处理报错

Windows ProactorEventLoop 不支持 `add_signal_handler`，平台已自动降级（记录 debug 日志后忽略），不影响功能。BMP/RTR/RIS Live 在 Windows 可正常运行。

## 数据采集

### Q: RIS Live 连接后收不到消息

- 检查网络能否访问 `wss://ris-live.ripe.net`
- 订阅前缀需是全球被宣告的真实前缀（如 `1.1.1.0/24`），冷门前缀流量少
- 验证脚本：`python -m app.scripts.ris_live_livecheck --prefix 1.1.1.0/24 --max 5`

### Q: RRDP 同步失败 / 404

5 RIR 的 RRDP URI 已修正为 `rrdp.<rir>.net/notification.xml`。若仍失败：
- 检查网络能否访问对应 RIR
- LACNIC 无标准 RRDP notification，自动走 rsync 回退（需系统装 rsync）
- 验证脚本：`python -m app.scripts.rrdp_cms_livecheck --rrdp https://rrdp.apnic.net/notification.xml`

### Q: ClickHouse / Kafka 未启动，平台能用吗？

能。lifespan 设计为降级运行：任一基础设施失败仅 warning 不阻塞启动。BGP 历史落盘（ClickHouse）与事件流（Kafka）不可用时，核心 CRUD、检测、告警落 PostgreSQL 仍可用。完整功能建议启动全部基础设施。

### Q: RouteViews MRT 解析很慢

单日 RIB（~100MB）用 mrtparse 解析约需数分钟（5k 条/s）。这是纯 Python 解析的性能上限。如需更快，可改用 bgpkit-parser（C 绑定，需 Linux）。

## RPKI 验签

### Q: CMS 验签为什么用 signedAttrs 的 SET (0x31) tag 而非 IMPLICIT [0] (0xA0)？

RFC 5652 §5.4 规定：签名计算时 signedAttrs 用 SET OF (0x31) 编码，而非其在 SignerInfo 中出现的 IMPLICIT [0] (0xA0) tag。asn1crypto 的 `.dump()` 产出 0xA0，故验签时需重建为 0x31。这是 RPKI CMS 验签的关键细节，详见 `backend/app/core/cms_validator.py`。

### Q: mTLS 为什么启用后拒绝连接？

RTR 引擎当前基于裸 TCP，未接入 TLS 传输层。为避免"启用 mTLS 即受保护"的虚假安全感，`mtls_enabled=True` 时 `check_mtls` 会拒绝连接并告警，而非静默放行。mTLS 完整实现（SSLContext + CA 证书链校验）在路线图中。

## 部署

### Q: 生产部署用哪个 compose？

- `deploy/docker-compose.yml`：仅基础设施（开发）
- `deploy/docker-compose.prod.yml`：生产（强密钥 + 全栈），需配 `.env.production`
- `deploy/docker-compose.demo.yml`：一键体验（弱密钥 + 样例数据，**禁用于生产**）

### Q: 多副本部署如何避免重复采集/同步？

- 任务调度器用 Redis `SET NX EX` 分布式锁，同一 job 只在一个副本执行
- BGP 采集器/RTR 引擎用 `runtime_state` 启动锁互斥
- Kafka 消费者靠 consumer group 自动 rebalance 分区

### Q: Kubernetes 部署清单在哪？

`deploy/k8s/`，含 Deployment/Service/Ingress/HPA/PDB/Canary。生产建议接 External Secrets + Vault 管理密钥（替换 `secrets.yaml` 的 PLACEHOLDER）。

## 开发

### Q: mypy 报很多错误

mypy strict 门槛较高，CI 中当前为非阻塞（`continue-on-error`）。逐步修复中。新代码请尽量带完整类型注解。

### Q: 如何运行单个测试

```bash
cd backend && pytest tests/test_cms_validator.py::test_verify_cms_signature_valid -v
```

### Q: 数据库迁移能回改吗？

不能。0001-0010 为既有迁移，新变更生成 `0011+` 新迁移，不回改历史。用 `make migrate-create m="消息"` 生成。
