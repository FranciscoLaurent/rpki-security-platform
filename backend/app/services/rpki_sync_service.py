"""RPKI 仓库同步服务。

负责 TAL 初始化、RRDP/rsync 仓库同步、RPKI 对象解析与签名链验证。

RRDP 同步通过 :mod:`rrdp_client` 实现完整的 notification/snapshot/delta 流程，
rsync 作为回退。RRDP 的 session_id 与 serial 暂存于 Redis（避免改库 schema），
支持增量 delta；session 变更或 delta 不连续时自动回退 snapshot 全量重建。

签名链验证在 :func:`validate_object_chain` 中完成：调用
:mod:`rpki_validator` / :mod:`cms_validator` 进行 CMS 真实验签，并校验资源覆盖
与撤销状态。
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.core.redis import get_redis_client
from app.core.rpki_validator import (
    check_resource_coverage,
    check_revocation,
    check_validity_period,
    parse_certificate,
    parse_crl,
    parse_manifest,
    parse_roa,
    validate_signature,
)
from app.models.rpki import (
    TAL,
    RPKIObject,
    RPKIRepository,
)
from app.schemas.rpki import TALCreate
from app.services.rrdp_client import (
    RRDPObject,
    fetch_with_fallback,
)

logger = get_logger("app.rpki_sync_service")

# Redis 中持久化 RRDP 同步状态的键前缀（session_id 与 serial）
_RRDP_STATE_KEY_PREFIX = "rpki:rrdp:state:"


def _rrdp_state_key(repository_id: int) -> str:
    """构造 RRDP 同步状态 Redis 键。"""
    return f"{_RRDP_STATE_KEY_PREFIX}{repository_id}"


async def _load_rrdp_state(
    repository_id: int,
) -> tuple[str | None, int | None]:
    """从 Redis 加载本地 RRDP 同步状态（session_id, serial）。"""
    try:
        client = get_redis_client()
    except RuntimeError:
        return None, None
    try:
        import json

        raw = await client.get(_rrdp_state_key(repository_id))
        if raw is None:
            return None, None
        data = json.loads(raw)
        return data.get("session_id"), data.get("serial")
    except Exception as e:
        logger.warning("加载 RRDP 状态失败", repository_id=repository_id, error=str(e))
        return None, None


async def _save_rrdp_state(
    repository_id: int,
    session_id: str,
    serial: int,
) -> None:
    """保存 RRDP 同步状态到 Redis。"""
    try:
        client = get_redis_client()
    except RuntimeError:
        return
    try:
        import json

        await client.set(
            _rrdp_state_key(repository_id),
            json.dumps({"session_id": session_id, "serial": serial}),
        )
    except Exception as e:
        logger.warning("保存 RRDP 状态失败", repository_id=repository_id, error=str(e))


async def init_tal(db: AsyncSession, tal_create: TALCreate) -> TAL:
    """初始化 TAL（Trust Anchor Locator）。

    创建 TAL 记录，并根据 RRDP URI 自动发现关联的 RPKI 仓库。

    Args:
        db: 异步数据库会话
        tal_create: TAL 创建参数

    Returns:
        创建的 TAL 对象
    """
    tal = TAL(
        name=tal_create.name,
        uri=tal_create.uri,
        rsync_uri=tal_create.rsync_uri,
        raw_tal=tal_create.raw_tal,
        status="active",
        sync_status="pending",
    )
    db.add(tal)
    await db.flush()

    # 根据 TAL 自动创建仓库记录。
    # 若 RRDP URI 指向 notification.xml 则用 rrdp 协议；否则（如 LACNIC 仅暴露
    # TA 证书 URL）回退 rsync 协议，用 rsync_uri 作为同步源。
    rrdp_uri = tal_create.uri or ""
    is_rrdp_notification = rrdp_uri.endswith("notification.xml")
    if is_rrdp_notification:
        protocol = "rrdp"
        repo_uri = rrdp_uri
    else:
        protocol = "rsync"
        repo_uri = tal_create.rsync_uri or rrdp_uri
    repository = RPKIRepository(
        tal_id=tal.id,
        uri=repo_uri,
        protocol=protocol,
        status="active",
        sync_status="pending",
        object_count=0,
    )
    db.add(repository)
    await db.flush()
    await db.commit()
    await db.refresh(tal)

    logger.info(
        "TAL 初始化完成",
        tal_id=tal.id,
        name=tal.name,
        repository_id=repository.id,
    )
    return tal


async def sync_repository(db: AsyncSession, repository_id: int) -> RPKIRepository:
    """同步单个 RPKI 仓库。

    根据仓库协议（RRDP 或 rsync）执行同步流程：
    1. 标记仓库为同步中
    2. 下载仓库内容（snapshot/delta 或 rsync 文件）
    3. 解析 RPKI 对象
    4. 验证签名链
    5. 更新仓库状态

    Args:
        db: 异步数据库会话
        repository_id: 仓库 ID

    Returns:
        更新后的仓库对象

    Raises:
        ValueError: 仓库不存在
    """
    stmt = select(RPKIRepository).where(RPKIRepository.id == repository_id)
    result = await db.execute(stmt)
    repository = result.scalar_one_or_none()
    if repository is None:
        raise ValueError(f"仓库 ID {repository_id} 不存在")

    # 标记为同步中
    repository.sync_status = "running"
    repository.last_error = None
    await db.flush()

    try:
        if repository.protocol == "rrdp":
            await _sync_rrdp_repository(db, repository)
        elif repository.protocol == "rsync":
            await _sync_rsync_repository(db, repository)
        else:
            raise ValueError(f"不支持的协议: {repository.protocol}")

        repository.sync_status = "success"
        repository.last_synced_at = datetime.now(UTC)
        repository.last_error = None
        logger.info(
            "仓库同步成功",
            repository_id=repository.id,
            protocol=repository.protocol,
            object_count=repository.object_count,
        )
    except Exception as e:
        repository.sync_status = "failed"
        repository.last_error = str(e)
        logger.error(
            "仓库同步失败",
            repository_id=repository.id,
            error=str(e),
            exc_info=True,
        )

    await db.flush()
    await db.commit()
    await db.refresh(repository)
    return repository


async def _sync_rrdp_repository(db: AsyncSession, repository: RPKIRepository) -> None:
    """通过 RRDP 协议同步仓库。

    流程（RFC 8182）：
    1. 加载本地 session_id/serial（Redis）
    2. 通过 :func:`rrdp_client.fetch_with_fallback` 抓取对象
       （notification → snapshot/delta 决策 → 对象提取，失败降级 rsync）
    3. snapshot 模式：清空该仓库旧对象后全量写入
    4. delta 模式：应用 publish/withdraw 增量
    5. 保存新的 session_id/serial 到 Redis
    """
    logger.info("开始 RRDP 同步", repository_id=repository.id, uri=repository.uri)

    local_session, local_serial = await _load_rrdp_state(repository.id)

    # rsync 回退 URI：从 TAL 关联的 rsync_uri 取，无则 None
    rsync_fallback_uri = await _get_rsync_fallback_uri(db, repository)

    result = await fetch_with_fallback(
        notification_uri=repository.uri,
        rsync_base_uri=rsync_fallback_uri,
        local_serial=local_serial,
        local_session_id=local_session,
    )

    if result.source == "snapshot" or result.source == "rsync":
        # 全量模式：先清空该仓库旧对象
        await _clear_repository_objects(db, repository.id)

    # 写入对象（分批 commit，每 500 条提交一次，避免长事务持锁阻塞其他请求）
    batch_size = 500
    for i, obj in enumerate(result.objects):
        await _upsert_object(db, repository.id, obj)
        if (i + 1) % batch_size == 0:
            await db.commit()
            logger.debug("RRDP 批量提交", repository_id=repository.id, committed=i + 1)

    # 处理 delta 模式的 withdraw
    for uri in result.withdrawn_uris:
        await _delete_object_by_uri(db, repository.id, uri)

    # 保存同步状态（rsync 模式无 session/serial，不更新）
    if result.source in ("snapshot", "delta") and result.session_id:
        await _save_rrdp_state(repository.id, result.session_id, result.serial)

    repository.object_count = await _count_repository_objects(db, repository.id)
    logger.info(
        "RRDP 同步完成",
        repository_id=repository.id,
        source=result.source,
        objects=len(result.objects),
        withdrawn=len(result.withdrawn_uris),
        object_count=repository.object_count,
    )


async def _sync_rsync_repository(db: AsyncSession, repository: RPKIRepository) -> None:
    """通过 rsync 协议同步仓库（直接走 rrdp_client.fetch_via_rsync）。"""
    from app.services.rrdp_client import fetch_via_rsync

    logger.info("开始 rsync 同步", repository_id=repository.id, uri=repository.uri)

    objects = fetch_via_rsync(repository.uri)

    # 全量重建
    await _clear_repository_objects(db, repository.id)
    for obj in objects:
        await _upsert_object(db, repository.id, obj)

    repository.object_count = await _count_repository_objects(db, repository.id)
    logger.info(
        "rsync 同步完成",
        repository_id=repository.id,
        objects=len(objects),
        object_count=repository.object_count,
    )


async def _get_rsync_fallback_uri(
    db: AsyncSession,
    repository: RPKIRepository,
) -> str | None:
    """获取仓库关联 TAL 的 rsync_uri 作为 RRDP 回退。"""
    if repository.tal_id is None:
        return None
    stmt = select(TAL).where(TAL.id == repository.tal_id)
    result = await db.execute(stmt)
    tal = result.scalar_one_or_none()
    return tal.rsync_uri if tal else None


async def _clear_repository_objects(db: AsyncSession, repository_id: int) -> None:
    """清空指定仓库的所有 RPKI 对象（全量重建前调用）。"""
    stmt = select(RPKIObject).where(RPKIObject.repository_id == repository_id)
    result = await db.execute(stmt)
    for obj in result.scalars().all():
        await db.delete(obj)
    await db.flush()


async def _upsert_object(
    db: AsyncSession,
    repository_id: int,
    rrdp_obj: RRDPObject,
) -> None:
    """插入或更新（按 URI）RRDP 对象。"""
    # 查找已有同 URI 对象
    stmt = select(RPKIObject).where(
        RPKIObject.repository_id == repository_id,
        RPKIObject.uri == rrdp_obj.uri,
    )
    result = await db.execute(stmt)
    existing = result.scalar_one_or_none()

    if existing is not None:
        # 更新原始数据并重新解析
        existing.raw_data = rrdp_obj.der_data
        await _refresh_parsed_fields(db, existing, rrdp_obj)
    else:
        # 走 parse_rpki_object 完整解析并写入
        await parse_rpki_object(
            db,
            object_data=rrdp_obj.der_data,
            object_type=rrdp_obj.object_type,
            repository_id=repository_id,
            uri=rrdp_obj.uri,
        )


async def _refresh_parsed_fields(
    db: AsyncSession,
    obj: RPKIObject,
    rrdp_obj: RRDPObject,
) -> None:
    """对象已存在时，重新解析并刷新字段（避免重复 parse_rpki_object 的入库逻辑）。"""
    obj.raw_data = rrdp_obj.der_data
    obj.object_type = rrdp_obj.object_type
    # 重新解析元数据
    if rrdp_obj.object_type == "certificate":
        cert_info = parse_certificate(rrdp_obj.der_data)
        if cert_info is not None:
            obj.serial_number = cert_info.serial_number
            obj.not_before = cert_info.not_before
            obj.not_after = cert_info.not_after
            obj.parsed_data = {
                "subject": cert_info.subject,
                "issuer": cert_info.issuer,
                "resources": [
                    {
                        "type": r.resource_type,
                        "start": r.start,
                        "end": r.end,
                        "prefix_length": r.prefix_length,
                    }
                    for r in cert_info.resources
                ],
            }
            obj.status = (
                "valid"
                if check_validity_period(cert_info.not_before, cert_info.not_after)
                else "expired"
            )
    elif rrdp_obj.object_type == "roa":
        vrps = parse_roa(rrdp_obj.der_data)
        obj.parsed_data = {
            "vrps": [
                {
                    "prefix": v.prefix,
                    "prefix_family": v.prefix_family,
                    "prefix_length": v.prefix_length,
                    "origin_as": v.origin_as,
                    "max_length": v.max_length,
                }
                for v in vrps
            ],
        }
        obj.status = "valid" if vrps else "invalid"
    elif rrdp_obj.object_type == "manifest":
        entries = parse_manifest(rrdp_obj.der_data)
        obj.parsed_data = {
            "entries": [
                {
                    "name": e.name,
                    "hash_algorithm": e.hash_algorithm,
                    "hash_value": e.hash_value,
                    "file_size": e.file_size,
                }
                for e in entries
            ],
        }
    elif rrdp_obj.object_type == "crl":
        revoked_serials = parse_crl(rrdp_obj.der_data)
        obj.parsed_data = {"revoked_serials": revoked_serials}

    await db.flush()


async def _delete_object_by_uri(
    db: AsyncSession,
    repository_id: int,
    uri: str,
) -> None:
    """按 URI 删除对象（delta withdraw 操作）。"""
    stmt = select(RPKIObject).where(
        RPKIObject.repository_id == repository_id,
        RPKIObject.uri == uri,
    )
    result = await db.execute(stmt)
    obj = result.scalar_one_or_none()
    if obj is not None:
        await db.delete(obj)
        await db.flush()


async def _count_repository_objects(db: AsyncSession, repository_id: int) -> int:
    """统计仓库对象数。"""
    from sqlalchemy import func

    stmt = select(func.count(RPKIObject.id)).where(
        RPKIObject.repository_id == repository_id
    )
    result = await db.execute(stmt)
    return int(result.scalar() or 0)


async def sync_all_repositories(db: AsyncSession) -> dict[str, Any]:
    """同步所有活跃仓库。

    Args:
        db: 异步数据库会话

    Returns:
        同步结果摘要，包含成功/失败仓库数与错误信息
    """
    stmt = select(RPKIRepository).where(RPKIRepository.status == "active")
    result = await db.execute(stmt)
    repositories = list(result.scalars().all())

    success_count = 0
    failed_count = 0
    errors: list[dict[str, Any]] = []

    for repo in repositories:
        try:
            await sync_repository(db, repo.id)
            success_count += 1
        except Exception as e:
            failed_count += 1
            errors.append(
                {
                    "repository_id": repo.id,
                    "uri": repo.uri,
                    "error": str(e),
                }
            )

    logger.info(
        "全部仓库同步完成",
        total=len(repositories),
        success=success_count,
        failed=failed_count,
    )

    return {
        "total": len(repositories),
        "success": success_count,
        "failed": failed_count,
        "errors": errors,
    }


async def parse_rpki_object(
    db: AsyncSession,
    object_data: bytes,
    object_type: str,
    repository_id: int | None = None,
    uri: str | None = None,
) -> RPKIObject:
    """解析 RPKI 对象并写入数据库。

    根据对象类型调用对应的解析器，提取元数据并存储原始数据与解析结果。

    Args:
        db: 异步数据库会话
        object_data: 对象的 DER 编码字节数据
        object_type: 对象类型（certificate/roa/manifest/crl/ghostbusters）
        repository_id: 所属仓库 ID
        uri: 对象 URI

    Returns:
        创建的 RPKIObject 对象
    """
    parsed_data: dict[str, Any] = {}
    serial_number: str | None = None
    signing_time: datetime | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None
    status = "valid"

    if object_type == "certificate":
        cert_info = parse_certificate(object_data)
        if cert_info is not None:
            serial_number = cert_info.serial_number
            not_before = cert_info.not_before
            not_after = cert_info.not_after
            parsed_data = {
                "subject": cert_info.subject,
                "issuer": cert_info.issuer,
                "resources": [
                    {
                        "type": r.resource_type,
                        "start": r.start,
                        "end": r.end,
                        "prefix_length": r.prefix_length,
                    }
                    for r in cert_info.resources
                ],
            }
            # 检查有效期
            if not check_validity_period(cert_info.not_before, cert_info.not_after):
                status = "expired"

    elif object_type == "roa":
        vrps = parse_roa(object_data)
        parsed_data = {
            "vrps": [
                {
                    "prefix": v.prefix,
                    "prefix_family": v.prefix_family,
                    "prefix_length": v.prefix_length,
                    "origin_as": v.origin_as,
                    "max_length": v.max_length,
                }
                for v in vrps
            ],
        }

    elif object_type == "manifest":
        entries = parse_manifest(object_data)
        parsed_data = {
            "entries": [
                {
                    "name": e.name,
                    "hash_algorithm": e.hash_algorithm,
                    "hash_value": e.hash_value,
                    "file_size": e.file_size,
                }
                for e in entries
            ],
        }

    elif object_type == "crl":
        revoked_serials = parse_crl(object_data)
        parsed_data = {
            "revoked_serials": revoked_serials,
        }

    elif object_type == "ghostbusters":
        # Ghostbusters 记录无标准结构化解析
        parsed_data = {"raw_size": len(object_data)}

    else:
        logger.warning("未知的 RPKI 对象类型", object_type=object_type)

    obj = RPKIObject(
        repository_id=repository_id,
        object_type=object_type,
        uri=uri or "",
        serial_number=serial_number,
        signing_time=signing_time,
        not_before=not_before,
        not_after=not_after,
        status=status,
        raw_data=object_data,
        parsed_data=parsed_data,
    )
    db.add(obj)
    await db.flush()
    await db.commit()
    await db.refresh(obj)

    logger.debug(
        "RPKI 对象解析完成",
        object_id=obj.id,
        object_type=object_type,
        uri=uri,
    )
    return obj


async def validate_object_chain(db: AsyncSession, object_id: int) -> dict[str, Any]:
    """验证 RPKI 对象的签名链。

    验证流程：
    1. 检查对象有效期
    2. 验证签名（占位）
    3. 检查资源范围覆盖
    4. 检查撤销状态

    Args:
        db: 异步数据库会话
        object_id: RPKI 对象 ID

    Returns:
        验证结果字典，包含 is_valid、errors 列表

    Raises:
        ValueError: 对象不存在
    """
    stmt = select(RPKIObject).where(RPKIObject.id == object_id)
    result = await db.execute(stmt)
    obj = result.scalar_one_or_none()
    if obj is None:
        raise ValueError(f"RPKI 对象 ID {object_id} 不存在")

    errors: list[str] = []
    is_valid = True

    # 1. 检查有效期
    if obj.not_before is not None and obj.not_after is not None:
        if not check_validity_period(obj.not_before, obj.not_after):
            is_valid = False
            errors.append("object_expired")
            obj.status = "expired"

    # 2. 验证 CMS 签名（ROA/Manifest 自带 EE 证书）
    if obj.object_type in ("roa", "manifest") and obj.raw_data is not None:
        try:
            if not validate_signature(None, obj.raw_data):
                is_valid = False
                errors.append("invalid_signature")
                obj.status = "invalid"
        except ValueError as e:
            is_valid = False
            errors.append(f"signature_parse_error: {e}")
            obj.status = "invalid"

    # 3. 检查资源范围覆盖（针对 ROA 对象）
    if obj.object_type == "roa" and obj.parsed_data and is_valid:
        cert_resources, roa_resources = await _gather_resource_ranges(db, obj)
        if cert_resources and roa_resources:
            if not check_resource_coverage(cert_resources, roa_resources):
                is_valid = False
                errors.append("resource_chain_error")
                obj.status = "invalid"

    # 4. 检查撤销状态（证书对象）
    if obj.object_type == "certificate" and obj.serial_number is not None and is_valid:
        crl_serials = await _get_crl_serials(db, obj.repository_id)
        if crl_serials:
            try:
                if not check_revocation(crl_serials, int(obj.serial_number)):
                    is_valid = False
                    errors.append("revoked")
                    obj.status = "revoked"
            except ValueError:
                pass

    await db.flush()
    await db.commit()

    logger.info(
        "对象签名链验证完成",
        object_id=object_id,
        is_valid=is_valid,
        errors=errors,
    )

    return {
        "object_id": object_id,
        "is_valid": is_valid,
        "errors": errors,
        "status": obj.status,
    }


async def _gather_resource_ranges(
    db: AsyncSession,
    obj: RPKIObject,
) -> tuple[list[Any], list[Any]]:
    """收集 ROA 对象的前缀资源与其签发证书的资源范围，供覆盖检查。

    ROA 的 CMS 自带 EE 证书，从 raw_data 解析出证书资源；ROA 自身前缀
    从 parsed_data 重建。两者格式对齐 :func:`check_resource_coverage` 的
    ``ResourceRange`` 入参。
    """
    from app.core.cms_validator import parse_cms, parse_resource_certificate
    from app.core.rpki_validator import ResourceRange

    cert_resources: list[Any] = []
    roa_resources: list[Any] = []

    if obj.raw_data is None:
        return cert_resources, roa_resources

    try:
        parsed_cms = parse_cms(obj.raw_data)
        cert_info = parse_resource_certificate(parsed_cms.signer_cert_der)
        for addr, prefix_len in cert_info.ipv4_resources:
            cert_resources.append(
                ResourceRange("ipv4", addr, addr, prefix_len)
            )
        for addr, prefix_len in cert_info.ipv6_resources:
            cert_resources.append(
                ResourceRange("ipv6", addr, addr, prefix_len)
            )
    except Exception as e:
        logger.warning("ROA 签发证书资源解析失败", object_id=obj.id, error=str(e))
        return cert_resources, roa_resources

    # ROA 前缀从 parsed_data 重建
    for vrp in obj.parsed_data.get("vrps", []):
        prefix = vrp.get("prefix")
        family = vrp.get("prefix_family")
        if not prefix:
            continue
        try:
            import ipaddress

            net = ipaddress.ip_network(prefix, strict=False)
            rtype = "ipv6" if family == 6 else "ipv4"
            roa_resources.append(
                ResourceRange(
                    rtype,
                    str(net.network_address),
                    str(net.broadcast_address),
                    net.prefixlen,
                )
            )
        except ValueError:
            continue

    return cert_resources, roa_resources


async def _get_crl_serials(
    db: AsyncSession,
    repository_id: int,
) -> list[int]:
    """获取仓库关联 CRL 的已撤销证书序列号列表。"""
    stmt = select(RPKIObject).where(
        RPKIObject.repository_id == repository_id,
        RPKIObject.object_type == "crl",
    )
    result = await db.execute(stmt)
    serials: list[int] = []
    for crl_obj in result.scalars().all():
        if crl_obj.raw_data is None:
            continue
        revoked = parse_crl(crl_obj.raw_data)
        serials.extend(revoked)
    return serials


async def check_sync_health(db: AsyncSession) -> dict[str, Any]:
    """检查 RPKI 同步健康状态。

    统计各仓库的同步状态，识别长时间未同步或同步失败的仓库。

    Args:
        db: 异步数据库会话

    Returns:
        健康状态字典，包含整体状态、仓库统计与异常列表
    """
    stmt = select(RPKIRepository)
    result = await db.execute(stmt)
    repositories = list(result.scalars().all())

    total = len(repositories)
    success = sum(1 for r in repositories if r.sync_status == "success")
    failed = sum(1 for r in repositories if r.sync_status == "failed")
    running = sum(1 for r in repositories if r.sync_status == "running")
    pending = sum(1 for r in repositories if r.sync_status == "pending")

    now = datetime.now(UTC)
    stale_repos: list[dict[str, Any]] = []
    for repo in repositories:
        if repo.last_synced_at is None:
            continue
        # 检查是否超过 24 小时未同步
        delta = now - repo.last_synced_at
        if delta.total_seconds() > 86400:
            stale_repos.append(
                {
                    "repository_id": repo.id,
                    "uri": repo.uri,
                    "last_synced_at": repo.last_synced_at.isoformat(),
                    "hours_since_sync": delta.total_seconds() / 3600,
                }
            )

    overall_healthy = failed == 0 and len(stale_repos) == 0

    return {
        "overall_healthy": overall_healthy,
        "total_repositories": total,
        "success_count": success,
        "failed_count": failed,
        "running_count": running,
        "pending_count": pending,
        "stale_repositories": stale_repos,
    }


async def get_tal_by_id(db: AsyncSession, tal_id: int) -> TAL | None:
    """根据 ID 获取 TAL。"""
    stmt = select(TAL).where(TAL.id == tal_id)
    result = await db.execute(stmt)
    return result.scalar_one_or_none()


async def get_repository_by_id(db: AsyncSession, repository_id: int) -> RPKIRepository | None:
    """根据 ID 获取仓库。"""
    stmt = select(RPKIRepository).where(RPKIRepository.id == repository_id)
    result = await db.execute(stmt)
    return result.scalar_one_or_none()


async def delete_tal(db: AsyncSession, tal_id: int) -> bool:
    """删除 TAL（级联删除关联仓库与对象）。

    Args:
        db: 异步数据库会话
        tal_id: TAL ID

    Returns:
        是否删除成功
    """
    tal = await get_tal_by_id(db, tal_id)
    if tal is None:
        return False

    # 软删除：标记为 disabled
    tal.status = "disabled"
    await db.flush()
    await db.commit()

    logger.info("TAL 已禁用", tal_id=tal_id)
    return True


async def list_tals(db: AsyncSession, skip: int = 0, limit: int = 50) -> list[TAL]:
    """获取 TAL 列表。"""
    stmt = select(TAL).order_by(TAL.id).offset(skip).limit(limit)
    result = await db.execute(stmt)
    return list(result.scalars().all())


async def count_tals(db: AsyncSession) -> int:
    """统计 TAL 总数。"""
    from sqlalchemy import func

    stmt = select(func.count(TAL.id))
    result = await db.execute(stmt)
    return result.scalar_one()


async def list_repositories(
    db: AsyncSession,
    tal_id: int | None = None,
    skip: int = 0,
    limit: int = 50,
) -> list[RPKIRepository]:
    """获取仓库列表。

    Args:
        db: 异步数据库会话
        tal_id: 可选的 TAL ID 过滤
        skip: 跳过记录数
        limit: 返回记录数上限
    """
    stmt = select(RPKIRepository).order_by(RPKIRepository.id)
    if tal_id is not None:
        stmt = stmt.where(RPKIRepository.tal_id == tal_id)
    stmt = stmt.offset(skip).limit(limit)
    result = await db.execute(stmt)
    return list(result.scalars().all())


async def count_repositories(db: AsyncSession, tal_id: int | None = None) -> int:
    """统计仓库总数。"""
    from sqlalchemy import func

    stmt = select(func.count(RPKIRepository.id))
    if tal_id is not None:
        stmt = stmt.where(RPKIRepository.tal_id == tal_id)
    result = await db.execute(stmt)
    return result.scalar_one()
