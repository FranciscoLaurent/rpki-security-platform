"""RRDP（RPKI Repository Delta Protocol，RFC 8182）客户端。

负责从 RRDP 仓库下载与解析对象，供 :mod:`rpki_sync_service` 调用。

流程（RFC 8182）::

    1. GET notification.xml
       ├── session_id（仓库会话标识，变更则需全量重置）
       ├── serial（当前版本号）
       ├── snapshot_ref（全量快照 URI）
       └── delta_list（增量列表，每项含 serial/uri/hash）
    2. 比对本地 session_id 与 serial：
       ├── session_id 变更 → 下载 snapshot 全量重建
       ├── serial 连续 → 依次应用 delta
       └── serial 不连续 → 回退 snapshot
    3. 解析 snapshot.xml / delta.xml，提取 publish/withdraw/update 对象
    4. 返回对象列表（uri, type, der_bytes），由调用方落库

回退策略：RRDP 连续 3 次失败降级 rsync（RFC 8182 §3.4 建议）。

实现选择：``lxml`` 解析 XML（性能优于 xml.etree），``httpx`` 异步下载，
rsync 回退用 ``subprocess`` 调系统 rsync（Windows 需手动安装）。
"""

from __future__ import annotations

import base64
import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from lxml import etree
from structlog.stdlib import BoundLogger

from app.core.logging import get_logger

logger: BoundLogger = get_logger("app.rrdp_client")

# 默认 HTTP 超时（秒）
_DEFAULT_TIMEOUT = 60.0
# 最大重试次数（RRDP 失败后降级 rsync 的阈值）
_MAX_RRDP_FAILURES = 3
# rsync 回退时下载目录的最大保留对象数（防失控）
_MAX_RSYNC_OBJECTS = 50000


@dataclass
class RRDPNotification:
    """notification.xml 解析结果。"""

    session_id: str
    serial: int
    snapshot_uri: str
    snapshot_hash: str | None
    deltas: list[dict[str, Any]] = field(default_factory=list)
    #: 每项 delta: {"serial": int, "uri": str, "hash": str|None}


@dataclass
class RRDPObject:
    """RRDP 中提取的 RPKI 对象。"""

    uri: str
    object_type: str  # certificate/roa/manifest/crl/ghostbusters
    der_data: bytes
    hash_value: str | None = None


@dataclass
class RRDPFetchResult:
    """一次 RRDP 抓取的结果。"""

    objects: list[RRDPObject]
    session_id: str
    serial: int
    source: str  # "snapshot" / "delta" / "rsync"
    withdrawn_uris: list[str] = field(default_factory=list)


def _object_type_from_uri(uri: str) -> str:
    """根据对象 URI 后缀推断类型。"""
    lower = uri.lower()
    if lower.endswith(".cer"):
        return "certificate"
    if lower.endswith(".roa"):
        return "roa"
    if lower.endswith(".mft"):
        return "manifest"
    if lower.endswith(".crl"):
        return "crl"
    if lower.endswith(".gbr"):
        return "ghostbusters"
    return "unknown"


def _resolve_uri(base: str, ref: str) -> str:
    """将相对 URI 解析为绝对 URI。

    RRDP 中 snapshot/delta 的 URI 通常为绝对 URI（RFC 8182 §3.1），
    但部分实现可能用相对路径，此处统一处理。
    """
    if "://" in ref:
        return ref
    parsed = urlparse(base)
    base_dir = parsed.path.rsplit("/", 1)[0]
    return f"{parsed.scheme}://{parsed.netloc}{base_dir}/{ref.lstrip('/')}"


async def fetch_notification(notification_uri: str) -> RRDPNotification:
    """下载并解析 notification.xml。

    Args:
        notification_uri: notification.xml 的 URI

    Returns:
        解析结果

    Raises:
        ValueError: 解析失败或结构非法
        httpx.HTTPError: 网络错误
    """
    async with httpx.AsyncClient(timeout=_DEFAULT_TIMEOUT, follow_redirects=True) as client:
        resp = await client.get(notification_uri)
        resp.raise_for_status()
        xml_data = resp.content

    try:
        root = etree.fromstring(xml_data)
    except etree.XMLSyntaxError as e:
        raise ValueError(f"notification.xml 解析失败: {e}") from e

    ns = {"rrdp": "http://www.ripe.net/rpki/rrdp"}
    # RRDP namespace 可能缺失，回退无 namespace 解析
    def _find(elem, tag: str):
        found = elem.find(f"rrdp:{tag}", ns)
        if found is None:
            found = elem.find(tag)
        return found

    def _findall(elem, tag: str):
        result = elem.findall(f"rrdp:{tag}", ns)
        if not result:
            result = elem.findall(tag)
        return result

    if root.tag not in ("notification", "{http://www.ripe.net/rpki/rrdp}notification"):
        raise ValueError(f"非 notification 元素: {root.tag}")

    session_id = root.get("session_id")
    serial_str = root.get("serial")
    if not session_id or serial_str is None:
        raise ValueError("notification 缺少 session_id 或 serial")
    serial = int(serial_str)

    snapshot_elem = _find(root, "snapshot")
    if snapshot_elem is None:
        raise ValueError("notification 缺少 snapshot 元素")
    snapshot_uri = _resolve_uri(notification_uri, snapshot_elem.get("uri", ""))
    snapshot_hash = snapshot_elem.get("hash")

    deltas: list[dict[str, Any]] = []
    for delta_elem in _findall(root, "delta"):
        delta_serial = delta_elem.get("serial")
        delta_uri = delta_elem.get("uri")
        if delta_serial is None or delta_uri is None:
            continue
        deltas.append(
            {
                "serial": int(delta_serial),
                "uri": _resolve_uri(notification_uri, delta_uri),
                "hash": delta_elem.get("hash"),
            }
        )
    # delta 按 serial 倒序（最新在前），调用方按需取连续段
    deltas.sort(key=lambda d: d["serial"], reverse=True)

    logger.debug(
        "notification 解析完成",
        session_id=session_id,
        serial=serial,
        deltas=len(deltas),
    )
    return RRDPNotification(
        session_id=session_id,
        serial=serial,
        snapshot_uri=snapshot_uri,
        snapshot_hash=snapshot_hash,
        deltas=deltas,
    )


async def fetch_snapshot(snapshot_uri: str) -> list[RRDPObject]:
    """下载并解析 snapshot.xml，返回全部 publish 对象。

    snapshot 含仓库在某 serial 时刻的全部对象。

    Args:
        snapshot_uri: snapshot.xml 的 URI

    Returns:
        对象列表

    Raises:
        ValueError: 解析失败
    """
    async with httpx.AsyncClient(timeout=_DEFAULT_TIMEOUT, follow_redirects=True) as client:
        resp = await client.get(snapshot_uri)
        resp.raise_for_status()
        xml_data = resp.content

    return _parse_snapshot_or_delta(xml_data, expect_publish=True)


async def fetch_delta(delta_uri: str) -> tuple[list[RRDPObject], list[str]]:
    """下载并解析单个 delta.xml。

    delta 含 publish（新增/覆盖）与 withdraw（删除）操作。

    Args:
        delta_uri: delta.xml 的 URI

    Returns:
        (publish 对象列表, withdraw URI 列表)
    """
    async with httpx.AsyncClient(timeout=_DEFAULT_TIMEOUT, follow_redirects=True) as client:
        resp = await client.get(delta_uri)
        resp.raise_for_status()
        xml_data = resp.content

    objects = _parse_snapshot_or_delta(xml_data, expect_publish=True)
    withdrawn = _parse_withdraws(xml_data)
    return objects, withdrawn


def _parse_snapshot_or_delta(xml_data: bytes, expect_publish: bool) -> list[RRDPObject]:
    """解析 snapshot/delta 中的 publish 元素。"""
    try:
        root = etree.fromstring(xml_data)
    except etree.XMLSyntaxError as e:
        raise ValueError(f"snapshot/delta XML 解析失败: {e}") from e

    ns = {"rrdp": "http://www.ripe.net/rpki/rrdp"}

    def _findall(tag: str):
        result = root.findall(f".//rrdp:{tag}", ns)
        if not result:
            result = root.findall(f".//{tag}")
        return result

    objects: list[RRDPObject] = []
    for pub in _findall("publish"):
        uri = pub.get("uri")
        if uri is None:
            continue
        b64 = pub.text or ""
        try:
            der = base64.b64decode(b64.strip())
        except Exception as e:
            logger.warning("RRDP 对象 base64 解码失败", uri=uri, error=str(e))
            continue
        objects.append(
            RRDPObject(
                uri=uri,
                object_type=_object_type_from_uri(uri),
                der_data=der,
                hash_value=pub.get("hash"),
            )
        )
    return objects


def _parse_withdraws(xml_data: bytes) -> list[str]:
    """解析 delta 中的 withdraw 元素 URI 列表。"""
    try:
        root = etree.fromstring(xml_data)
    except etree.XMLSyntaxError:
        return []
    ns = {"rrdp": "http://www.ripe.net/rpki/rrdp"}
    withdraws = root.findall(".//rrdp:withdraw", ns)
    if not withdraws:
        withdraws = root.findall(".//withdraw")
    return [w.get("uri") for w in withdraws if w.get("uri")]


def select_deltas_to_apply(
    notification: RRDPNotification,
    local_serial: int | None,
) -> tuple[bool, list[dict[str, Any]]]:
    """决策：是否需要 snapshot，以及需应用哪些 delta。

    Args:
        notification: notification 解析结果
        local_serial: 本地已同步的 serial，None 表示首次同步

    Returns:
        (need_snapshot, deltas_to_apply)
        - need_snapshot=True 时 deltas_to_apply 为空，应走 snapshot
        - need_snapshot=False 时 deltas_to_apply 为从旧到新的 delta 列表
    """
    # 首次同步或 session 变更：走 snapshot
    if local_serial is None:
        return True, []

    # 本地已是最新：无需操作
    if local_serial >= notification.serial:
        return False, []

    # 找出 local_serial+1 到 notification.serial 的连续 delta
    needed_serials = range(local_serial + 1, notification.serial + 1)
    delta_map = {d["serial"]: d for d in notification.deltas}
    selected: list[dict[str, Any]] = []
    for s in needed_serials:
        if s not in delta_map:
            # delta 不连续，回退 snapshot
            logger.info(
                "RRDP delta 不连续，回退 snapshot",
                missing_serial=s,
                local_serial=local_serial,
                remote_serial=notification.serial,
            )
            return True, []
        selected.append(delta_map[s])
    # selected 当前是按 serial 升序（needed_serials 升序）
    return False, selected


async def fetch_via_rrdp(
    notification_uri: str,
    local_serial: int | None = None,
    local_session_id: str | None = None,
) -> RRDPFetchResult:
    """完整 RRDP 抓取流程（notification → snapshot/delta 决策 → 对象提取）。

    Args:
        notification_uri: notification.xml 的 URI
        local_serial: 本地已同步 serial，None 表示首次
        local_session_id: 本地 session_id，变更则强制 snapshot

    Returns:
        抓取结果

    Raises:
        ValueError: notification 解析失败
        httpx.HTTPError: 下载失败
    """
    notification = await fetch_notification(notification_uri)

    # session 变更：强制 snapshot
    if local_session_id is not None and local_session_id != notification.session_id:
        logger.info(
            "RRDP session 变更，全量 snapshot",
            old=local_session_id,
            new=notification.session_id,
        )
        local_serial = None

    need_snapshot, deltas_to_apply = select_deltas_to_apply(notification, local_serial)

    if need_snapshot:
        objects = await fetch_snapshot(notification.snapshot_uri)
        return RRDPFetchResult(
            objects=objects,
            session_id=notification.session_id,
            serial=notification.serial,
            source="snapshot",
        )

    # delta 模式：依次应用
    all_objects: list[RRDPObject] = []
    withdrawn: list[str] = []
    for delta in deltas_to_apply:
        delta_objects, delta_withdraws = await fetch_delta(delta["uri"])
        all_objects.extend(delta_objects)
        withdrawn.extend(delta_withdraws)

    return RRDPFetchResult(
        objects=all_objects,
        session_id=notification.session_id,
        serial=notification.serial,
        source="delta",
        withdrawn_uris=withdrawn,
    )


def fetch_via_rsync(rsync_base_uri: str) -> list[RRDPObject]:
    """rsync 回退：调用系统 rsync 下载仓库到临时目录并遍历。

    Args:
        rsync_base_uri: rsync 仓库 URI，如 ``rsync://rpki.apnic.net/repository/``

    Returns:
        对象列表

    Raises:
        RuntimeError: rsync 不可用或下载失败
    """
    with tempfile.TemporaryDirectory(prefix="rpki_rsync_") as tmpdir:
        try:
            subprocess.run(
                [
                    "rsync",
                    "-rtz",
                    "--delete",
                    "--no-motd",
                    "--timeout=300",
                    rsync_base_uri,
                    tmpdir + os.sep,
                ],
                check=True,
                capture_output=True,
                timeout=600,
            )
        except FileNotFoundError as e:
            raise RuntimeError("rsync 命令不可用，请安装 rsync") from e
        except subprocess.CalledProcessError as e:
            raise RuntimeError(
                f"rsync 失败: {e.stderr.decode(errors='replace')[:500]}"
            ) from e
        except subprocess.TimeoutExpired as e:
            raise RuntimeError("rsync 超时") from e

        objects: list[RRDPObject] = []
        for path in Path(tmpdir).rglob("*"):
            if not path.is_file():
                continue
            if len(objects) >= _MAX_RSYNC_OBJECTS:
                logger.warning("rsync 对象数超上限，截断", limit=_MAX_RSYNC_OBJECTS)
                break
            # 跳过非 RPKI 对象文件
            suffix = path.suffix.lower()
            if suffix not in (".cer", ".roa", ".mft", ".crl", ".gbr"):
                continue
            try:
                der = path.read_bytes()
            except OSError:
                continue
            # URI 用相对仓库根的路径表示
            rel_uri = str(path.relative_to(tmpdir)).replace(os.sep, "/")
            objects.append(
                RRDPObject(
                    uri=rel_uri,
                    object_type=_object_type_from_uri(rel_uri),
                    der_data=der,
                )
            )
    logger.info("rsync 回退完成", objects=len(objects), base=rsync_base_uri)
    return objects


async def fetch_with_fallback(
    notification_uri: str,
    rsync_base_uri: str | None = None,
    local_serial: int | None = None,
    local_session_id: str | None = None,
    max_failures: int = _MAX_RRDP_FAILURES,
) -> RRDPFetchResult:
    """带 rsync 回退的 RRDP 抓取。

    RRDP 连续失败 ``max_failures`` 次后降级 rsync。

    Args:
        notification_uri: notification.xml URI
        rsync_base_uri: rsync 仓库 URI（None 则不回退）
        local_serial: 本地 serial
        local_session_id: 本地 session_id
        max_failures: 降级阈值

    Returns:
        抓取结果（source 标记来源）
    """
    failures = 0
    last_error: Exception | None = None
    while failures < max_failures:
        try:
            return await fetch_via_rrdp(
                notification_uri, local_serial, local_session_id
            )
        except Exception as e:
            failures += 1
            last_error = e
            logger.warning(
                "RRDP 抓取失败",
                attempt=failures,
                max=max_failures,
                error=str(e),
            )

    # 降级 rsync
    if rsync_base_uri is None:
        raise RuntimeError(
            f"RRDP 连续失败 {failures} 次且未配置 rsync 回退 URI: {last_error}"
        )
    logger.warning("RRDP 降级 rsync", failures=failures, rsync=rsync_base_uri)
    objects = fetch_via_rsync(rsync_base_uri)
    # rsync 模式无 session/serial 概念，用空值占位
    return RRDPFetchResult(
        objects=objects,
        session_id="",
        serial=0,
        source="rsync",
    )


__all__ = [
    "RRDPFetchResult",
    "RRDPNotification",
    "RRDPObject",
    "fetch_delta",
    "fetch_notification",
    "fetch_snapshot",
    "fetch_via_rrdp",
    "fetch_via_rsync",
    "fetch_with_fallback",
    "select_deltas_to_apply",
]
