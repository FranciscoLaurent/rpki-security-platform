"""RouteViews MRT 文件采集器。

从 RouteViews 项目下载并解析 MRT（Multi-Threaded Routing Toolkit，RFC 6396）
格式的 BGP RIB 快照与 UPDATE 文件。

参考资源：
- RouteViews: http://www.routeviews.org/
- MRT 格式: RFC 6396
- 解析库: mrtparse（纯 Python，无 C 绑定，Windows/Linux 一致）

文件命名规则：
- RIB: ``rib.{YYYYMMDD}.{HHMM}.bz2``（每小时一个）
- UPDATE: ``updates.{YYYYMMDD}.{HHMM}.bz2``（每 15 分钟一个）
"""

from __future__ import annotations

import os
import re
import tempfile
from datetime import date, datetime
from pathlib import Path
from typing import Any

import httpx
from structlog.stdlib import BoundLogger

from app.core.logging import get_logger
from app.services import bgp_parser

logger: BoundLogger = get_logger("app.routeviews_collector")

# RouteViews MRT 文件基础 URL
DEFAULT_ROUTEVIEWS_BASE_URL = "http://archive.routeviews.org"

# 默认下载超时（秒）
_DEFAULT_TIMEOUT = 120.0

# MRT 类型常量（与 mrtparse.MRT_T 对齐）
_MRT_TABLE_DUMP_V2 = 13
_MRT_BGP4MP = 16

# TABLE_DUMP_V2 子类型（RIB）
_TD_V2_RIB_IPV4 = 2
_TD_V2_RIB_IPV6 = 4

# BGP4MP 子类型
_BGP4MP_STATE_CHANGE = 0
_BGP4MP_MESSAGE = 1

# BGP 属性类型
_ATTR_AS_PATH = 2
_ATTR_NEXT_HOP = 3
_ATTR_COMMUNITIES = 8
_ATTR_AS4_PATH = 18
_ATTR_AS4_AGGREGATOR = 18

# 常见 RouteViews 采集器列表
COMMON_COLLECTORS = [
    "route-views2",
    "route-views3",
    "route-views4",
    "route-views5",
    "route-views6",
    "route-views.amsix",
    "route-views.chicago",
    "route-views.eqix",
    "route-views.flix",
    "route-views.gorex",
    "route-views.isc",
    "route-views.kixp",
    "route-views.linx",
    "route-views.napafrica",
    "route-views.nwax",
    "route-views.phoix",
    "route-views.saopaulo",
    "route-views.sfmix",
    "route-views.soxrs",
    "route-views.sydney",
    "route-views.telxatl",
    "route-views.wide",
]

# 匹配目录列表中的 bz2 文件链接
_MRT_FILE_RE = re.compile(r'href="([^"]+\.(?:bz2|gz))"', re.IGNORECASE)


class RouteViewsCollector:
    """RouteViews MRT 文件采集器。

    支持下载与解析 RouteViews 项目的 MRT 格式 BGP 数据文件，
    包括 RIB 快照（每小时生成）与 UPDATE 流（每 15 分钟一个文件）。
    """

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        """初始化 RouteViews 采集器。

        Args:
            config: 配置字典，支持以下键：
                - ``base_url``: RouteViews 归档基础 URL
                - ``download_dir``: MRT 文件下载目录（None 则用临时目录）
                - ``collectors``: 订阅的采集器列表
                - ``timeout``: HTTP 下载超时（秒）
        """
        self._config = config or {}
        self._base_url: str = self._config.get("base_url", DEFAULT_ROUTEVIEWS_BASE_URL)
        self._download_dir: str | None = self._config.get("download_dir")
        self._collectors: list[str] = self._config.get("collectors", ["route-views2"])
        self._timeout: float = self._config.get("timeout", _DEFAULT_TIMEOUT)

    async def list_mrt_files(
        self,
        collector: str,
        target_date: date,
        file_type: str = "rib",
    ) -> list[dict[str, Any]]:
        """列出指定采集器与日期的 MRT 文件。

        RouteViews 文件命名规则：
        - RIB: ``rib.{YYYYMMDD}.{HHMM}.bz2``
        - UPDATE: ``updates.{YYYYMMDD}.{HHMM}.bz2``

        Args:
            collector: 采集器名称，如 ``route-views2``
            target_date: 目标日期
            file_type: 文件类型，``rib`` 或 ``updates``

        Returns:
            文件信息列表，每项包含 ``url``、``filename``、``type``、``date``
        """
        date_str = target_date.strftime("%Y.%m.%d")
        url_path = f"{self._base_url}/{collector}/{file_type}s/{date_str}"

        try:
            async with httpx.AsyncClient(
                timeout=self._timeout, follow_redirects=True
            ) as client:
                resp = await client.get(url_path)
                if resp.status_code != 200:
                    logger.warning(
                        "列出 MRT 文件失败",
                        collector=collector,
                        date=date_str,
                        status_code=resp.status_code,
                    )
                    return []
                html = resp.text
        except Exception as e:
            logger.warning(
                "列出 MRT 文件网络异常",
                collector=collector,
                date=date_str,
                error=str(e),
            )
            return []

        files: list[dict[str, Any]] = []
        for match in _MRT_FILE_RE.finditer(html):
            filename = match.group(1)
            # 仅保留符合命名规则的文件
            if not filename.startswith(("rib.", "updates.")):
                continue
            files.append(
                {
                    "url": f"{url_path}/{filename}",
                    "filename": filename,
                    "type": file_type,
                    "date": date_str,
                }
            )
        logger.info(
            "列出 MRT 文件完成",
            collector=collector,
            date=date_str,
            file_type=file_type,
            count=len(files),
        )
        return files

    async def download_mrt_file(self, url: str) -> str:
        """下载 MRT 文件（流式，支持 bz2/gz）。

        Args:
            url: MRT 文件 URL

        Returns:
            下载到本地的文件路径

        Raises:
            RuntimeError: 下载失败
        """
        download_dir = self._download_dir or tempfile.gettempdir()
        os.makedirs(download_dir, exist_ok=True)
        filename = url.rsplit("/", 1)[-1]
        local_path = os.path.join(download_dir, filename)

        try:
            async with httpx.AsyncClient(
                timeout=self._timeout, follow_redirects=True
            ) as client:
                async with client.stream("GET", url) as response:
                    response.raise_for_status()
                    with open(local_path, "wb") as f:
                        async for chunk in response.aiter_bytes(chunk_size=65536):
                            f.write(chunk)
        except Exception as e:
            raise RuntimeError(f"MRT 文件下载失败 {url}: {e}") from e

        logger.info(
            "下载 MRT 文件完成",
            url=url,
            local_path=local_path,
            size=Path(local_path).stat().st_size,
        )
        return local_path

    def parse_mrt_file(self, file_path: str) -> list[dict[str, Any]]:
        """解析 MRT 文件。

        使用 ``mrtparse`` 库解析 MRT 格式文件，支持 TABLE_DUMP_V2（RIB）
        与 BGP4MP（UPDATE/NOTIFICATION）两种记录类型。

        Args:
            file_path: MRT 文件路径（.bz2/.gz 自动解压）

        Returns:
            解析后的 BGP 记录列表，每项为公告字典，字段对齐
            :func:`bgp_storage_service.store_announcement_to_clickhouse` 入参
        """
        from mrtparse import Reader

        records: list[dict[str, Any]] = []
        try:
            reader = Reader(file_path)
        except Exception as e:
            logger.error("MRT 文件打开失败", file_path=file_path, error=str(e))
            return records

        for entry in reader:
            try:
                record = self._parse_mrt_entry(entry)
                if record is not None:
                    records.append(record)
            except Exception as e:
                logger.debug("MRT 记录解析失败", error=str(e))

        logger.info(
            "解析 MRT 文件完成",
            file_path=file_path,
            records=len(records),
        )
        return records

    def _parse_mrt_entry(self, entry: Any) -> dict[str, Any] | None:
        """解析单条 MRT 记录。

        处理两种类型：
        - TABLE_DUMP_V2（RIB 快照）：提取 prefix、origin_as、as_path、next_hop
        - BGP4MP（UPDATE）：提取公告的 prefix、as_path、next_hop

        Args:
            entry: mrtparse Mrt 对象

        Returns:
            解析后的 BGP 记录字典，无法解析则返回 None
        """
        mrt_type = entry.type
        timestamp = entry.ts
        if isinstance(timestamp, datetime):
            ts = timestamp
        else:
            ts = datetime.utcnow()

        # TABLE_DUMP_V2（RIB）
        if mrt_type == _MRT_TABLE_DUMP_V2:
            return self._parse_rib_entry(entry, ts)

        # BGP4MP（UPDATE）
        if mrt_type == _MRT_BGP4MP:
            return self._parse_bgp4mp_entry(entry, ts)

        return None

    def _parse_rib_entry(
        self, entry: Any, ts: datetime
    ) -> dict[str, Any] | None:
        """解析 TABLE_DUMP_V2 RIB 条目。"""
        subtype = entry.subtype
        # 仅处理 IPv4/IPv6 Unicast RIB
        if subtype not in (_TD_V2_RIB_IPV4, _TD_V2_RIB_IPV6):
            return None

        # entry.data 为 RibEntries（含 prefix 与多个 peer 条目）
        data = entry.data
        prefix = getattr(data, "prefix", None)
        if prefix is None:
            return None

        prefix_str = str(prefix)
        family = 6 if ":" in prefix_str else 4

        # 取第一个 peer 条目的属性（RIB 中同前缀多 peer 都有效，这里取首个代表）
        try:
            peer_entry = data.entry[0]
        except (IndexError, AttributeError, TypeError):
            return None

        attrs = self._extract_bgp_attributes(peer_entry)
        if attrs is None:
            return None

        return self._build_record(
            prefix=prefix_str,
            family=family,
            as_path=attrs.get("as_path"),
            next_hop=attrs.get("next_hop"),
            communities=attrs.get("communities"),
            origin_as=attrs.get("origin_as"),
            timestamp=ts,
        )

    def _parse_bgp4mp_entry(
        self, entry: Any, ts: datetime
    ) -> dict[str, Any] | None:
        """解析 BGP4MP UPDATE 条目。"""
        # 仅处理 BGP4MP_MESSAGE（subtype=1），跳过 STATE_CHANGE
        if entry.subtype != _BGP4MP_MESSAGE:
            return None

        msg = entry.data
        if msg is None:
            return None

        # msg 为 BgpMessage，type=1 为 UPDATE
        try:
            if msg.type != 1:  # BGP_MSG_T.UPDATE
                return None
        except AttributeError:
            return None

        attrs = self._extract_bgp_attributes(msg)
        if attrs is None:
            return None

        # 从 NLRI 取 prefix
        prefixes = self._extract_nlri_prefixes(msg)
        if not prefixes:
            return None

        # 一个 UPDATE 可能含多个前缀，返回首个；调用方可按需扩展为多条
        prefix_str, family = prefixes[0]
        return self._build_record(
            prefix=prefix_str,
            family=family,
            as_path=attrs.get("as_path"),
            next_hop=attrs.get("next_hop"),
            communities=attrs.get("communities"),
            origin_as=attrs.get("origin_as"),
            timestamp=ts,
        )

    def _extract_bgp_attributes(self, msg: Any) -> dict[str, Any] | None:
        """从 BGP 消息/RIB 条目提取 AS_PATH、NEXT_HOP、COMMUNITIES。

        mrtparse 将属性放在 ``bgp_attr`` 列表，每项含 ``type`` 与 ``value``。
        """
        attr_list = getattr(msg, "bgp_attr", None)
        if attr_list is None:
            # RIB 条目属性可能在 attr
            attr_list = getattr(msg, "attr", None)
        if attr_list is None:
            return {}

        result: dict[str, Any] = {}
        as_path_segments: list[list[int]] = []
        for attr in attr_list:
            try:
                attr_type = attr.type
                value = attr.value
            except AttributeError:
                continue

            if attr_type == _ATTR_AS_PATH:
                # value 为 AS_PATH 段列表，每段含 type 与 AS 列表
                for seg in value:
                    seg_value = getattr(seg, "value", None) or (
                        seg.get("value") if isinstance(seg, dict) else None
                    )
                    if seg_value is None:
                        continue
                    as_nums = [int(a) for a in seg_value]
                    # AS_SEQUENCE 追加，AS_SET 展开（取首个代表）
                    as_path_segments.append(as_nums)
                if as_path_segments:
                    flat = [a for seg in as_path_segments for a in seg]
                    result["as_path"] = flat
                    # origin AS = AS_PATH 最后一个
                    result["origin_as"] = flat[-1] if flat else None
            elif attr_type == _ATTR_NEXT_HOP:
                result["next_hop"] = str(value) if value is not None else None
            elif attr_type == _ATTR_COMMUNITIES:
                # value 为 community 列表（字符串形式）
                if value is not None:
                    result["communities"] = (
                        [str(c) for c in value]
                        if isinstance(value, (list, tuple))
                        else [str(value)]
                    )
        return result

    def _extract_nlri_prefixes(self, msg: Any) -> list[tuple[str, int]]:
        """从 BGP UPDATE 的 NLRI 提取前缀列表。

        mrtparse 将 NLRI 放在 ``nlri``（IPv4）或 ``reach_nlri``（MP_REACH）。
        返回 [(prefix_str, family)]。
        """
        prefixes: list[tuple[str, int]] = []
        # IPv4 NLRI
        nlri = getattr(msg, "nlri", None)
        if nlri:
            for n in nlri:
                prefix_str = str(getattr(n, "prefix", n))
                prefixes.append((prefix_str, 4))
        # MP_REACH_NLRI（IPv6）
        reach = getattr(msg, "reach_nlri", None)
        if reach:
            nlri_list = getattr(reach, "nlri", None)
            if nlri_list:
                for n in nlri_list:
                    prefix_str = str(getattr(n, "prefix", n))
                    prefixes.append((prefix_str, 6))
        return prefixes

    def _build_record(
        self,
        prefix: str,
        family: int,
        as_path: list[int] | None,
        next_hop: str | None,
        communities: list[str] | None,
        origin_as: int | None,
        timestamp: datetime,
    ) -> dict[str, Any]:
        """构造统一的公告记录字典。"""
        try:
            family, length, _ = bgp_parser.parse_prefix(prefix)
            normalized = bgp_parser.normalize_prefix(prefix)
        except Exception:
            normalized = prefix
            length = prefix.split("/")[-1].split(",")[0] if "/" in prefix else 0
            try:
                length = int(length)
            except ValueError:
                length = 0
        return {
            "prefix": normalized,
            "prefix_family": family,
            "prefix_length": length,
            "address_family": family,
            "origin_as": origin_as,
            "as_path": as_path,
            "next_hop": next_hop,
            "communities": communities,
            "timestamp": timestamp,
        }

    def import_rib(self, rib_data: list[dict[str, Any]]) -> dict[str, int]:
        """导入 RIB 数据。

        将解析后的 RIB 数据校验与规范化。

        Args:
            rib_data: RIB 数据列表

        Returns:
            导入统计字典，包含 ``total``、``imported``、``skipped``
        """
        total = len(rib_data)
        imported = 0
        skipped = 0

        for record in rib_data:
            try:
                prefix = record.get("prefix")
                if not prefix:
                    skipped += 1
                    continue
                family, length, _ = bgp_parser.parse_prefix(prefix)
                record["prefix"] = bgp_parser.normalize_prefix(prefix)
                record["prefix_family"] = family
                record["prefix_length"] = length
                record["address_family"] = family
                imported += 1
            except Exception as e:
                logger.warning("导入 RIB 记录失败", error=str(e))
                skipped += 1

        logger.info(
            "导入 RIB 数据完成",
            total=total,
            imported=imported,
            skipped=skipped,
        )
        return {"total": total, "imported": imported, "skipped": skipped}

    async def fetch_and_store(
        self,
        collector: str,
        target_date: date,
        file_type: str = "rib",
        clickhouse_service: Any = None,
        observation_point_id: int | None = None,
        data_source_id: int | None = None,
    ) -> dict[str, int]:
        """端到端：列出→下载→解析→落盘 ClickHouse。

        Args:
            collector: 采集器名称
            target_date: 目标日期
            file_type: ``rib`` 或 ``updates``
            clickhouse_service: ClickHouseService 实例，None 则只解析不落盘
            observation_point_id: 观测点 ID（写入记录）
            data_source_id: 数据源 ID

        Returns:
            统计字典：``{files, records, stored, skipped}``
        """
        from app.services.bgp_storage_service import store_announcement_to_clickhouse

        files = await self.list_mrt_files(collector, target_date, file_type)
        if not files:
            logger.warning("无可用 MRT 文件", collector=collector, date=str(target_date))
            return {"files": 0, "records": 0, "stored": 0, "skipped": 0}

        total_records = 0
        total_stored = 0
        total_skipped = 0
        for file_info in files:
            try:
                local_path = await self.download_mrt_file(file_info["url"])
            except RuntimeError as e:
                logger.warning("MRT 下载失败，跳过", url=file_info["url"], error=str(e))
                continue

            records = self.parse_mrt_file(local_path)
            total_records += len(records)

            if clickhouse_service is not None:
                for record in records:
                    try:
                        record["observation_point_id"] = observation_point_id
                        record["data_source_id"] = data_source_id
                        store_announcement_to_clickhouse(clickhouse_service, record)
                        total_stored += 1
                    except Exception as e:
                        logger.debug("ClickHouse 落盘失败", error=str(e))
                        total_skipped += 1
            else:
                total_skipped += len(records)

            # 清理下载文件
            try:
                os.remove(local_path)
            except OSError:
                pass

        logger.info(
            "RouteViews 采集落盘完成",
            collector=collector,
            date=str(target_date),
            files=len(files),
            records=total_records,
            stored=total_stored,
            skipped=total_skipped,
        )
        return {
            "files": len(files),
            "records": total_records,
            "stored": total_stored,
            "skipped": total_skipped,
        }

    def get_collector_url(self, collector: str) -> str:
        """获取采集器的归档 URL。"""
        return f"{self._base_url}/{collector}"

    @property
    def collectors(self) -> list[str]:
        """已配置的采集器列表。"""
        return self._collectors
