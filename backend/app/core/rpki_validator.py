"""RPKI 对象验证工具。

提供 RPKI 对象（ROA、Manifest、CRL）的解析与密码学验证接口。
实际的密码学验证使用 ``cryptography`` 库的占位实现（标注 TODO），
完整接口与流程已就绪，便于后续接入真实的 RPKI 解析逻辑。
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app.core.logging import get_logger

logger = get_logger("app.rpki_validator")


@dataclass
class VRPData:
    """VRP（Validated ROA Payload）数据结构。

    用于 ``parse_roa`` 返回值与 VRP 服务之间的数据传递。
    """

    prefix: str
    prefix_family: int
    prefix_length: int
    origin_as: int
    max_length: int | None = None
    trust_anchor: str | None = None


@dataclass
class ManifestEntry:
    """Manifest 条目数据结构。"""

    name: str
    hash_algorithm: str | None = None
    hash_value: str | None = None
    file_size: int | None = None
    file_type: str | None = None


@dataclass
class ResourceRange:
    """资源范围（IP 前缀或 ASN 范围）。"""

    resource_type: str  # "ipv4" / "ipv6" / "asn"
    start: str
    end: str
    prefix_length: int | None = None


@dataclass
class CertificateInfo:
    """证书解析结果。"""

    serial_number: str
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    resources: list[ResourceRange] = field(default_factory=list)
    public_key: bytes | None = None
    raw_data: bytes | None = None


def parse_roa(der_data: bytes) -> list[VRPData]:
    """解析 ROA 对象，提取 VRP 列表。

    ROA（Route Origin Authorization）以 CMS（RFC 5652）封装，
    内含 RouteOriginAttestation 结构（RFC 6482）。本函数解析 CMS 并提取
    RouteOriginAttestation 中的 asID 与 ipAddrBlocks，转为 VRP 列表。

    Args:
        der_data: ROA 的 DER 编码字节数据

    Returns:
        VRP 数据列表；解析失败返回空列表并记录告警
    """
    from app.core.cms_validator import extract_roa_content, parse_cms

    try:
        parsed = parse_cms(der_data)
    except ValueError as e:
        logger.warning("ROA CMS 解析失败", error=str(e))
        return []
    try:
        roa = extract_roa_content(parsed.e_content)
    except ValueError as e:
        logger.warning("ROA 内容解析失败", error=str(e))
        return []

    vrps: list[VRPData] = []
    for prefix_str, max_len, family in roa.prefixes:
        try:
            network = ipaddress.ip_network(prefix_str, strict=False)
        except ValueError:
            logger.warning("ROA 含无效前缀", prefix=prefix_str)
            continue
        vrps.append(
            VRPData(
                prefix=prefix_str,
                prefix_family=family,
                prefix_length=network.prefixlen,
                origin_as=roa.as_id,
                max_length=max_len,
            )
        )
    logger.debug("解析 ROA 完成", vrps=len(vrps), as_id=roa.as_id)
    return vrps


def parse_manifest(manifest_data: bytes) -> list[ManifestEntry]:
    """解析 Manifest 对象，获取仓库内文件清单。

    Manifest（RFC 6486）以 CMS 封装，包含文件名、哈希算法与哈希值列表。

    Args:
        manifest_data: Manifest 的 DER 编码字节数据

    Returns:
        Manifest 条目列表；解析失败返回空列表并记录告警
    """
    from app.core.cms_validator import extract_manifest_content, parse_cms

    try:
        parsed = parse_cms(manifest_data)
    except ValueError as e:
        logger.warning("Manifest CMS 解析失败", error=str(e))
        return []
    try:
        manifest = extract_manifest_content(parsed.e_content)
    except ValueError as e:
        logger.warning("Manifest 内容解析失败", error=str(e))
        return []

    entries = [
        ManifestEntry(
            name=name,
            hash_algorithm=hash_alg,
            hash_value=hash_hex,
        )
        for name, hash_alg, hash_hex in manifest.files
    ]
    logger.debug(
        "解析 Manifest 完成",
        files=len(entries),
        manifest_number=manifest.manifest_number,
    )
    return entries


def parse_crl(crl_data: bytes) -> list[int]:
    """解析 CRL（证书撤销列表），获取已撤销的证书序列号。

    Args:
        crl_data: CRL 的 DER 编码字节数据

    Returns:
        已撤销的证书序列号列表；解析失败返回空列表
    """
    from cryptography import x509

    try:
        crl = x509.load_der_x509_crl(crl_data)
    except Exception as e:
        logger.warning("CRL 解析失败", error=str(e))
        return []
    return [revoked.serial_number for revoked in crl]


def parse_certificate(cert_data: bytes) -> CertificateInfo | None:
    """解析 X.509 资源证书，提取序列号、有效期与 RFC 3779 资源扩展。

    RPKI 证书使用 RFC 3779 定义的 IP 与 AS 资源扩展。

    Args:
        cert_data: 证书的 DER 编码字节数据

    Returns:
        证书信息对象，解析失败返回 None
    """
    from app.core.cms_validator import parse_resource_certificate

    try:
        info = parse_resource_certificate(cert_data)
    except Exception as e:
        logger.warning("证书解析失败", error=str(e))
        return None

    resources: list[ResourceRange] = []
    for addr, prefix_len in info.ipv4_resources:
        network = ipaddress.ip_network(f"{addr}/{prefix_len}", strict=False)
        resources.append(
            ResourceRange(
                resource_type="ipv4",
                start=str(network.network_address),
                end=str(network.broadcast_address),
                prefix_length=prefix_len,
            )
        )
    for addr, prefix_len in info.ipv6_resources:
        network = ipaddress.ip_network(f"{addr}/{prefix_len}", strict=False)
        resources.append(
            ResourceRange(
                resource_type="ipv6",
                start=str(network.network_address),
                end=str(network.broadcast_address),
                prefix_length=prefix_len,
            )
        )
    for start, end in info.asn_resources:
        resources.append(
            ResourceRange(
                resource_type="asn",
                start=str(start),
                end=str(end),
            )
        )

    return CertificateInfo(
        serial_number=str(info.serial_number),
        subject=info.subject,
        issuer=info.issuer,
        not_before=info.not_before,
        not_after=info.not_after,
        resources=resources,
        public_key=info.public_key_der,
        raw_data=cert_data,
    )


def validate_signature(cert: Any, obj_data: bytes) -> bool:
    """验证 RPKI 对象的 CMS 签名。

    Args:
        cert: 占位参数（保留接口兼容）。实际签名者证书从 CMS 内部提取，
            RPKI SignedData 自带 EE 证书，无需外部传入。
        obj_data: 待验证的 CMS 对象 DER 数据

    Returns:
        签名验证是否通过
    """
    from app.core.cms_validator import parse_cms, verify_cms_signature

    try:
        parsed = parse_cms(obj_data)
    except ValueError as e:
        logger.warning("签名验证前置 CMS 解析失败", error=str(e))
        return False
    return verify_cms_signature(parsed)


def check_resource_coverage(
    cert_resources: list[ResourceRange],
    roa_resources: list[ResourceRange],
) -> bool:
    """检查 ROA 资源范围是否被证书资源覆盖。

    ROA 中声明的前缀必须全部包含在签发证书的资源范围内，
    否则视为资源越权。

    Args:
        cert_resources: 证书声明的资源范围列表
        roa_resources: ROA 声明的资源范围列表

    Returns:
        ROA 资源是否被证书完全覆盖
    """
    # 将证书资源按类型分组，构建网络集合
    cert_networks: dict[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]] = {
        "ipv4": [],
        "ipv6": [],
    }
    for res in cert_resources:
        if res.resource_type in ("ipv4", "ipv6"):
            try:
                network = ipaddress.ip_network(f"{res.start}/{res.prefix_length}")
                cert_networks[res.resource_type].append(network)
            except ValueError:
                logger.warning("无效的证书资源范围", resource=res)

    # 检查每个 ROA 资源是否被证书覆盖
    for roa_res in roa_resources:
        if roa_res.resource_type not in ("ipv4", "ipv6"):
            continue
        try:
            roa_network = ipaddress.ip_network(f"{roa_res.start}/{roa_res.prefix_length}")
        except ValueError:
            logger.warning("无效的 ROA 资源范围", resource=roa_res)
            return False

        covered = False
        for cert_net in cert_networks[roa_res.resource_type]:
            # ROA 前缀必须是证书前缀的子网（更具体或相同）
            if roa_network.subnet_of(cert_net):
                covered = True
                break
        if not covered:
            logger.warning(
                "ROA 资源未被证书覆盖",
                roa_resource=roa_res,
            )
            return False

    return True


def check_revocation(crl_serials: list[int], serial_number: int) -> bool:
    """检查证书序列号是否在 CRL 撤销列表中。

    Args:
        crl_serials: CRL 中已撤销的序列号列表
        serial_number: 待检查的证书序列号

    Returns:
        True 表示证书未被撤销，False 表示已撤销
    """
    return serial_number not in crl_serials


def check_validity_period(
    not_before: datetime,
    not_after: datetime,
    now: datetime | None = None,
) -> bool:
    """检查证书/对象是否在有效期内。

    Args:
        not_before: 有效期起始
        not_after: 有效期截止
        now: 当前时间（默认使用 UTC 当前时间）

    Returns:
        是否在有效期内
    """
    if now is None:
        now = datetime.now(UTC)
    # 统一时区为 UTC 比较
    if not_before.tzinfo is None:
        not_before = not_before.replace(tzinfo=UTC)
    if not_after.tzinfo is None:
        not_after = not_after.replace(tzinfo=UTC)
    return not_before <= now <= not_after


def parse_prefix(prefix_str: str) -> tuple[int, int, int] | None:
    """解析前缀字符串，返回（前缀族、前缀长度、网络地址整数）。

    Args:
        prefix_str: 前缀字符串，如 ``192.168.1.0/24`` 或 ``2001:db8::/32``

    Returns:
        元组 (family, prefix_length, network_int)，解析失败返回 None
    """
    try:
        network = ipaddress.ip_network(prefix_str, strict=False)
        family = 6 if isinstance(network, ipaddress.IPv6Network) else 4
        return family, network.prefixlen, int(network.network_address)
    except ValueError:
        logger.warning("无效的前缀格式", prefix=prefix_str)
        return None


def is_prefix_covered(
    child_prefix: str,
    parent_prefix: str,
) -> bool:
    """检查子前缀是否被父前缀覆盖。

    Args:
        child_prefix: 子前缀
        parent_prefix: 父前缀

    Returns:
        子前缀是否是父前缀的子网
    """
    try:
        child = ipaddress.ip_network(child_prefix, strict=False)
        parent = ipaddress.ip_network(parent_prefix, strict=False)
        # 前缀族必须一致
        if child.version != parent.version:
            return False
        return child.subnet_of(parent)
    except ValueError:
        return False


def is_more_specific(
    prefix_a: str,
    prefix_b: str,
) -> bool:
    """判断 prefix_a 是否比 prefix_b 更具体（前缀长度更大且被覆盖）。

    Args:
        prefix_a: 待判断的前缀
        prefix_b: 参考前缀

    Returns:
        prefix_a 是否比 prefix_b 更具体
    """
    try:
        net_a = ipaddress.ip_network(prefix_a, strict=False)
        net_b = ipaddress.ip_network(prefix_b, strict=False)
        if net_a.version != net_b.version:
            return False
        return net_a.prefixlen > net_b.prefixlen and net_a.subnet_of(net_b)
    except ValueError:
        return False
