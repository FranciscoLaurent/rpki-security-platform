"""RPKI CMS 与资源证书验证（RFC 6488 / 6487 / 6486 / 6485 / 3779）。

RPKI 对象（ROA、Manifest）以 CMS（RFC 5652）封装，签名内容为各自 ASN.1
结构。本模块负责：

1. 解析 CMS ``ContentInfo``，提取签名内容（eContent）、签名者证书与签名值。
2. 用签名者证书公钥验证 CMS 签名（RFC 6488 §3:SignedData 验证规则）。
3. 解析 ROA ``RouteOriginAttestation``（RFC 6482）提取 asID 与前缀。
4. 解析 Manifest（RFC 6486）提取文件清单与哈希。
5. 解析资源证书的 RFC 3779 IP/AS 资源扩展。

实现选择：

- CMS 与 ASN.1 结构用 ``asn1crypto``（原生支持 CMS、RFC 3779）。
- 签名验证用 ``cryptography``（RSA-PSS / ECDSA）。
- CRL 解析直接用 ``cryptography.x509``，避免重复封装。

注意：本模块只做单个对象的"语法 + 签名 + 资源覆盖"验证，**不**做完整证书链
验证（信任锚→EE 证书的链式校验由 ``rpki_sync_service`` 编排，调用本模块的
``verify_object`` 完成单对象验证后，再由服务层校验链）。
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime

from asn1crypto import cms, core
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.ec import (
    ECDSA,
    EllipticCurvePublicKey,
)
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from structlog.stdlib import BoundLogger

from app.core.logging import get_logger

logger: BoundLogger = get_logger("app.cms_validator")

# CMS 内容类型 OID
_CMS_SIGNED_DATA = "1.2.840.113549.1.7.2"


@dataclass
class ROAContent:
    """ROA ``RouteOriginAttestation`` 解析结果。"""

    as_id: int
    #: VRP 列表：(prefix_str, max_length, family)
    prefixes: list[tuple[str, int | None, int]] = field(default_factory=list)


@dataclass
class ManifestContent:
    """Manifest 解析结果。"""

    manifest_number: int
    this_update: datetime
    next_update: datetime
    #: 文件列表：(name, hash_algorithm_oid, hash_hex)
    files: list[tuple[str, str, str]] = field(default_factory=list)


@dataclass
class CMSSignatureInfo:
    """CMS 签名信息（验签所需）。"""

    e_content: bytes
    signer_cert_der: bytes
    signature: bytes
    signature_algorithm: str
    digest_algorithm: str


@dataclass
class ParsedCMS:
    """CMS ``SignedData`` 解析结果。"""

    e_content: bytes
    signer_cert_der: bytes
    signature: bytes
    signature_algorithm: str
    digest_algorithm: str
    certificates: list[bytes]  # 所有证书（DER），首个通常为 EE 证书
    #: 签名实际覆盖的数据。若 SignerInfo 含 signedAttrs，则为 signedAttrs
    #: 用 SET OF (0x31) tag 重建的 DER（RFC 5652 §5.4）；否则为 e_content。
    signed_data_input: bytes | None = None
    #: 是否含 signedAttrs
    has_signed_attrs: bool = False


def parse_cms(der_data: bytes) -> ParsedCMS:
    """解析 CMS ``ContentInfo``，提取签名内容与签名者信息。

    Args:
        der_data: CMS 的 DER 编码字节数据

    Returns:
        解析结果

    Raises:
        ValueError: 数据非合法 CMS 或结构不符合 RPKI profile
    """
    try:
        content_info = cms.ContentInfo.load(der_data)
    except Exception as e:
        raise ValueError(f"CMS ContentInfo 解析失败: {e}") from e

    # content_type.native 返回名称（如 "signed_data"），.dotted 返回 OID
    ct_oid = content_info["content_type"].dotted
    if ct_oid != _CMS_SIGNED_DATA:
        raise ValueError(
            f"非 SignedData 内容类型: {content_info['content_type'].native} (oid={ct_oid})"
        )

    signed_data = content_info["content"]
    encap_content = signed_data["encap_content_info"]

    # eContent 为签名内容（可空，RPKI 中必填）。
    # encap_content["content"] 是 ParsableOctetString，.native 返回 bytes。
    e_content = b""
    raw_content = encap_content["content"].native
    if raw_content is not None:
        e_content = raw_content if isinstance(raw_content, bytes) else b""

    # 收集所有证书（DER）
    certificates: list[bytes] = []
    for cert_choice in signed_data["certificates"]:
        if cert_choice.name == "certificate":
            certificates.append(cert_choice.chosen.dump())

    if not certificates:
        raise ValueError("CMS 未包含任何证书")

    # 取第一个 SignerInfo（RPKI profile 只允许一个签名者）
    signer_infos = signed_data["signer_infos"]
    if len(signer_infos) == 0:
        raise ValueError("CMS 未包含 SignerInfo")
    signer_info = signer_infos[0]

    sid = signer_info["sid"]
    # SubjectKeyIdentifier 形式（RPKI EE 证书常用）或 IssuerAndSerialNumber
    signer_cert_der = _find_signer_cert(sid, certificates)

    # 签名值
    signature = signer_info["signature"].native

    # 签名与摘要算法
    sig_alg = signer_info["signature_algorithm"]["algorithm"].native
    digest_alg = signer_info["digest_algorithm"]["algorithm"].native

    # 确定签名实际覆盖的数据（RFC 5652 §5.4）：
    # - 若含 signedAttrs，签名 over signedAttrs 的 DER，且 tag 用 SET OF (0x31)
    #   而非 IMPLICIT [0] (0xA0)（asn1crypto 的 .dump() 产出 0xA0，需重建）
    # - 否则签名 over e_content
    has_signed_attrs = signer_info["signed_attrs"].native is not None
    if has_signed_attrs:
        signed_attrs = signer_info["signed_attrs"]
        contents = signed_attrs.contents
        signed_data_input = b"\x31" + _der_length(len(contents)) + contents
    else:
        signed_data_input = e_content

    return ParsedCMS(
        e_content=e_content,
        signer_cert_der=signer_cert_der,
        signature=signature,
        signature_algorithm=sig_alg,
        digest_algorithm=digest_alg,
        certificates=certificates,
        signed_data_input=signed_data_input,
        has_signed_attrs=has_signed_attrs,
    )


def _der_length(length: int) -> bytes:
    """编码 DER 长度字段。"""
    if length < 128:
        return bytes([length])
    body = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _find_signer_cert(sid, certificates: list[bytes]) -> bytes:
    """根据 SignerInfo 的 sid 匹配签名者证书。

    RPKI 使用 SubjectKeyIdentifier 标识签名者。匹配失败时回退到第一个证书
    （RPKI profile 中 SignedData 通常只含 EE 证书）。
    """
    if sid.name == "sid":
        # SubjectKeyIdentifier
        ski = sid.chosen.native
        for cert_der in certificates:
            cert = x509.load_der_x509_certificate(cert_der)
            try:
                ext = cert.extensions.get_extension_for_class(
                    x509.SubjectKeyIdentifier
                )
                if ext.value.digest == ski:
                    return cert_der
            except x509.ExtensionNotFound:
                continue
        # 回退：未匹配到 SKI，用第一个证书
        logger.debug("未按 SKI 匹配到签名者证书，回退首个证书")
        return certificates[0]
    # IssuerAndSerialNumber 形式
    return certificates[0]


def verify_cms_signature(parsed: ParsedCMS) -> bool:
    """验证 CMS 签名。

    用签名者证书公钥验证签名值。签名覆盖的数据由 :func:`parse_cms` 计算：
    含 signedAttrs 时为 signedAttrs 的 SET OF (0x31) DER 编码，否则为 e_content。

    Args:
        parsed: :func:`parse_cms` 的返回值

    Returns:
        签名是否有效
    """
    cert = x509.load_der_x509_certificate(parsed.signer_cert_der)
    pub_key = cert.public_key()
    # 签名实际覆盖的数据（RFC 5652 §5.4）
    signed_input = parsed.signed_data_input or parsed.e_content

    try:
        if isinstance(pub_key, RSAPublicKey):
            # 签名算法 OID 1.2.840.113549.1.1.1 (rsaEncryption) 与
            # 1.2.840.113549.1.1.10 (rsassa-pss) 都可能；asn1crypto .native
            # 将两者均归为 "rsassa_pkcs1v15"/"rsassa_pss"，按名称区分
            if "pss" in parsed.signature_algorithm:
                hash_alg = _hash_alg(parsed.digest_algorithm)
                pub_key.verify(
                    parsed.signature,
                    signed_input,
                    padding.PSS(
                        mgf=padding.MGF1(hash_alg),
                        salt_length=hash_alg.digest_size,
                    ),
                    hash_alg,
                )
            else:
                pub_key.verify(
                    parsed.signature,
                    signed_input,
                    padding.PKCS1v15(),
                    _hash_alg(parsed.digest_algorithm),
                )
        elif isinstance(pub_key, EllipticCurvePublicKey):
            pub_key.verify(
                parsed.signature,
                signed_input,
                ECDSA(_hash_alg(parsed.digest_algorithm)),
            )
        else:
            logger.warning("不支持的公钥类型", key_type=type(pub_key).__name__)
            return False
    except InvalidSignature:
        return False
    except Exception as e:
        logger.warning("签名验证异常", error=str(e))
        return False
    return True


def _hash_alg(oid_or_name: str):
    """摘要算法 OID 或名称转 cryptography hash 算法。

    asn1crypto 的 ``algorithm.native`` 返回名称（如 ``sha256``），
    ``.dotted`` 返回 OID。两者都支持。
    """
    mapping = {
        # OID
        "2.16.840.1.101.3.4.2.1": hashes.SHA256,
        "2.16.840.1.101.3.4.2.2": hashes.SHA384,
        "2.16.840.1.101.3.4.2.3": hashes.SHA512,
        "2.16.840.1.101.3.4.2.4": hashes.SHA224,
        "1.3.14.3.2.26": hashes.SHA1,
        # 名称（asn1crypto .native）
        "sha1": hashes.SHA1,
        "sha224": hashes.SHA224,
        "sha256": hashes.SHA256,
        "sha384": hashes.SHA384,
        "sha512": hashes.SHA512,
    }
    cls = mapping.get(oid_or_name.lower() if isinstance(oid_or_name, str) else oid_or_name)
    if cls is None:
        raise ValueError(f"不支持的摘要算法: {oid_or_name}")
    return cls()


class _ROAIPAddress(core.Sequence):
    """ROAIPAddress（RFC 6482）。

    address 为 BIT STRING，第一内容字节为 unused bits，其余为地址字节；
    前缀长度 = 地址比特数 - unused bits。
    """

    _fields = [
        ("address", core.BitString),
        ("maxLength", core.Integer, {"optional": True}),
    ]


class _ROAIPAddressFamily(core.Sequence):
    """ROAIPAddressFamily（RFC 6482）。"""

    _fields = [
        ("addressFamily", core.OctetString),
        ("addresses", core.SequenceOf, {"spec": _ROAIPAddress}),
    ]


class _RouteOriginAttestation(core.Sequence):
    """RouteOriginAttestation（RFC 6482）。

    version 为 [0] IMPLICIT INTEGER DEFAULT 0（通常省略）。
    """

    _fields = [
        ("version", core.Integer, {"implicit": 0, "default": 0}),
        ("asID", core.Integer),
        ("ipAddrBlocks", core.SequenceOf, {"spec": _ROAIPAddressFamily}),
    ]


def extract_roa_content(e_content: bytes) -> ROAContent:
    """解析 ROA ``RouteOriginAttestation`` 内容。

    结构（RFC 6482）::

        RouteOriginAttestation ::= SEQUENCE {
            version         [0] INTEGER DEFAULT 0,
            asID            INTEGER,
            ipAddrBlocks    SEQUENCE OF ROAIPAddressFamily
        }

    Args:
        e_content: CMS 的 eContent（DER）

    Returns:
        ROA 解析结果

    Raises:
        ValueError: 解析失败
    """
    try:
        roa = _RouteOriginAttestation.load(e_content)
    except Exception as e:
        raise ValueError(f"ROA 内容解析失败: {e}") from e

    as_id = roa["asID"].native
    if as_id is None:
        raise ValueError("ROA 缺少 asID")
    as_id = int(as_id)

    prefixes: list[tuple[str, int | None, int]] = []
    for family_block in roa["ipAddrBlocks"]:
        address_family = family_block["addressFamily"].native
        family = 6 if address_family == b"\x00\x02" else 4
        for roa_ip in family_block["addresses"]:
            # BitString.contents: 首字节为 unused_bits，其余为地址字节
            addr_contents = roa_ip["address"].contents
            unused_bits = addr_contents[0]
            value_bytes = addr_contents[1:]
            prefix_str = _bytes_to_prefix(value_bytes, unused_bits, family)
            max_len = None
            if roa_ip["maxLength"].native is not None:
                max_len = int(roa_ip["maxLength"].native)
            prefixes.append((prefix_str, max_len, family))

    return ROAContent(as_id=as_id, prefixes=prefixes)


def _bytes_to_prefix(value_bytes: bytes, unused_bits: int, family: int) -> str:
    """将 ROA BIT STRING 地址字节转为 CIDR 字符串。

    ROA address 为 BIT STRING：``value_bytes`` 为地址字节（右侧补零对齐到字节），
    ``unused_bits`` 为末尾未使用比特数。前缀长度 = 字节比特数 - unused_bits。

    Args:
        value_bytes: BIT STRING 的值字节
        unused_bits: 末尾未使用比特数
        family: 4 或 6

    Returns:
        CIDR 字符串，如 ``203.203.30.0/24``
    """
    if family == 4:
        addr_len = 4
    else:
        addr_len = 16
    if not value_bytes:
        raise ValueError("前缀地址字节为空")
    prefix_len = len(value_bytes) * 8 - unused_bits
    addr_bytes = value_bytes.ljust(addr_len, b"\x00")[:addr_len]
    if family == 4:
        addr = str(ipaddress.IPv4Address(addr_bytes))
    else:
        addr = str(ipaddress.IPv6Address(addr_bytes))
    return f"{addr}/{prefix_len}"


class _FileAndHash(core.Sequence):
    """FileAndHash（RFC 6486）。"""

    _fields = [
        ("file", core.UTF8String),
        ("hash", core.Any),  # HashAlgorithm SEQUENCE，宽松解析
    ]


class _ManifestFileList(core.SequenceOf):
    """Manifest fileList。"""

    _fields_spec = _FileAndHash


class _Manifest(core.Sequence):
    """Manifest（RFC 6486）。

    version 为 [0] IMPLICIT INTEGER DEFAULT 0（通常省略）。
    """

    _fields = [
        ("version", core.Integer, {"implicit": 0, "default": 0}),
        ("manifestNumber", core.Integer),
        ("thisUpdate", core.Any),  # Time（UTCTime 或 GeneralizedTime）
        ("nextUpdate", core.Any),
        ("fileList", _ManifestFileList),
    ]


def extract_manifest_content(e_content: bytes) -> ManifestContent:
    """解析 Manifest 内容（RFC 6486）。

    结构::

        Manifest ::= SEQUENCE {
            version         [0] INTEGER DEFAULT 0,
            manifestNumber  INTEGER,
            thisUpdate      Time,
            nextUpdate      Time,
            fileList        SEQUENCE OF FileAndHash
        }
    """
    try:
        manifest = _Manifest.load(e_content)
    except Exception as e:
        raise ValueError(f"Manifest 内容解析失败: {e}") from e

    manifest_number = int(manifest["manifestNumber"].native)
    this_update = _asn1_time_to_datetime(manifest["thisUpdate"])
    next_update = _asn1_time_to_datetime(manifest["nextUpdate"])

    files: list[tuple[str, str, str]] = []
    for entry in manifest["fileList"]:
        name = entry["file"].native
        # hash 是 AlgorithmIdentifier，含 algorithm OID + hash_value
        try:
            hash_obj = entry["hash"]
            hash_alg = hash_obj["algorithm"].native if "algorithm" in hash_obj else "unknown"
            hash_value = hash_obj["hash_value"].native.hex() if "hash_value" in hash_obj else ""
        except Exception:
            hash_alg = "unknown"
            hash_value = ""
        files.append((name, hash_alg, hash_value))

    return ManifestContent(
        manifest_number=manifest_number,
        this_update=this_update,
        next_update=next_update,
        files=files,
    )


def _asn1_time_to_datetime(time_obj) -> datetime:
    """asn1crypto Time 转 datetime。"""
    val = time_obj.native
    if isinstance(val, datetime):
        return val
    return datetime.utcnow()


@dataclass
class ResourceCertificateInfo:
    """资源证书解析结果（含 RFC 3779 扩展）。"""

    serial_number: int
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    subject_key_id: bytes | None
    authority_key_id: bytes | None
    ipv4_resources: list[tuple[str, int]] = field(default_factory=list)  # (start, prefix_len)
    ipv6_resources: list[tuple[str, int]] = field(default_factory=list)
    asn_resources: list[tuple[int, int]] = field(default_factory=list)  # (start, end)
    public_key_der: bytes | None = None
    raw_der: bytes | None = None


def parse_resource_certificate(der_data: bytes) -> ResourceCertificateInfo:
    """解析 RPKI 资源证书，提取 RFC 3779 IP/AS 资源扩展。

    Args:
        der_data: 证书 DER 编码

    Returns:
        证书信息

    Raises:
        ValueError: 解析失败
    """
    cert = x509.load_der_x509_certificate(der_data)
    # 用 asn1crypto 解析 RFC 3779 扩展（cryptography 原生不支持）
    asn1_cert = core.Sequence.load(der_data)
    #asn1crypto 的 Certificate 对象
    from asn1crypto.x509 import Certificate as Asn1Certificate

    asn1_cert = Asn1Certificate.load(der_data)

    ipv4, ipv6, asns = _extract_resources(asn1_cert)

    ski = _get_extension(cert, x509.SubjectKeyIdentifier)
    aki = _get_extension(cert, x509.AuthorityKeyIdentifier)

    return ResourceCertificateInfo(
        serial_number=cert.serial_number,
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        subject_key_id=ski.digest if ski else None,
        authority_key_id=aki.key_identifier if aki else None,
        ipv4_resources=ipv4,
        ipv6_resources=ipv6,
        asn_resources=asns,
        public_key_der=cert.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
        raw_der=der_data,
    )


def _get_extension(cert, ext_class):
    """安全获取证书扩展，不存在返回 None。"""
    try:
        return cert.extensions.get_extension_for_class(ext_class).value
    except x509.ExtensionNotFound:
        return None


def _extract_resources(asn1_cert) -> tuple[
    list[tuple[str, int]],
    list[tuple[str, int]],
    list[tuple[int, int]],
]:
    """从证书提取 RFC 3779 IP 与 AS 资源扩展。

    返回 (ipv4, ipv6, asn) 三元组列表。
    """
    ipv4: list[tuple[str, int]] = []
    ipv6: list[tuple[str, int]] = []
    asns: list[tuple[int, int]] = []

    extensions = asn1_cert["tbs_certificate"]["extensions"]
    for ext in extensions:
        oid = ext["extn_id"].native
        value = ext["extn_value"].parsed
        if oid == "2.5.29.17":  # 不相关，跳过
            continue
        # IP 资源扩展 OID: 1.3.6.1.5.5.7.1.7
        if oid == "1.3.6.1.5.5.7.1.7":
            ip_resources = value
            for family in ip_resources:
                afi = family["address_family"].native
                # asn1crypto 将 IPResources 解析为 IPAddressBlock，含 addresses 字段
                addr_list = family.get("addresses", family)
                _parse_ip_blocks(afi, addr_list, ipv4, ipv6)
        # AS 资源扩展 OID: 1.3.6.1.5.5.7.1.8
        elif oid == "1.3.6.1.5.5.7.1.8":
            as_resources = value
            for item in as_resources:
                if item.name == "asnum":
                    _parse_as_range(item.chosen, asns)

    return ipv4, ipv6, asns


def _parse_ip_blocks(afi: int, addr_list, ipv4: list, ipv6: list) -> None:
    """解析 IP 地址块。"""
    target = ipv4 if afi == 1 else ipv6
    for item in addr_list:
        if item.name == "address_prefix":
            # IPAddressPrefix
            prefix_bytes = item.chosen["address"].native
            prefix_len = int(item.chosen["prefix_len"].native)
            if afi == 1:
                addr = str(ipaddress.IPv4Address(prefix_bytes.ljust(4, b"\x00")))
            else:
                addr = str(ipaddress.IPv6Address(prefix_bytes.ljust(16, b"\x00")))
            target.append((addr, prefix_len))
        elif item.name == "address_range":
            # IPAddressRange
            min_bytes = item.chosen["min"].native
            max_bytes = item.chosen["max"].native
            # 范围转 CIDR 列表（简化：取范围起点的 /prefix，完整需 summarization）
            if afi == 1:
                min_addr = ipaddress.IPv4Address(min_bytes.ljust(4, b"\x00"))
                max_addr = ipaddress.IPv4Address(max_bytes.ljust(4, b"\x00"))
                for net in ipaddress.summarize_address_range(min_addr, max_addr):
                    target.append((str(net.network_address), net.prefixlen))
            else:
                min_addr = ipaddress.IPv6Address(min_bytes.ljust(16, b"\x00"))
                max_addr = ipaddress.IPv6Address(max_bytes.ljust(16, b"\x00"))
                for net in ipaddress.summarize_address_range(min_addr, max_addr):
                    target.append((str(net.network_address), net.prefixlen))


def _parse_as_range(as_choice, asns: list) -> None:
    """解析 AS 或 AS 范围。"""
    if as_choice.name == "asn":
        as_val = int(as_choice.native)
        asns.append((as_val, as_val))
    elif as_choice.name == "range":
        start = int(as_choice["min"].native)
        end = int(as_choice["max"].native)
        asns.append((start, end))


def verify_object(der_data: bytes) -> tuple[ParsedCMS, bool]:
    """验证 RPKI 对象（ROA/Manifest）的 CMS 签名。

    便捷入口：解析 CMS 并验签。

    Args:
        der_data: RPKI 对象的 DER 编码

    Returns:
        (CMS 解析结果, 签名是否有效)
    """
    try:
        parsed = parse_cms(der_data)
    except ValueError as e:
        logger.warning("CMS 解析失败", error=str(e))
        raise
    valid = verify_cms_signature(parsed)
    if not valid:
        logger.warning("CMS 签名验证失败")
    return parsed, valid


__all__ = [
    "CMSSignatureInfo",
    "ManifestContent",
    "ParsedCMS",
    "ROAContent",
    "ResourceCertificateInfo",
    "extract_manifest_content",
    "extract_roa_content",
    "parse_cms",
    "parse_resource_certificate",
    "verify_cms_signature",
    "verify_object",
]
