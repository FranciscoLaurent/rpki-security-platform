"""CMS 验签器单元测试。

构造真实的 CMS SignedData（自签 EE 证书 + signedAttrs + ROA eContent）作为
测试夹具，验证 parse_cms / verify_cms_signature / extract_roa_content 的
happy path 与 negative path，避免依赖网络抓取真实 RPKI 对象。

覆盖 RFC 6488（CMS）、RFC 6482（ROA）核心解析逻辑。
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta

import pytest
from asn1crypto import cms, core
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from app.core.cms_validator import (
    extract_roa_content,
    parse_cms,
    verify_cms_signature,
)


def _build_self_signed_cert() -> tuple[bytes, rsa.RSAPrivateKey]:
    """生成 RSA 私钥与自签证书，返回 (cert_der, private_key)。"""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-ee")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(12345)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER), key


def _tlv(tag: int, value: bytes) -> bytes:
    """构造 TLV（tag + DER 长度 + value）。"""
    return bytes([tag]) + _der_length(len(value)) + value


def _build_roa_econtent(
    as_id: int, prefix_bytes: bytes, prefix_len: int, ipv6: bool = False
) -> bytes:
    """构造 RouteOriginAttestation DER（RFC 6482，无 version 字段）。

    用原始 DER 拼装，避免 asn1crypto BitString 构造 API 差异。
    address 为 BIT STRING：内容字节 = 前缀长度对应的完整字节，
    unused_bits = 末尾未使用比特数（使总比特数 = prefix_len）。
    """
    # 前缀需要的完整字节数，unused_bits 使总比特数 = prefix_len
    needed_bytes = (prefix_len + 7) // 8
    unused_bits = needed_bytes * 8 - prefix_len
    addr_value = prefix_bytes[:needed_bytes]
    # BIT STRING：0x03 + len + unused_bits + 地址字节
    bit_string = _tlv(0x03, bytes([unused_bits]) + addr_value)
    # INTEGER maxLength
    max_len_int = _tlv(0x02, bytes([prefix_len]))
    # ROAIPAddress = SEQUENCE { address BIT STRING, maxLength INTEGER }
    roa_ip = _tlv(0x30, bit_string + max_len_int)
    # addresses = SEQUENCE OF ROAIPAddress
    addresses = _tlv(0x30, roa_ip)
    # addressFamily OCTET STRING（0x00 0x01 = IPv4，0x00 0x02 = IPv6）
    af = _tlv(0x04, b"\x00\x02" if ipv6 else b"\x00\x01")
    # ROAIPAddressFamily = SEQUENCE { addressFamily, addresses }
    family = _tlv(0x30, af + addresses)
    # ipAddrBlocks = SEQUENCE OF ROAIPAddressFamily
    ip_addr_blocks = _tlv(0x30, family)
    # asID INTEGER
    as_id_int = _tlv(0x02, _int_to_bytes(as_id))
    # RouteOriginAttestation = SEQUENCE { asID, ipAddrBlocks }
    return _tlv(0x30, as_id_int + ip_addr_blocks)


def _int_to_bytes(n: int) -> bytes:
    """整数转 DER INTEGER 内容字节（最少字节，高位补 0 防负）。"""
    if n == 0:
        return b"\x00"
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b


def _oid_der(oid: str) -> bytes:
    """OID 字符串转 DER（tag 0x06）。"""
    parts = [int(p) for p in oid.split(".")]
    first = parts[0] * 40 + parts[1]
    body = bytes([first])
    for p in parts[2:]:
        if p < 128:
            body += bytes([p])
        else:
            # base-128 编码
            chunks = []
            while p > 0:
                chunks.insert(0, p & 0x7F)
                p >>= 7
            for i, c in enumerate(chunks):
                body += bytes([c | (0x80 if i < len(chunks) - 1 else 0)])
    return _tlv(0x06, body)


# 常用 OID
_OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
_OID_DATA = "1.2.840.113549.1.7.1"
_OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
_OID_SIGNING_TIME = "1.2.840.113549.1.9.5"
_OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
_OID_SHA256 = "2.16.840.1.101.3.4.2.1"
_OID_RSA = "1.2.840.113549.1.1.1"


def _build_cms(
    cert_der: bytes,
    key: rsa.RSAPrivateKey,
    econtent: bytes,
    tamper_signature: bool = False,
) -> bytes:
    """构造 CMS SignedData（含 signedAttrs），用原始 DER 拼装。

    签名 over signedAttrs 的 SET OF (0x31) 编码（RFC 5652 §5.4）。
    """
    message_digest = hashlib.sha256(econtent).digest()

    # AlgorithmIdentifier: SEQUENCE { OID, NULL(0x05 0x00) }
    alg_sha256 = _tlv(0x30, _oid_der(_OID_SHA256) + _tlv(0x05, b""))
    alg_rsa = _tlv(0x30, _oid_der(_OID_RSA) + _tlv(0x05, b""))

    # signedAttrs（3 个属性，作为 SET OF 编码，tag 0x31 用于签名输入；
    # 在 SignerInfo 中以 [0] IMPLICIT 出现，即 tag 0xA0）
    # 属性 1：content_type = data
    attr1 = _tlv(0x30, _oid_der(_OID_CONTENT_TYPE) + _tlv(0x31, _oid_der(_OID_DATA)))
    # 属性 2：signing_time = UTCTime
    utc_time = datetime.now(UTC).strftime("%y%m%d%H%M%SZ").encode()
    attr2 = _tlv(0x30, _oid_der(_OID_SIGNING_TIME) + _tlv(0x31, _tlv(0x17, utc_time)))
    # 属性 3：message_digest = OCTET STRING
    attr3 = _tlv(0x30, _oid_der(_OID_MESSAGE_DIGEST) + _tlv(0x31, _tlv(0x04, message_digest)))
    signed_attrs_content = attr1 + attr2 + attr3
    # 签名输入：SET OF (0x31)
    sa_set = _tlv(0x31, signed_attrs_content)
    signature = key.sign(sa_set, padding.PKCS1v15(), hashes.SHA256())
    if tamper_signature:
        signature = bytes([signature[0] ^ 0xFF]) + signature[1:]

    # SignerInfo：SEQUENCE { version, sid, digestAlg, [0] signedAttrs, sigAlg, signature }
    # sid = IssuerAndSerialNumber：SEQUENCE { issuer(Name), serialNumber }
    asn1_cert = cms.Certificate.load(cert_der)
    issuer_der = asn1_cert["tbs_certificate"]["issuer"].dump()
    issuer_and_serial = _tlv(0x30, issuer_der + _tlv(0x02, _int_to_bytes(12345)))
    # [0] IMPLICIT signedAttrs（tag 0xA0）
    signed_attrs_in_signer = b"\xa0" + _der_length(len(signed_attrs_content)) + signed_attrs_content
    signer_info = _tlv(
        0x30,
        _tlv(0x02, b"\x01")  # version=1
        + issuer_and_serial
        + alg_sha256
        + signed_attrs_in_signer
        + alg_rsa
        + _tlv(0x04, signature),
    )

    # encapContentInfo：SEQUENCE { contentType(data), [0] EXPLICIT eContent }
    econtent_octet = _tlv(0x04, econtent)
    encap_content = _tlv(0x30, _oid_der(_OID_DATA) + b"\xa0" + _der_length(len(econtent_octet)) + econtent_octet)

    # certificates [0] IMPLICIT（tag 0xA0），直接放证书 DER
    # （cert_der 本身已是完整的 Certificate SEQUENCE，不再外包）
    certificates = b"\xa0" + _der_length(len(cert_der)) + cert_der

    # SignedData：SEQUENCE { version, digestAlgorithms(SET), encapContent, [0] certs, signerInfos(SET) }
    digest_algs = _tlv(0x31, alg_sha256)
    signer_infos = _tlv(0x31, signer_info)
    signed_data = _tlv(
        0x30,
        _tlv(0x02, b"\x03")  # version=3
        + digest_algs
        + encap_content
        + certificates
        + signer_infos,
    )

    # ContentInfo：SEQUENCE { contentType(signedData), [0] EXPLICIT SignedData }
    content_info = _tlv(
        0x30,
        _oid_der(_OID_SIGNED_DATA) + b"\xa0" + _der_length(len(signed_data)) + signed_data,
    )
    return content_info


def _der_length(length: int) -> bytes:
    """编码 DER 长度。"""
    if length < 128:
        return bytes([length])
    body = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


@pytest.fixture()
def sample_cms() -> tuple[bytes, int, bytes, int]:
    """构造样本 CMS：自签证书 + ROA(asID=65001, 192.168.1.0/24)。

    返回 (cms_der, expected_as_id, expected_prefix_bytes, expected_prefix_len)。
    """
    cert_der, key = _build_self_signed_cert()
    # 192.168.1.0/24
    econtent = _build_roa_econtent(65001, bytes([192, 168, 1, 0]), 24)
    cms_der = _build_cms(cert_der, key, econtent)
    return cms_der, 65001, bytes([192, 168, 1, 0]), 24


def test_parse_cms_extracts_signer_and_econtent(sample_cms: tuple) -> None:
    """parse_cms 应提取 eContent、签名者证书、签名值。"""
    cms_der, _, _, _ = sample_cms
    parsed = parse_cms(cms_der)
    assert len(parsed.e_content) > 0
    assert len(parsed.signer_cert_der) > 0
    assert len(parsed.signature) > 0
    assert parsed.has_signed_attrs is True
    assert parsed.signed_data_input is not None


def test_verify_cms_signature_valid(sample_cms: tuple) -> None:
    """合法签名应验签通过。"""
    cms_der, _, _, _ = sample_cms
    parsed = parse_cms(cms_der)
    assert verify_cms_signature(parsed) is True


def test_verify_cms_signature_tampered_fails() -> None:
    """篡改签名后验签应失败。"""
    cert_der, key = _build_self_signed_cert()
    econtent = _build_roa_econtent(65001, bytes([192, 168, 1, 0]), 24)
    cms_der = _build_cms(cert_der, key, econtent, tamper_signature=True)
    parsed = parse_cms(cms_der)
    assert verify_cms_signature(parsed) is False


def test_extract_roa_content_parses_asid_and_prefix(sample_cms: tuple) -> None:
    """extract_roa_content 应解析 asID 与前缀。"""
    cms_der, expected_as_id, expected_prefix_bytes, expected_len = sample_cms
    parsed = parse_cms(cms_der)
    roa = extract_roa_content(parsed.e_content)
    assert roa.as_id == expected_as_id
    assert len(roa.prefixes) == 1
    prefix_str, max_len, family = roa.prefixes[0]
    # 192.168.1.0/24
    assert prefix_str == "192.168.1.0/24"
    assert max_len == expected_len
    assert family == 4


def test_extract_roa_content_ipv6() -> None:
    """IPv6 前缀应正确解析（family=6）。"""
    cert_der, key = _build_self_signed_cert()
    # 2001:db8::/32 → 地址字节 2001:0db8
    econtent = _build_roa_econtent(65002, bytes([0x20, 0x01, 0x0D, 0xB8]), 32, ipv6=True)
    cms_der = _build_cms(cert_der, key, econtent)
    parsed = parse_cms(cms_der)
    assert verify_cms_signature(parsed) is True
    roa = extract_roa_content(parsed.e_content)
    assert roa.as_id == 65002
    prefix_str, _, family = roa.prefixes[0]
    assert family == 6
    assert prefix_str.startswith("2001:db8:")


def test_parse_cms_invalid_der_raises() -> None:
    """非合法 CMS DER 应抛 ValueError。"""
    with pytest.raises(ValueError):
        parse_cms(b"not-a-cms")


def test_verify_cms_signature_no_signed_attrs() -> None:
    """无 signedAttrs 时签名应 over eContent（构造无 signedAttrs 的 CMS）。"""
    cert_der, key = _build_self_signed_cert()
    econtent = _build_roa_econtent(65001, bytes([192, 168, 1, 0]), 24)
    # 直接对 eContent 签名，不构造 signedAttrs
    signature = key.sign(econtent, padding.PKCS1v15(), hashes.SHA256())
    asn1_cert = cms.Certificate.load(cert_der)
    issuer_name = asn1_cert["tbs_certificate"]["issuer"]
    signer_info = {
        "version": "v1",
        "sid": {"issuer_and_serial_number": {
            "issuer": issuer_name,
            "serial_number": 12345,
        }},
        "digest_algorithm": {"algorithm": "sha256"},
        "signature_algorithm": {"algorithm": "rsassa_pkcs1v15"},
        "signature": core.OctetString(signature),
    }
    signed_data = {
        "version": "v3",
        "digest_algorithms": [{"algorithm": "sha256"}],
        "encap_content_info": {"content_type": "data", "content": core.ParsableOctetString(econtent)},
        "certificates": [cms.CertificateChoices({"certificate": asn1_cert})],
        "signer_infos": [signer_info],
    }
    cms_der = cms.ContentInfo(
        {"content_type": "signed_data", "content": signed_data}
    ).dump()
    parsed = parse_cms(cms_der)
    assert parsed.has_signed_attrs is False
    assert verify_cms_signature(parsed) is True
