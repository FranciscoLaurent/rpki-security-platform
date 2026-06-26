"""RRDP + CMS 验签联网真实验证脚本。

从 APNIC RRDP 仓库下载真实 RPKI 对象，验证：

1. RRDP notification.xml 解析
2. snapshot.xml 下载与解析（提取 ROA/证书/Manifest/CRL 对象）
3. CMS 签名验证（cryptography + asn1crypto 真实验签）
4. ROA 解析为 VRP（asID + 前缀）
5. 资源证书 RFC 3779 扩展解析

用法::

    python -m app.scripts.rrdp_cms_livecheck
    python -m app.scripts.rrdp_cms_livecheck --rrdp https://rpki.ripe.net/rrdp/notification.xml
"""

from __future__ import annotations

import argparse
import asyncio
from typing import Any

from app.core.cms_validator import (
    extract_roa_content,
    parse_cms,
    parse_resource_certificate,
    verify_cms_signature,
)
from app.services.rrdp_client import fetch_notification, fetch_snapshot


async def main(rrdp_uri: str, max_objects: int) -> None:
    """从真实 RRDP 仓库下载并验证 RPKI 对象。

    Args:
        rrdp_uri: notification.xml URI
        max_objects: 最多验证的对象数
    """
    print("=" * 60)
    print("RRDP + CMS 验签联网真实验证")
    print(f"  仓库: {rrdp_uri}")
    print(f"  最多验证对象数: {max_objects}")
    print("=" * 60)

    # 1. notification 解析
    print("\n[1] 下载并解析 notification.xml...")
    try:
        notification = await fetch_notification(rrdp_uri)
    except Exception as e:
        print(f"    ✗ notification 解析失败: {e}")
        return
    print(f"    ✓ session_id={notification.session_id}")
    print(f"    ✓ serial={notification.serial}")
    print(f"    ✓ snapshot_uri={notification.snapshot_uri}")
    print(f"    ✓ deltas={len(notification.deltas)}")

    # 2. snapshot 下载与解析
    print("\n[2] 下载并解析 snapshot.xml...")
    try:
        objects = await fetch_snapshot(notification.snapshot_uri)
    except Exception as e:
        print(f"    ✗ snapshot 解析失败: {e}")
        return
    print(f"    ✓ 提取对象数: {len(objects)}")

    # 按类型统计
    type_counts: dict[str, int] = {}
    for obj in objects:
        type_counts[obj.object_type] = type_counts.get(obj.object_type, 0) + 1
    print(f"    ✓ 类型分布: {type_counts}")

    # 3. CMS 验签 + ROA/证书解析
    print("\n[3] CMS 签名验证 + 对象解析...")
    roa_verified = 0
    roa_failed = 0
    cert_parsed = 0
    total_vrps = 0
    sample_vrp: dict[str, Any] | None = None
    manifest_verified = 0

    for obj in objects:
        if obj.object_type == "roa":
            try:
                parsed_cms = parse_cms(obj.der_data)
                if verify_cms_signature(parsed_cms):
                    roa_verified += 1
                    roa_content = extract_roa_content(parsed_cms.e_content)
                    total_vrps += len(roa_content.prefixes)
                    if sample_vrp is None and roa_content.prefixes:
                        prefix_str, max_len, family = roa_content.prefixes[0]
                        sample_vrp = {
                            "as_id": roa_content.as_id,
                            "prefix": prefix_str,
                            "max_length": max_len,
                            "family": family,
                            "uri": obj.uri,
                        }
                else:
                    roa_failed += 1
            except Exception as e:
                roa_failed += 1
                if roa_failed <= 3:
                    print(f"    ROA 验签失败: {obj.uri}: {e}")

        elif obj.object_type == "manifest":
            try:
                parsed_cms = parse_cms(obj.der_data)
                if verify_cms_signature(parsed_cms):
                    manifest_verified += 1
            except Exception:
                pass

        elif obj.object_type == "certificate":
            try:
                parse_resource_certificate(obj.der_data)
                cert_parsed += 1
            except Exception:
                pass

        # 限制处理数量
        processed = roa_verified + roa_failed + cert_parsed + manifest_verified
        if processed >= max_objects:
            break

    print(f"    ✓ ROA 验签成功: {roa_verified}")
    print(f"    ✗ ROA 验签失败: {roa_failed}")
    print(f"    ✓ Manifest 验签成功: {manifest_verified}")
    print(f"    ✓ 资源证书解析成功: {cert_parsed}")
    print(f"    ✓ 提取 VRP 总数: {total_vrps}")

    if sample_vrp:
        print("\n[4] VRP 样本：")
        print(f"    origin_as={sample_vrp['as_id']}")
        print(f"    prefix={sample_vrp['prefix']}")
        print(f"    max_length={sample_vrp['max_length']}")
        print(f"    family=IPv{sample_vrp['family']}")
        print(f"    uri={sample_vrp['uri']}")

    print("\n" + "=" * 60)
    success = roa_verified > 0 and total_vrps > 0
    if success:
        print("✓ RRDP + CMS 验签联网验证通过")
        print(f"  真实下载 {len(objects)} 个对象，验签 {roa_verified} 个 ROA，提取 {total_vrps} 个 VRP")
    else:
        print("✗ 验证未通过（ROA 验签失败或无 VRP）")
    print("=" * 60)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="RRDP + CMS 验签联网验证")
    parser.add_argument(
        "--rrdp",
        default="https://rrdp.apnic.net/notification.xml",
        help="RRDP notification.xml URI",
    )
    parser.add_argument("--max", type=int, default=200, help="最多验证对象数")
    args = parser.parse_args()
    asyncio.run(main(args.rrdp, args.max))
