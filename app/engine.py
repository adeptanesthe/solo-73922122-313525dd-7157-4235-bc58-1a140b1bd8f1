"""Merkle 入块凭证的逐份核验、分批合并与审计验件核心逻辑。

合并件（bundle）语义
====================
合并件为每笔被覆盖的付款保留 ``position`` 与一组**外部旁支**：
只在某层兄弟子树未被本合并件完全覆盖时，才携带该层兄弟哈希；
兄弟子树已被完全覆盖时，该层由其它条目重算，旁支省略。
奇数层末项与自身配对，该层不存在兄弟，也不占旁支条目。

因此合并件是自洽且最小的：审计员仅凭可信根、交易总数、txid 清单与合并件本身
即可重算根；分批合并与一次合并只取决于“覆盖位置的并集 + 各自路径”，结果一致。
"""

from __future__ import annotations

from .merkle import (
    level_width,
    merkle_depth,
    parent_hash,
)
from .models import (
    BundleEntryIn,
    BundleEntryOut,
    MergeRequest,
    MergeResponse,
    MerkleBundleIn,
    MerkleBundleOut,
    MerkleProofIn,
    VerifyRequest,
    VerifyResponse,
)


class ProofInputError(Exception):
    """语义层面的非法输入或核验失败（整批拒绝，HTTP 422）。"""

    def __init__(self, code: str, message_zh: str, details: dict | None = None):
        super().__init__(message_zh)
        self.code = code
        self.message_zh = message_zh
        self.details = details or {}

    def to_detail(self) -> dict:
        return {
            "code": self.code,
            "message_zh": self.message_zh,
            "details": self.details,
        }


# --------------------------------------------------------------------------- #
# 内部工具
# --------------------------------------------------------------------------- #


def _item_ref(index: int, kind: str, txid: str | None = None) -> dict:
    ref = {"item_index": index, "item_kind": kind}
    if txid is not None:
        ref["txid"] = txid
    return ref


def _sibling_leaf_range(position: int, level: int, tx_count: int) -> tuple[int, int]:
    """position 处节点在 level 层的兄弟节点所覆盖的叶子区间 [lo, hi)。"""
    node_idx = position >> level
    sib_idx = node_idx ^ 1
    lo = sib_idx << level
    hi = min(tx_count, lo + (1 << level))
    return lo, hi


def _is_odd_last(position: int, level: int, tx_count: int) -> bool:
    """该节点在 level 层是否为“奇数层末项”（必须与自身配对）。"""
    width = level_width(tx_count, level)
    idx = position >> level
    return width % 2 == 1 and idx == width - 1


def _structural_check_entry(
    entry: BundleEntryIn,
    tx_count: int,
    depth: int,
    index: int,
    *,
    kind: str,
) -> None:
    """合并件条目的结构校验：位置、层号合法性、自配对层省略等。"""
    ref = _item_ref(index, kind, entry.txid)
    if entry.position >= tx_count:
        raise ProofInputError(
            "position_out_of_range",
            f"第 {index} 份凭证的 position={entry.position} 超出交易总数 {tx_count}",
            {**ref, "position": entry.position, "tx_count": tx_count},
        )
    if len(entry.sibling_levels) != len(entry.sibling_hashes):
        raise ProofInputError(
            "level_hash_length_mismatch",
            f"第 {index} 份凭证的 sibling_levels 与 sibling_hashes 数量不一致",
            ref,
        )
    levels = entry.sibling_levels
    if any(lv < 0 or lv >= depth for lv in levels):
        raise ProofInputError(
            "level_out_of_range",
            f"第 {index} 份凭证存在超出树深 [0, {depth}) 的层号",
            {**ref, "depth": depth, "sibling_levels": levels},
        )
    if len(set(levels)) != len(levels) or levels != sorted(levels):
        raise ProofInputError(
            "levels_not_strictly_increasing",
            f"第 {index} 份凭证的 sibling_levels 必须严格递增且不重复",
            ref,
        )
    for lv in levels:
        if _is_odd_last(entry.position, lv, tx_count):
            raise ProofInputError(
                "self_pair_level_included",
                f"第 {index} 份凭证在第 {lv} 层是奇数层末项，应与自身配对，"
                "该层不存在兄弟哈希，必须从旁支中省略",
                {**ref, "level": lv},
            )


def verify_bundle_crypto(
    merkle_root: str,
    tx_count: int,
    entries: list[BundleEntryIn],
) -> str:
    """对合并件做纯密码学重算，返回重算根；与可信根不符则抛 ProofInputError。

    校验内容：
    - 位置 / 层号结构、重复位置与重复 txid；
    - 旁支最小性：完全覆盖的兄弟子树不得再带哈希，缺失的外部旁支必须报错；
    - 奇数层末项强制自配对；
    - 不同条目对同一外部旁支给出的哈希必须一致；
    - 重算根必须等于可信根。
    """
    depth = merkle_depth(tx_count)
    covered: dict[int, BundleEntryIn] = {}
    seen_txids: set[str] = set()
    for i, entry in enumerate(entries):
        _structural_check_entry(entry, tx_count, depth, i, kind="bundle-entry")
        if entry.position in covered:
            raise ProofInputError(
                "duplicate_position",
                f"合并件中 position={entry.position} 出现了多次",
                {"position": entry.position},
            )
        if entry.txid in seen_txids:
            raise ProofInputError(
                "duplicate_txid",
                f"合并件中 txid {entry.txid} 出现了多次",
                {"txid": entry.txid},
            )
        covered[entry.position] = entry
        seen_txids.add(entry.txid)

    covered_positions = set(covered)
    external: dict[tuple[int, int], str] = {}

    # 逐条目校验旁支最小性，并汇总外部旁支哈希表 (level, sibling_idx) -> hash
    for i, entry in enumerate(entries):
        path = dict(zip(entry.sibling_levels, entry.sibling_hashes))
        for level, sibling_hash in path.items():
            lo, hi = _sibling_leaf_range(entry.position, level, tx_count)
            if all(p in covered_positions for p in range(lo, hi)):
                raise ProofInputError(
                    "redundant_internal_sibling",
                    f"第 {i} 个条目在第 {level} 层的兄弟子树已被合并件完全覆盖，"
                    "该层可由其它条目重算，携带哈希违反最小旁支约定",
                    {"item_index": i, "level": level, "txid": entry.txid},
                )
            sib_idx = (entry.position >> level) ^ 1
            key = (level, sib_idx)
            if key in external and external[key] != sibling_hash:
                raise ProofInputError(
                    "inconsistent_sibling_hash",
                    f"不同条目对第 {level} 层节点 {sib_idx} 给出了不同的兄弟哈希",
                    {
                        "level": level,
                        "node_index": sib_idx,
                        "hash_a": external[key],
                        "hash_b": sibling_hash,
                    },
                )
            external[key] = sibling_hash

    # 全局自底向上重算：内部节点用已覆盖条目，外部节点查旁支表，奇数末项自配对
    current: dict[int, str] = {e.position: e.txid for e in entries}
    width = tx_count
    for level in range(depth):
        nxt: dict[int, str] = {}
        for idx, node_hash in current.items():
            if idx % 2 == 0:
                if width % 2 == 1 and idx == width - 1:
                    nxt[idx // 2] = parent_hash(node_hash, node_hash)
                    continue
                sib_idx = idx + 1
                right = current.get(sib_idx)
                if right is None:
                    right = external.get((level, sib_idx))
                    if right is None:
                        raise ProofInputError(
                            "missing_external_sibling",
                            f"重算到第 {level} 层时缺少节点 {sib_idx} 的外部旁支哈希",
                            {"level": level, "node_index": sib_idx},
                        )
                nxt[idx // 2] = parent_hash(node_hash, right)
            else:
                sib_idx = idx - 1
                left = current.get(sib_idx)
                if left is None:
                    left = external.get((level, sib_idx))
                    if left is None:
                        raise ProofInputError(
                            "missing_external_sibling",
                            f"重算到第 {level} 层时缺少节点 {sib_idx} 的外部旁支哈希",
                            {"level": level, "node_index": sib_idx},
                        )
                nxt[idx // 2] = parent_hash(left, node_hash)
        current = nxt
        width = (width + 1) // 2

    if set(current) != {0}:
        raise ProofInputError(
            "tree_reconstruction_failed",
            "合并件未能收敛到唯一根节点，条目位置集合无法构成连通的重算路径",
        )
    return current[0]


# --------------------------------------------------------------------------- #
# 单笔证明 / 合并件的逐份核验
# --------------------------------------------------------------------------- #


def _check_proof(item: MerkleProofIn, *, root: str, tx_count: int, index: int) -> dict[int, tuple[str, dict[int, str]]]:
    """核验单笔证明，返回 {position: (txid, 全层路径 dict)}。"""
    from .merkle import eval_proof

    ref = _item_ref(index, "proof", item.txid)
    if item.position >= tx_count:
        raise ProofInputError(
            "position_out_of_range",
            f"第 {index} 份证明的 position={item.position} 超出交易总数 {tx_count}",
            {**ref, "position": item.position, "tx_count": tx_count},
        )
    try:
        rebuilt = eval_proof(item.txid, item.position, item.siblings, tx_count)
    except ValueError as exc:
        raise ProofInputError(
            "invalid_proof_path",
            f"第 {index} 份证明路径不合法：{exc}",
            ref,
        ) from exc
    if rebuilt != root:
        raise ProofInputError(
            "root_mismatch",
            f"第 {index} 份证明重算根与可信 Merkle 根不符，整批拒绝",
            {
                **ref,
                "trusted_root": root,
                "rebuilt_root": rebuilt,
            },
        )
    return {item.position: (item.txid, {lv: h for lv, h in enumerate(item.siblings)})}


def _check_bundle(
    item: MerkleBundleIn, *, root: str, tx_count: int, index: int
) -> dict[int, tuple[str, dict[int, str]]]:
    """核验先前合并件，返回其全部条目的 {position: (txid, 稀疏路径 dict)}。"""
    ref = _item_ref(index, "bundle")
    if item.merkle_root != root:
        raise ProofInputError(
            "bundle_root_mismatch",
            f"第 {index} 份合并件声明的 Merkle 根与本次可信根不一致，整批拒绝",
            {
                **ref,
                "trusted_root": root,
                "bundle_root": item.merkle_root,
            },
        )
    if item.tx_count != tx_count:
        raise ProofInputError(
            "bundle_tx_count_mismatch",
            f"第 {index} 份合并件的 tx_count={item.tx_count} 与本次交易总数 {tx_count} 不一致",
            {**ref, "tx_count": tx_count, "bundle_tx_count": item.tx_count},
        )
    rebuilt = verify_bundle_crypto(root, tx_count, item.entries)
    if rebuilt != root:
        raise ProofInputError(
            "root_mismatch",
            f"第 {index} 份合并件重算根与可信 Merkle 根不符，整批拒绝",
            {**ref, "trusted_root": root, "rebuilt_root": rebuilt},
        )
    result: dict[int, tuple[str, dict[int, str]]] = {}
    for entry in item.entries:
        result[entry.position] = (
            entry.txid,
            dict(zip(entry.sibling_levels, entry.sibling_hashes)),
        )
    return result


# --------------------------------------------------------------------------- #
# 合并
# --------------------------------------------------------------------------- #


def _build_minimal_entries(
    covered: dict[int, tuple[str, dict[int, str]]],
    tx_count: int,
) -> list[BundleEntryOut]:
    """依据覆盖并集，把每条路径裁剪为只含外部旁支的最小条目。"""
    covered_positions = set(covered)
    depth = merkle_depth(tx_count)
    entries: list[BundleEntryOut] = []
    for position in sorted(covered_positions):
        txid, source_path = covered[position]
        kept_levels: list[int] = []
        kept_hashes: list[str] = []
        for level in range(depth):
            if _is_odd_last(position, level, tx_count):
                continue  # 自配对层，无兄弟
            lo, hi = _sibling_leaf_range(position, level, tx_count)
            if all(p in covered_positions for p in range(lo, hi)):
                continue  # 兄弟子树已被完全覆盖，由其它条目重算
            sibling_hash = source_path.get(level)
            if sibling_hash is None:
                # 理论上不可达：子集合并件省略的层必然是其内部层，并集后仍是内部层
                raise ProofInputError(
                    "missing_external_sibling",
                    f"位置 {position} 的凭证缺少第 {level} 层外部旁支，无法完成合并",
                    {"position": position, "level": level},
                )
            kept_levels.append(level)
            kept_hashes.append(sibling_hash)
        entries.append(
            BundleEntryOut(
                txid=txid,
                position=position,
                sibling_levels=kept_levels,
                sibling_hashes=kept_hashes,
            )
        )
    return entries


def merge_proofs(req: MergeRequest) -> MergeResponse:
    """逐份核验并合并；任一凭证不符即指出是哪份并拒绝整批。"""
    root = req.merkle_root
    tx_count = req.tx_count
    covered: dict[int, tuple[str, dict[int, str]]] = {}

    for index, item in enumerate(req.items):
        if item.kind == "proof":
            part = _check_proof(item, root=root, tx_count=tx_count, index=index)
        else:
            part = _check_bundle(item, root=root, tx_count=tx_count, index=index)

        for position, (txid, _path) in part.items():
            if position in covered:
                old_txid = covered[position][0]
                if old_txid != txid:
                    raise ProofInputError(
                        "conflicting_position_txid",
                        f"第 {index} 份凭证与先前凭证在同一位置 {position} "
                        "声明了不同 txid，整批拒绝",
                        {
                            "item_index": index,
                            "position": position,
                            "txid_a": old_txid,
                            "txid_b": txid,
                        },
                    )
                # 同一笔付款的重复凭证：保留旁支更全的一份路径并集
                merged_path = dict(covered[position][1])
                merged_path.update(_path_from(part, position))
                covered[position] = (txid, merged_path)
            else:
                covered[position] = (txid, dict(_path_from(part, position)))

    entries = _build_minimal_entries(covered, tx_count)

    # 自检：构造出的合并件必须独立重算出可信根
    rebuilt = verify_bundle_crypto(root, tx_count, entries)
    if rebuilt != root:
        raise ProofInputError(
            "root_mismatch",
            "合并件自检失败：裁剪后的最小旁支无法重算出可信根",
            {"trusted_root": root, "rebuilt_root": rebuilt},
        )

    bundle = MerkleBundleOut(
        merkle_root=root,
        tx_count=tx_count,
        entry_count=len(entries),
        entries=entries,
    )
    return MergeResponse(
        summary_zh=(
            f"本批 {len(req.items)} 份凭证全部核验通过；合并件覆盖 {len(entries)} 笔付款，"
            "已按最小旁支裁剪并独立重算根通过"
        ),
        merkle_root=root,
        tx_count=tx_count,
        batch_item_count=len(req.items),
        bundle=bundle,
    )


def _path_from(
    part: dict[int, tuple[str, dict[int, str]]], position: int
) -> dict[int, str]:
    return part[position][1]


# --------------------------------------------------------------------------- #
# 审计员验件
# --------------------------------------------------------------------------- #


def verify_bundle(req: VerifyRequest) -> VerifyResponse:
    """审计员验件：可信根、交易总数、txid 清单、密码学重算全部通过才算 valid。"""
    root = req.merkle_root
    tx_count = req.tx_count
    expected = req.expected_txids
    bundle = req.bundle
    base = {
        "merkle_root": root,
        "tx_count": tx_count,
        "expected_count": len(expected),
        "bundle_entry_count": len(bundle.entries),
    }

    def fail(code: str, message_zh: str, details: dict | None = None) -> VerifyResponse:
        return VerifyResponse(
            valid=False,
            summary_zh=f"验件不通过：{message_zh}",
            matched_txids=[],
            failure={"code": code, "message_zh": message_zh, "details": details or {}},
            **base,
        )

    if len(set(expected)) != len(expected):
        # 清单本身不合法，按请求错误由上层转 422
        raise ProofInputError(
            "duplicate_expected_txid",
            "待核对 txid 清单存在重复项，审计清单必须是唯一集合",
            {"duplicates": sorted({t for t in expected if expected.count(t) > 1})},
        )

    if bundle.tx_count != tx_count:
        return fail(
            "tx_count_mismatch",
            f"合并件声明 tx_count={bundle.tx_count}，与审计员持有的交易总数 {tx_count} 不一致",
            {"trusted_tx_count": tx_count, "bundle_tx_count": bundle.tx_count},
        )
    if bundle.merkle_root != root:
        return fail(
            "root_mismatch",
            "合并件声明的 Merkle 根与审计员可信根不一致",
            {"trusted_root": root, "bundle_root": bundle.merkle_root},
        )

    bundle_txids = [e.txid for e in bundle.entries]
    expected_set = set(expected)
    bundle_set = set(bundle_txids)
    if len(bundle_txids) != len(bundle_set):
        return fail(
            "duplicate_txid",
            "合并件内部存在重复 txid，条目不合法",
            {"duplicates": sorted({t for t in bundle_txids if bundle_txids.count(t) > 1})},
        )
    missing = sorted(expected_set - bundle_set)
    extra = sorted(bundle_set - expected_set)
    if missing or extra:
        return fail(
            "txid_set_mismatch",
            "合并件覆盖的付款与待核对清单不一致（少一笔或多一笔均不通过）",
            {"missing_txids": missing, "extra_txids": extra},
        )

    try:
        rebuilt = verify_bundle_crypto(root, tx_count, bundle.entries)
    except ProofInputError as exc:
        return fail(exc.code, exc.message_zh, exc.details)

    if rebuilt != root:
        return fail(
            "root_mismatch",
            "按合并件旁支重算的 Merkle 根与可信根不符",
            {"trusted_root": root, "rebuilt_root": rebuilt},
        )

    matched = [e.txid for e in sorted(bundle.entries, key=lambda e: e.position)]
    return VerifyResponse(
        valid=True,
        summary_zh=(
            f"验件通过：合并件覆盖的 {len(matched)} 笔付款与待核对清单完全一致，"
            "且仅凭合并件旁支重算的 Merkle 根等于可信根"
        ),
        matched_txids=matched,
        failure=None,
        **base,
    )
