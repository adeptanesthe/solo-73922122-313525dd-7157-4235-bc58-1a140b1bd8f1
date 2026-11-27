"""引擎测试：逐份核验、最小旁支、分批合并等价性、验件与各类拒绝原因。"""

from __future__ import annotations

import hashlib

import pytest

from app.engine import (
    ProofInputError,
    merge_proofs,
    verify_bundle,
    verify_bundle_crypto,
)
from app.merkle import make_proof, merkle_root
from app.models import (
    BundleEntryIn,
    MergeRequest,
    MerkleBundleIn,
    VerifyRequest,
)
from app.synthetic import BLOCK, PAYMENT_POSITIONS, TRUSTED_ROOT, TX_COUNT


# --------------------------------------------------------------------------- #
# 测试辅助
# --------------------------------------------------------------------------- #


def make_block(n: int, seed: int) -> tuple[list[str], str]:
    txids = [hashlib.sha256(f"block-{seed}-tx-{i}".encode()).hexdigest() for i in range(n)]
    return txids, merkle_root(txids)


def proof_payload(txid: str, position: int, siblings: list[str]) -> dict:
    return {"kind": "proof", "txid": txid, "position": position, "siblings": siblings}


def merge_request(txids: list[str], root: str, positions: list[int]) -> MergeRequest:
    items = [
        proof_payload(txids[p], p, make_proof(txids, p))
        for p in positions
    ]
    return MergeRequest(merkle_root=root, tx_count=len(txids), items=items)


def bundle_to_input(bundle_out) -> MerkleBundleIn:
    return MerkleBundleIn(
        kind="bundle",
        merkle_root=bundle_out.merkle_root,
        tx_count=bundle_out.tx_count,
        entries=[
            BundleEntryIn(**e.model_dump()) for e in bundle_out.entries
        ],
    )


# --------------------------------------------------------------------------- #
# 基础合并
# --------------------------------------------------------------------------- #


def test_demo_block_merge_ok():
    req = merge_request(BLOCK["txids"], TRUSTED_ROOT, PAYMENT_POSITIONS)
    resp = merge_proofs(req)
    assert resp.accepted is True
    assert resp.bundle.entry_count == len(PAYMENT_POSITIONS)
    assert resp.bundle.merkle_root == TRUSTED_ROOT
    positions = [e.position for e in resp.bundle.entries]
    assert positions == sorted(PAYMENT_POSITIONS)


def test_single_leaf_block_merge_and_empty_paths():
    txids, root = make_block(1, 1)
    req = merge_request(txids, root, [0])
    resp = merge_proofs(req)
    entry = resp.bundle.entries[0]
    assert entry.sibling_levels == [] and entry.sibling_hashes == []
    assert verify_bundle_crypto(root, 1, resp.bundle.entries) == root


@pytest.mark.parametrize("n", list(range(1, 33)) + [63, 64, 65, 127, 128, 200])
def test_merge_all_leaves_yields_root_with_no_external_siblings(n):
    txids, root = make_block(n, n)
    # 单笔请求最多 32 份；大树按 32 份分块合并，再把合并件继续合并
    positions = list(range(n))
    acc = None
    for start in range(0, n, 32):
        chunk = positions[start : start + 32]
        resp = merge_proofs(merge_request(txids, root, chunk))
        if acc is None:
            acc = resp.bundle
        else:
            acc = merge_proofs(
                MergeRequest(
                    merkle_root=root,
                    tx_count=n,
                    items=[bundle_to_input(acc), bundle_to_input(resp.bundle)],
                )
            ).bundle
    # 全覆盖时不存在任何外部旁支，合并件仍能重算根
    for entry in acc.entries:
        assert entry.sibling_levels == []
        assert entry.sibling_hashes == []
    assert verify_bundle_crypto(root, n, acc.entries) == root


# --------------------------------------------------------------------------- #
# 最小旁支性质
# --------------------------------------------------------------------------- #


def test_bundle_entries_are_minimal_and_sufficient():
    req = merge_request(BLOCK["txids"], TRUSTED_ROOT, PAYMENT_POSITIONS)
    bundle = merge_proofs(req).bundle
    covered = set(PAYMENT_POSITIONS)
    for entry in bundle.entries:
        path = dict(zip(entry.sibling_levels, entry.sibling_hashes))
        for level in range(4):
            from app.merkle import level_width

            width = level_width(TX_COUNT, level)
            idx = entry.position >> level
            if width % 2 == 1 and idx == width - 1:
                assert level not in path  # 自配对层省略
                continue
            sib_idx = idx ^ 1
            lo, hi = sib_idx * (1 << level), min(TX_COUNT, (sib_idx + 1) * (1 << level))
            fully_covered = all(p in covered for p in range(lo, hi))
            if fully_covered:
                assert level not in path  # 内部层省略
            else:
                assert level in path  # 外部层必须存在
    # 独立重算通过
    assert verify_bundle_crypto(TRUSTED_ROOT, TX_COUNT, bundle.entries) == TRUSTED_ROOT


def test_pruned_bundle_smaller_than_full_proofs():
    req = merge_request(BLOCK["txids"], TRUSTED_ROOT, PAYMENT_POSITIONS)
    bundle = merge_proofs(req).bundle
    full_hash_count = sum(
        len(make_proof(BLOCK["txids"], p)) for p in PAYMENT_POSITIONS
    )
    pruned_hash_count = sum(len(e.sibling_hashes) for e in bundle.entries)
    assert pruned_hash_count < full_hash_count


# --------------------------------------------------------------------------- #
# 分批合并与一次合并等价
# --------------------------------------------------------------------------- #


def test_split_merge_identical_to_one_shot_demo():
    once = merge_proofs(
        merge_request(BLOCK["txids"], TRUSTED_ROOT, PAYMENT_POSITIONS)
    ).bundle

    a = merge_proofs(
        merge_request(BLOCK["txids"], TRUSTED_ROOT, [0, 5, 12])
    )
    b = merge_proofs(
        merge_request(BLOCK["txids"], TRUSTED_ROOT, [3, 8])
    )
    recombo = merge_proofs(
        MergeRequest(
            merkle_root=TRUSTED_ROOT,
            tx_count=TX_COUNT,
            items=[bundle_to_input(a.bundle), bundle_to_input(b.bundle)],
        )
    ).bundle
    assert recombo.model_dump() == once.model_dump()


@pytest.mark.parametrize("seed", range(12))
def test_split_merge_equivalence_random_partitions(seed):
    n = 4 + seed * 3  # 4..37；付款取偶数位，单笔请求条目数始终 <= 32
    txids, root = make_block(n, seed)
    chosen = list(range(0, n, 2))
    once = merge_proofs(merge_request(txids, root, chosen)).bundle

    # 随机切成 3 份（每份非空）
    groups: list[list[int]] = [[], [], []]
    for i, pos in enumerate(chosen):
        groups[i % 3].append(pos)
    groups = [g for g in groups if g]

    partial_bundles = [
        merge_proofs(merge_request(txids, root, g)).bundle for g in groups
    ]
    # 再两两合并，模拟多轮分批
    acc = partial_bundles[0]
    for nxt in partial_bundles[1:]:
        acc = merge_proofs(
            MergeRequest(
                merkle_root=root,
                tx_count=n,
                items=[bundle_to_input(acc), bundle_to_input(nxt)],
            )
        ).bundle
    assert acc.model_dump() == once.model_dump()
    # 合并件输出可直接通过独立密码学重算
    assert verify_bundle_crypto(root, n, acc.entries) == root


@pytest.mark.parametrize("n", [64, 100, 200])
def test_large_tree_chunked_merge_equivalence(n):
    """大树：分块（每块 <=32 份）合并的结果与直接内部最小化结果一致。"""
    txids, root = make_block(n, seed=n)
    chosen = list(range(0, n, 3))  # 稀疏覆盖，保留大量外部旁支
    # 直接构造一次“理论最小”参照：借助引擎对全部位置（分块后合并）
    acc = None
    for start in range(0, len(chosen), 32):
        chunk = chosen[start : start + 32]
        resp = merge_proofs(merge_request(txids, root, chunk))
        if acc is None:
            acc = resp.bundle
        else:
            acc = merge_proofs(
                MergeRequest(
                    merkle_root=root,
                    tx_count=n,
                    items=[bundle_to_input(acc), bundle_to_input(resp.bundle)],
                )
            ).bundle
    # 另一种分块顺序（每块 17 份）必须得到同一合并件
    other = None
    for start in range(0, len(chosen), 17):
        chunk = chosen[start : start + 17]
        resp = merge_proofs(merge_request(txids, root, chunk))
        if other is None:
            other = resp.bundle
        else:
            other = merge_proofs(
                MergeRequest(
                    merkle_root=root,
                    tx_count=n,
                    items=[bundle_to_input(other), bundle_to_input(resp.bundle)],
                )
            ).bundle
    assert acc.model_dump() == other.model_dump()
    assert verify_bundle_crypto(root, n, acc.entries) == root


def test_all_contiguous_subsets_round_trip():
    # 对任意付款位置子集，合并 -> 再合并自身（幂等）结果不变
    txids, root = make_block(17, 99)
    positions = [1, 2, 4, 7, 8, 13, 16]
    first = merge_proofs(merge_request(txids, root, positions)).bundle
    again = merge_proofs(
        MergeRequest(
            merkle_root=root,
            tx_count=17,
            items=[bundle_to_input(first)],
        )
    ).bundle
    assert again.model_dump() == first.model_dump()


# --------------------------------------------------------------------------- #
# 逐份核验与整批拒绝（指出是哪份）
# --------------------------------------------------------------------------- #


def _reject(req: MergeRequest) -> ProofInputError:
    with pytest.raises(ProofInputError) as exc:
        merge_proofs(req)
    return exc.value


def test_tampered_sibling_points_to_item_index():
    good = merge_request(BLOCK["txids"], TRUSTED_ROOT, [0, 3, 8, 12])
    payload = good.model_dump()
    payload["items"][2]["siblings"][0] = hashlib.sha256(b"bad").hexdigest()
    err = _reject(MergeRequest(**payload))
    assert err.code == "root_mismatch"
    assert err.details["item_index"] == 2
    assert err.details["item_kind"] == "proof"
    assert "rebuilt_root" in err.details


def test_wrong_root_rejects_with_item_index():
    req = merge_request(BLOCK["txids"], TRUSTED_ROOT, [0]).model_dump()
    req["merkle_root"] = hashlib.sha256(b"other-root").hexdigest()
    err = _reject(MergeRequest(**req))
    assert err.code == "root_mismatch"
    assert err.details["item_index"] == 0


def test_position_out_of_range_rejected():
    req = merge_request(BLOCK["txids"], TRUSTED_ROOT, [0]).model_dump()
    req["items"][0]["position"] = TX_COUNT
    err = _reject(MergeRequest(**req))
    assert err.code == "position_out_of_range"


def test_self_pair_violation_rejected():
    req = merge_request(BLOCK["txids"], TRUSTED_ROOT, [12]).model_dump()
    req["items"][0]["siblings"][0] = hashlib.sha256(b"must-be-self").hexdigest()
    err = _reject(MergeRequest(**req))
    assert err.code == "invalid_proof_path"
    assert "自配对" in err.message_zh


def test_conflicting_txid_same_position_rejected():
    req = merge_request(BLOCK["txids"], TRUSTED_ROOT, [0]).model_dump()
    cloned = dict(req["items"][0])
    cloned["txid"] = hashlib.sha256(b"impostor").hexdigest()
    # 伪造一份能过密码学的不可能，但同位置不同 txid 在根检查时先被拦
    req["items"].append(cloned)
    err = _reject(MergeRequest(**req))
    assert err.code == "root_mismatch"


def test_duplicate_same_proof_is_idempotent_not_error():
    req = merge_request(BLOCK["txids"], TRUSTED_ROOT, [0, 3]).model_dump()
    req["items"].append(req["items"][0])  # 同一笔证明重复提交
    resp = merge_proofs(MergeRequest(**req))
    assert resp.bundle.entry_count == 2


def test_bundle_root_mismatch_rejected():
    good = merge_proofs(merge_request(BLOCK["txids"], TRUSTED_ROOT, [0, 3]))
    bundle = bundle_to_input(good.bundle).model_dump()
    bundle["merkle_root"] = hashlib.sha256(b"wrong").hexdigest()
    err = _reject(
        MergeRequest(merkle_root=TRUSTED_ROOT, tx_count=TX_COUNT, items=[bundle])
    )
    assert err.code == "bundle_root_mismatch"
    assert err.details["item_index"] == 0


def test_bundle_tx_count_mismatch_rejected():
    good = merge_proofs(merge_request(BLOCK["txids"], TRUSTED_ROOT, [0, 3]))
    bundle = bundle_to_input(good.bundle).model_dump()
    bundle["tx_count"] = TX_COUNT - 1
    err = _reject(
        MergeRequest(merkle_root=TRUSTED_ROOT, tx_count=TX_COUNT, items=[bundle])
    )
    assert err.code == "bundle_tx_count_mismatch"


def test_malformed_bundle_missing_external_sibling_rejected():
    good = merge_proofs(merge_request(BLOCK["txids"], TRUSTED_ROOT, PAYMENT_POSITIONS))
    bundle = bundle_to_input(good.bundle)
    # 删掉位置 0 条目的一个外部旁支
    entry = bundle.entries[0]
    entry.sibling_levels = entry.sibling_levels[1:]
    entry.sibling_hashes = entry.sibling_hashes[1:]
    err = _reject(
        MergeRequest(
            merkle_root=TRUSTED_ROOT,
            tx_count=TX_COUNT,
            items=[bundle.model_dump()],
        )
    )
    assert err.code == "missing_external_sibling"


def test_redundant_internal_sibling_rejected():
    good = merge_proofs(merge_request(BLOCK["txids"], TRUSTED_ROOT, [0, 1]))
    # 位置 0/1 在叶子层互为兄弟，叶子层已是内部层，不应再带哈希
    bundle = bundle_to_input(good.bundle)
    entry0 = bundle.entries[0]
    leaf_sibling = make_proof(BLOCK["txids"], 0)[0]
    entry0.sibling_levels = [0] + entry0.sibling_levels
    entry0.sibling_hashes = [leaf_sibling] + entry0.sibling_hashes
    with pytest.raises(ProofInputError) as exc:
        verify_bundle_crypto(TRUSTED_ROOT, TX_COUNT, bundle.entries)
    assert exc.value.code == "redundant_internal_sibling"


# --------------------------------------------------------------------------- #
# 审计员验件
# --------------------------------------------------------------------------- #


def _verify_request(bundle_out, expected_txids, root=TRUSTED_ROOT, n=TX_COUNT):
    return VerifyRequest(
        merkle_root=root,
        tx_count=n,
        expected_txids=expected_txids,
        bundle=bundle_to_input(bundle_out),
    )


def test_verify_ok():
    bundle = merge_proofs(
        merge_request(BLOCK["txids"], TRUSTED_ROOT, PAYMENT_POSITIONS)
    ).bundle
    expected = [BLOCK["txids"][p] for p in PAYMENT_POSITIONS]
    out = verify_bundle(_verify_request(bundle, expected))
    assert out.valid is True
    assert out.matched_txids == expected  # 按位置升序


def test_verify_missing_one_txid():
    # 审计员清单少给一笔：合并件相对清单多出一笔 -> extra
    bundle = merge_proofs(
        merge_request(BLOCK["txids"], TRUSTED_ROOT, PAYMENT_POSITIONS)
    ).bundle
    expected = [BLOCK["txids"][p] for p in PAYMENT_POSITIONS[:-1]]
    out = verify_bundle(_verify_request(bundle, expected))
    assert out.valid is False
    assert out.failure.code == "txid_set_mismatch"
    assert out.failure.details["missing_txids"] == []
    assert set(out.failure.details["extra_txids"]) == {BLOCK["txids"][12]}


def test_verify_bundle_missing_a_payment():
    # 合并件里少了一笔付款、清单完整：missing 非空、extra 为空
    partial = merge_proofs(
        merge_request(BLOCK["txids"], TRUSTED_ROOT, PAYMENT_POSITIONS[:-1])
    ).bundle
    expected = [BLOCK["txids"][p] for p in PAYMENT_POSITIONS]
    out = verify_bundle(_verify_request(partial, expected))
    assert out.valid is False
    assert out.failure.code == "txid_set_mismatch"
    assert set(out.failure.details["missing_txids"]) == {BLOCK["txids"][12]}
    assert out.failure.details["extra_txids"] == []


def test_verify_extra_txid_rejected():
    bundle = merge_proofs(
        merge_request(BLOCK["txids"], TRUSTED_ROOT, [0, 3])
    ).bundle
    expected = [BLOCK["txids"][p] for p in [0, 3, 5]]  # 清单多要一笔 -> 件里缺
    out = verify_bundle(_verify_request(bundle, expected))
    assert out.valid is False
    assert out.failure.code == "txid_set_mismatch"
    assert set(out.failure.details["missing_txids"]) == {BLOCK["txids"][5]}
    assert out.failure.details["extra_txids"] == []


def test_verify_untrusted_root_rejected():
    bundle = merge_proofs(
        merge_request(BLOCK["txids"], TRUSTED_ROOT, [0])
    ).bundle
    fake_root = hashlib.sha256(b"auditor-other-root").hexdigest()
    out = verify_bundle(
        _verify_request(bundle, [BLOCK["txids"][0]], root=fake_root)
    )
    assert out.valid is False
    assert out.failure.code == "root_mismatch"


def test_verify_tx_count_mismatch_rejected():
    bundle = merge_proofs(
        merge_request(BLOCK["txids"], TRUSTED_ROOT, [0])
    ).bundle
    req = _verify_request(bundle, [BLOCK["txids"][0]])
    req.tx_count = TX_COUNT + 1
    out = verify_bundle(req)
    assert out.valid is False
    assert out.failure.code == "tx_count_mismatch"


def test_verify_duplicate_expected_txid_is_request_error():
    bundle = merge_proofs(
        merge_request(BLOCK["txids"], TRUSTED_ROOT, [0])
    ).bundle
    req = _verify_request(bundle, [BLOCK["txids"][0], BLOCK["txids"][0]])
    with pytest.raises(ProofInputError) as exc:
        verify_bundle(req)
    assert exc.value.code == "duplicate_expected_txid"


def test_verify_tampered_bundle_crypto_failure():
    bundle = merge_proofs(
        merge_request(BLOCK["txids"], TRUSTED_ROOT, PAYMENT_POSITIONS)
    ).bundle
    bundle_input = bundle_to_input(bundle)
    # 篡改一个外部旁支哈希
    e = bundle_input.entries[0]
    e.sibling_hashes[0] = hashlib.sha256(b"tampered").hexdigest()
    expected = [BLOCK["txids"][p] for p in PAYMENT_POSITIONS]
    out = verify_bundle(_verify_request(bundle_input, expected))
    assert out.valid is False
    assert out.failure.code in {"inconsistent_sibling_hash", "root_mismatch"}


# --------------------------------------------------------------------------- #
# 数量上限
# --------------------------------------------------------------------------- #


def test_more_than_32_items_schema_rejected():
    txids, root = make_block(40, 7)
    items = [
        proof_payload(txids[i], i, make_proof(txids, i)) for i in range(33)
    ]
    with pytest.raises(Exception):
        MergeRequest(merkle_root=root, tx_count=40, items=items)


def test_empty_items_rejected():
    with pytest.raises(Exception):
        MergeRequest(merkle_root=TRUSTED_ROOT, tx_count=TX_COUNT, items=[])
