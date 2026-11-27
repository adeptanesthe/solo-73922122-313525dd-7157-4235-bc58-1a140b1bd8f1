"""Merkle 原语测试：已知答案、独立内部字节序 oracle、随机树全叶子证明。"""

from __future__ import annotations

import hashlib
import itertools
import os

import pytest

from app.merkle import (
    build_tree,
    eval_proof,
    hash256,
    make_proof,
    merkle_depth,
    merkle_root,
    parent_hash,
    level_width,
)

# --------------------------------------------------------------------------- #
# 已知答案 / 真实链锚点
# --------------------------------------------------------------------------- #


def test_hash256_empty_known_answer():
    # 比特币双 SHA-256("") 的标准值
    assert hash256(b"").hex() == (
        "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456"
    )
    # 内层是普通 SHA-256("")
    assert hashlib.sha256(b"").hexdigest() == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )


def test_genesis_block_single_tx_root():
    # 比特币创世块只有 coinbase 一笔交易，Merkle 根就是该 txid（显示字节序）
    genesis_coinbase = (
        "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
    )
    assert merkle_root([genesis_coinbase]) == genesis_coinbase
    assert eval_proof(genesis_coinbase, 0, [], 1) == genesis_coinbase


def test_block1_single_tx_root():
    # 区块 1 同样只有一笔 coinbase，根等于叶子
    block1_coinbase = (
        "0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098"
    )
    assert merkle_root([block1_coinbase]) == block1_coinbase


def test_real_bitcoin_block_170_vector():
    """真实主链区块 170（2 笔交易）的端到端向量，数据取自区块原始 hex 解析。"""
    txids = [
        "b1fea52486ce0c62bb442b530a3f0132b826c74e473d1f2c220bfa78111c5082",
        "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16",
    ]
    trusted_root = (
        "7dac2c5666815c17a3b36427de37bb9d2e2c5ccec3f8633eb91a4205cb4c10ff"
    )
    assert merkle_root(txids) == trusted_root
    proof1 = make_proof(txids, 1)
    assert proof1 == [txids[0]]
    assert eval_proof(txids[1], 1, proof1, 2) == trusted_root


# --------------------------------------------------------------------------- #
# 独立 oracle：严格按 Bitcoin Core 内部字节序（reverse → 拼接 → hash256 → reverse）
# --------------------------------------------------------------------------- #


def _internal_order_root(display_leaves: list[str]) -> str:
    """与被测实现完全独立的写法：模拟节点内部字节序流程。"""
    row = [bytes.fromhex(h)[::-1] for h in display_leaves]  # 显示序 -> 内部序
    while len(row) > 1:
        nxt = []
        for i in range(0, len(row), 2):
            left = row[i]
            right = row[i + 1] if i + 1 < len(row) else left  # 奇数末项自配对
            nxt.append(hash256(left + right))
        row = nxt
    return row[0][::-1].hex()  # 内部序根 -> 显示序


def test_display_order_matches_bitcoin_internal_order_oracle():
    for n in itertools.chain(range(1, 41), (63, 64, 65, 100, 127, 128, 129, 257)):
        leaves = [hashlib.sha256(f"leaf-{n}-{i}".encode()).hexdigest() for i in range(n)]
        assert merkle_root(leaves) == _internal_order_root(leaves)


def test_parent_hash_equivalent_to_reverse_protocol():
    a = hashlib.sha256(b"a").hexdigest()
    b = hashlib.sha256(b"b").hexdigest()
    # 节点内部字节序协议：reverse(a)||reverse(b) -> hash256（内部序）-> reverse 回显示序
    internal = hash256(bytes.fromhex(a)[::-1] + bytes.fromhex(b)[::-1])
    expected = internal[::-1].hex()
    assert parent_hash(a, b) == expected
    # 反向确认：显示序直接拼接（错误做法）与协议结果不同，证明不能跳过 reverse
    wrong = hash256(bytes.fromhex(a) + bytes.fromhex(b))[::-1].hex()
    assert wrong != expected


# --------------------------------------------------------------------------- #
# 树结构
# --------------------------------------------------------------------------- #


def test_depth_and_level_widths():
    assert merkle_depth(1) == 0
    assert merkle_depth(2) == 1
    assert merkle_depth(13) == 4  # 13->7->4->2->1
    widths = [level_width(13, lv) for lv in range(5)]
    assert widths == [13, 7, 4, 2, 1]


def test_build_tree_levels_shrink_with_self_pair():
    leaves = [hashlib.sha256(f"x{i}".encode()).hexdigest() for i in range(5)]
    levels = build_tree(leaves)
    assert [len(lv) for lv in levels] == [5, 3, 2, 1]
    # 第一层末项是 H(x4||x4)
    assert levels[1][-1] == parent_hash(leaves[4], leaves[4])


# --------------------------------------------------------------------------- #
# 证明生成 / 重算：随机树的每一个叶子
# --------------------------------------------------------------------------- #


def _pseudo_leaves(n: int, seed: int) -> list[str]:
    import hashlib as _h

    return [_h.sha256(f"seed-{seed}-leaf-{i}".encode()).hexdigest() for i in range(n)]


@pytest.mark.parametrize("n", list(range(1, 33)) + [63, 64, 65, 100, 200, 500])
def test_make_and_eval_proof_for_every_leaf(n):
    leaves = _pseudo_leaves(n, seed=n)
    root = merkle_root(leaves)
    tree = build_tree(leaves)
    depth = merkle_depth(n)
    for pos in range(n):
        proof = make_proof(leaves, pos)
        assert len(proof) == depth
        # 每个兄弟哈希都必须真实存在于对应树层
        idx = pos
        for lv, sibling in enumerate(proof):
            width = level_width(n, lv)
            sib_idx = (idx ^ 1) if not (width % 2 == 1 and idx == width - 1) else idx
            assert sibling == tree[lv][sib_idx]
            idx //= 2
        assert eval_proof(leaves[pos], pos, proof, n) == root


def test_proof_rejects_wrong_position():
    leaves = _pseudo_leaves(6, 1)
    proof = make_proof(leaves, 2)
    with pytest.raises(ValueError):
        eval_proof(leaves[2], 5, proof, 6)


def test_proof_rejects_bad_path_length():
    leaves = _pseudo_leaves(8, 2)
    proof = make_proof(leaves, 0)
    with pytest.raises(ValueError):
        eval_proof(leaves[0], 0, proof[:-1], 8)
    with pytest.raises(ValueError):
        eval_proof(leaves[0], 0, proof + [proof[0]], 8)


def test_odd_level_self_pair_must_use_itself():
    # n=5：位置 4 在叶子层是奇数末项，兄弟必须是自身
    leaves = _pseudo_leaves(5, 3)
    proof = make_proof(leaves, 4)
    assert proof[0] == leaves[4]  # 自配对
    bogus = list(proof)
    bogus[0] = hashlib.sha256(b"not-self").hexdigest()
    with pytest.raises(ValueError, match="自配对"):
        eval_proof(leaves[4], 4, bogus, 5)
    # 正确的自配对可以重算出根
    assert eval_proof(leaves[4], 4, proof, 5) == merkle_root(leaves)


def test_any_layer_tamper_fails():
    leaves = _pseudo_leaves(13, 4)
    root = merkle_root(leaves)
    for pos in (0, 3, 8, 12):
        proof = make_proof(leaves, pos)
        for lv in range(len(proof)):
            broken = list(proof)
            broken[lv] = hashlib.sha256(os.urandom(8)).hexdigest()
            if broken == proof:
                continue
            # 自配对层被改会在路径校验阶段直接拒绝；其余层重算根不等于可信根
            try:
                rebuilt = eval_proof(leaves[pos], pos, broken, 13)
            except ValueError:
                continue
            assert rebuilt != root


def test_uppercase_hex_accepted_and_normalized():
    leaves = _pseudo_leaves(4, 5)
    proof = make_proof(leaves, 1)
    rebuilt = eval_proof(leaves[1].upper(), 1, [s.upper() for s in proof], 4)
    assert rebuilt == merkle_root(leaves)
