"""合成数据：供 /docs 示例与 GET /api/demo 使用（全部为虚构数据，离线生成）。

构造一个 13 笔交易的合成区块：13 -> 7 -> 4 -> 2 -> 1，叶子层与第 1 层都是奇数，
天然覆盖“末项与自身配对”规则。钱包的 5 笔付款散落在不同位置，演示：
① 一次提交 5 份单笔证明直接合并；
② 拆成 3 + 2 两批，先各自合并、再把两个合并件合并，结果与①完全相同；
③ 审计员拿可信根 + txid 清单验件；
④ 一份被篡改的证明导致整批被拒并指出是哪份。
"""

from __future__ import annotations

import hashlib
from typing import Any

from .merkle import build_tree, make_proof

BLOCK_TAG = "offline-merkle-demo/v2/block-888888"
TX_COUNT = 13
# 钱包在该块中的 5 笔付款位置（散落在奇数/偶数、自配对等不同情形）
PAYMENT_POSITIONS = [0, 3, 5, 8, 12]
BATCH_A_POSITIONS = [0, 5, 12]
BATCH_B_POSITIONS = [3, 8]


def demo_txid(index: int) -> str:
    """由位置生成确定性的 64 位假 txid（显示字节序 hex）。"""
    return hashlib.sha256(f"{BLOCK_TAG}/tx/{index}".encode()).hexdigest()


def build_demo_block() -> dict[str, Any]:
    """构造合成区块：返回 txids、各层节点与可信 Merkle 根。"""
    txids = [demo_txid(i) for i in range(TX_COUNT)]
    levels = build_tree(txids)
    return {
        "block_note": "合成区块，数据全部虚构；13 笔交易，叶子层/第一层均为奇数，含自配对",
        "tx_count": TX_COUNT,
        "txids": txids,
        "tree_levels": levels,
        "merkle_root": levels[-1][0],
    }


def proof_item(position: int, block: dict[str, Any]) -> dict[str, Any]:
    return {
        "kind": "proof",
        "txid": block["txids"][position],
        "position": position,
        "siblings": make_proof(block["txids"], position),
    }


BLOCK = build_demo_block()
TRUSTED_ROOT = BLOCK["merkle_root"]
PAYMENT_TXIDS = [BLOCK["txids"][p] for p in PAYMENT_POSITIONS]

# --------------------------------------------------------------------------- #
# 示例 1（默认）：5 份单笔证明一次合并
# --------------------------------------------------------------------------- #

EXAMPLE_MERGE_ONCE: dict[str, Any] = {
    "merkle_root": TRUSTED_ROOT,
    "tx_count": TX_COUNT,
    "items": [proof_item(p, BLOCK) for p in PAYMENT_POSITIONS],
}

# --------------------------------------------------------------------------- #
# 示例 2：分批合并的第一批（3 份）与第二批（2 份）
# 这两份请求可以各自先调用合并接口，拿到 bundle 后再用 EXAMPLE_MERGE_BUNDLES 合并
# --------------------------------------------------------------------------- #

EXAMPLE_MERGE_BATCH_A: dict[str, Any] = {
    "merkle_root": TRUSTED_ROOT,
    "tx_count": TX_COUNT,
    "items": [proof_item(p, BLOCK) for p in BATCH_A_POSITIONS],
}

EXAMPLE_MERGE_BATCH_B: dict[str, Any] = {
    "merkle_root": TRUSTED_ROOT,
    "tx_count": TX_COUNT,
    "items": [proof_item(p, BLOCK) for p in BATCH_B_POSITIONS],
}


def bundle_item(bundle_response: dict[str, Any]) -> dict[str, Any]:
    """把合并接口返回的 bundle 包装成可再次提交的 bundle 条目。"""
    b = bundle_response["bundle"]
    return {
        "kind": "bundle",
        "merkle_root": b["merkle_root"],
        "tx_count": b["tx_count"],
        "entries": b["entries"],
    }


# 两个先前合并件的再合并请求（其 bundle 内容由 demo 流程动态生成，见 /api/demo）
EXAMPLE_MERGE_TWO_BUNDLES_TEMPLATE: dict[str, Any] = {
    "merkle_root": TRUSTED_ROOT,
    "tx_count": TX_COUNT,
    "items": ["<bundle-A>", "<bundle-B>"],
}

# --------------------------------------------------------------------------- #
# 示例 3：审计员验件（正确清单）
# --------------------------------------------------------------------------- #

EXAMPLE_VERIFY_OK_TEMPLATE: dict[str, Any] = {
    "merkle_root": TRUSTED_ROOT,
    "tx_count": TX_COUNT,
    "expected_txids": PAYMENT_TXIDS,
    "bundle": "<merged-bundle>",
}

# 审计员清单少一笔 / 多一笔
EXAMPLE_VERIFY_MISSING_TEMPLATE: dict[str, Any] = {
    "merkle_root": TRUSTED_ROOT,
    "tx_count": TX_COUNT,
    "expected_txids": PAYMENT_TXIDS[:-1],
    "bundle": "<merged-bundle>",
}

# --------------------------------------------------------------------------- #
# 示例 4：一份证明被篡改 → 整批拒绝并指出是哪份
# --------------------------------------------------------------------------- #

_tampered = proof_item(8, BLOCK)
_tampered["siblings"][0] = hashlib.sha256(b"tampered-sibling").hexdigest()

EXAMPLE_MERGE_TAMPERED: dict[str, Any] = {
    "merkle_root": TRUSTED_ROOT,
    "tx_count": TX_COUNT,
    "items": [
        proof_item(0, BLOCK),
        proof_item(3, BLOCK),
        _tampered,  # item_index = 2
        proof_item(12, BLOCK),
    ],
}

# 奇数层自配对被违反：位置 12 在叶子层是奇数末项，兄弟必须等于自身
_bad_self_pair = proof_item(12, BLOCK)
_bad_self_pair["siblings"][0] = hashlib.sha256(b"must-be-self-not-this").hexdigest()

EXAMPLE_MERGE_BAD_SELF_PAIR: dict[str, Any] = {
    "merkle_root": TRUSTED_ROOT,
    "tx_count": TX_COUNT,
    "items": [_bad_self_pair],
}


MERGE_BODY_EXAMPLES: dict[str, dict[str, Any]] = {
    "1_merge_once": {
        "summary": "① 默认：5 份单笔证明一次合并（13 笔的块，含奇数层自配对）",
        "description": "全部证明核验通过后，输出只带最小旁支的合并件。",
        "value": EXAMPLE_MERGE_ONCE,
    },
    "2_merge_batch_a": {
        "summary": "② 分批合并·第一批（位置 0/5/12，共 3 份）",
        "description": "与示例 ③ 各自合并后，再用两个 bundle 合并，结果须与示例①完全一致。",
        "value": EXAMPLE_MERGE_BATCH_A,
    },
    "3_merge_batch_b": {
        "summary": "③ 分批合并·第二批（位置 3/8，共 2 份）",
        "description": "先合并本批拿到 bundle，再与示例②的 bundle 一起提交合并。",
        "value": EXAMPLE_MERGE_BATCH_B,
    },
    "4_tampered_proof": {
        "summary": "④ 篡改示例：第 3 份（item_index=2）兄弟哈希被改 → 整批拒绝",
        "description": "返回 422，错误信封指出是哪一份、重算根与可信根如何不符。",
        "value": EXAMPLE_MERGE_TAMPERED,
    },
    "5_bad_self_pair": {
        "summary": "⑤ 违反自配对：奇数层末项的兄弟哈希不等于节点自身",
        "description": "位置 12 在叶子层是 13 个节点的末项，必须与自身配对。",
        "value": EXAMPLE_MERGE_BAD_SELF_PAIR,
    },
}


VERIFY_BODY_EXAMPLES: dict[str, dict[str, Any]] = {
    "1_verify_ok": {
        "summary": "① 正确验件：可信根 + 完整 txid 清单 + 合并件",
        "description": "demo 接口返回的 verify_request 可直接执行。",
        "value": EXAMPLE_VERIFY_OK_TEMPLATE,
    },
    "2_verify_missing_one": {
        "summary": "② 清单少一笔：txid 集合不一致 → valid=false",
        "description": "少一笔或多一笔都不通过，返回 missing_txids/extra_txids。",
        "value": EXAMPLE_VERIFY_MISSING_TEMPLATE,
    },
}
