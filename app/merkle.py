"""比特币风格 Merkle 树原语（离线、纯函数）。

字节序约定（重要）
==================
本服务全部十六进制字段（txid、sibling、merkle_root）都按**比特币 RPC / 区块浏览器
显示字节序**（大端 hex，即 `getblock` 里 txid 与 merkleroot 的打印形式）收发与存储。

比特币节点的实际 Merkle 计算（见 Bitcoin Core `merkle.cpp` / `CPartialMerkleTree`）
在**内部字节序**进行：

1. 显示序 txid 先 ``reverse()`` 成内部 32 字节；
2. 每层把两个内部字节序子串直接拼接，做**双 SHA-256**，父节点保持内部字节序；
3. 仅最终根在展示时再 ``reverse()`` 回显示序。

注意：reverse 与哈希不可交换，``reverse(H(reverse(a)||reverse(b)))`` 并不等于
``H(a||b)``，因此不能在显示序上直接拼接哈希。本模块严格复刻节点流程，
证明中的 sibling 以显示序 hex 给出，每步先反转为内部字节再参与计算。

奇数节点规则（与 Bitcoin Core 一致）：某一层节点数为奇数时，最后一个节点与
**自身**配对，父节点为 H_internal(x || x)。
"""

from __future__ import annotations

import hashlib

HEX_CHARS = set("0123456789abcdef")


def is_hex256(value: str) -> bool:
    """是否为 64 位小写十六进制（32 字节哈希的显示序表示）。"""
    return len(value) == 64 and all(ch in HEX_CHARS for ch in value)


def normalize_hex256(value: str) -> str:
    """归一化为小写；长度非法时抛出 ValueError。"""
    if not isinstance(value, str) or len(value) != 64:
        raise ValueError("哈希必须是 64 个十六进制字符")
    lowered = value.lower()
    if not is_hex256(lowered):
        raise ValueError("哈希含有非十六进制字符")
    return lowered


def hash256(data: bytes) -> bytes:
    """双 SHA-256（比特币区块哈希算法），返回原始字节。"""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _to_internal(display_hex: str) -> bytes:
    """显示序 hex -> 内部字节序。"""
    return bytes.fromhex(display_hex)[::-1]


def _to_display(internal: bytes) -> str:
    """内部字节序 -> 显示序 hex。"""
    return internal[::-1].hex()


def parent_hash(left_display: str, right_display: str) -> str:
    """两个显示序子节点哈希的父节点，返回显示序；内部严格按节点字节序协议。"""
    digest = hash256(_to_internal(left_display) + _to_internal(right_display))
    return _to_display(digest)


def _parent_internal(left: bytes, right: bytes) -> bytes:
    """两个内部字节序节点的父节点（内部字节序）。"""
    return hash256(left + right)


def merkle_depth(leaf_count: int) -> int:
    """从叶子层到根的层数；leaf_count >= 1。n=1 时深度为 0（无根上配对）。"""
    if leaf_count < 1:
        raise ValueError("叶子数必须 >= 1")
    depth = 0
    width = leaf_count
    while width > 1:
        width = (width + 1) // 2
        depth += 1
    return depth


def level_width(leaf_count: int, level: int) -> int:
    """第 level 层的节点数（level=0 为叶子层），含奇数层复制配对的宽度演进。"""
    width = leaf_count
    for _ in range(level):
        width = (width + 1) // 2
    return width


def build_tree(leaves_display: list[str]) -> list[list[str]]:
    """由显示序叶子哈希构造整棵树，每层以显示序 hex 返回，levels[-1] 仅含根。"""
    if not leaves_display:
        raise ValueError("至少需要 1 个叶子")
    internal_rows: list[list[bytes]] = [
        [_to_internal(normalize_hex256(x)) for x in leaves_display]
    ]
    while len(internal_rows[-1]) > 1:
        current = internal_rows[-1]
        nxt: list[bytes] = []
        for i in range(0, len(current), 2):
            left = current[i]
            right = current[i + 1] if i + 1 < len(current) else left  # 奇数：与自身配对
            nxt.append(_parent_internal(left, right))
        internal_rows.append(nxt)
    return [[_to_display(node) for node in row] for row in internal_rows]


def merkle_root(leaves_display: list[str]) -> str:
    """整棵树的 Merkle 根（显示序）。"""
    return build_tree(leaves_display)[-1][0]


def make_proof(leaves_display: list[str], position: int) -> list[str]:
    """生成 position 处叶子的逐层兄弟哈希（叶子层到根下层，显示序 hex）。"""
    if not 0 <= position < len(leaves_display):
        raise ValueError("position 越界")
    levels = build_tree(leaves_display)
    proof: list[str] = []
    idx = position
    for level in range(len(levels) - 1):
        nodes = levels[level]
        if idx % 2 == 0:
            sibling_idx = idx + 1 if idx + 1 < len(nodes) else idx  # 奇数末项与自身配对
        else:
            sibling_idx = idx - 1
        proof.append(nodes[sibling_idx])
        idx //= 2
    return proof


def eval_proof(
    txid_display: str,
    position: int,
    siblings_display: list[str],
    leaf_count: int,
) -> str:
    """按“位置 + 逐层兄弟”独立重算 Merkle 根，返回显示序根。

    严格执行比特币规则：
    - 路径层数必须等于该 leaf_count 下的树深；
    - 全程内部字节序：txid 与每个 sibling 先反转为内部字节再配对、双 SHA-256，
      最后把根反转回显示序；
    - 某层节点数为奇数且当前是末项时，兄弟必须等于当前节点自身（自配对），
      不允许拿任意哈希顶替。
    """
    txid_display = normalize_hex256(txid_display)
    if leaf_count < 1:
        raise ValueError("leaf_count 必须 >= 1")
    if not 0 <= position < leaf_count:
        raise ValueError("position 超出 [0, tx_count) 范围")
    depth = merkle_depth(leaf_count)
    if len(siblings_display) != depth:
        raise ValueError(f"兄弟哈希层数应为 {depth}，实际 {len(siblings_display)}")

    node = _to_internal(txid_display)  # 内部字节序工作节点
    idx = position
    width = leaf_count
    for level, sibling_hex in enumerate(
        normalize_hex256(s) for s in siblings_display
    ):
        sibling = _to_internal(sibling_hex)
        if idx % 2 == 0:
            if idx == width - 1 and width % 2 == 1:
                # 奇数层末项必须与自身配对（内部字节序比较）
                if sibling != node:
                    raise ValueError(
                        f"第 {level} 层为奇数末项，兄弟哈希必须是节点自身（自配对）"
                    )
            node = _parent_internal(node, sibling)
        else:
            node = _parent_internal(sibling, node)
        idx //= 2
        width = (width + 1) // 2
    return _to_display(node)
