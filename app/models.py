"""请求 / 响应模型：Merkle 入块凭证的合并与验件。

所有哈希字段均为 64 位十六进制，按比特币显示字节序（RPC/浏览器打印序）；
服务内部统一归一化为小写。
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .merkle import normalize_hex256

# Bitcoin 主链单块交易数上限远小于此；留足回归测试/巨型块余量，
# 同时防止恶意超大输入导致内存问题。
MAX_TX_COUNT = 1 << 20  # 1,048,576
MAX_BATCH_ITEMS = 32
MAX_BUNDLE_ENTRIES = 1 << 16  # 单次提交的合并件条目上限

HEX_DESC = "64 位十六进制哈希，比特币显示字节序（RPC/区块浏览器打印序），大小写不敏感"


def _hex_field(description: str) -> Any:
    return Field(..., min_length=64, max_length=64, description=description)


# --------------------------------------------------------------------------- #
# 入参：单笔证明 / 合并件
# --------------------------------------------------------------------------- #


class MerkleProofIn(BaseModel):
    """单笔付款的入块凭证：txid、块内位置（从 0 起）与逐层兄弟哈希。"""

    kind: Literal["proof"] = Field(
        "proof", description="条目类型：proof=单笔证明，bundle=先前合并件"
    )
    txid: str = _hex_field(f"付款交易 txid，{HEX_DESC}")
    position: int = Field(..., ge=0, description="块内交易位置，从 0 起算")
    siblings: list[str] = Field(
        ...,
        min_length=0,
        description=(
            "逐层兄弟哈希，从叶子层到根下层（显示序 hex）。"
            "层数必须等于该交易总数对应的树深；奇数层末项与自身配对，"
            "此时兄弟哈希等于节点自身"
        ),
    )

    @field_validator("txid")
    @classmethod
    def _check_txid(cls, v: str) -> str:
        try:
            return normalize_hex256(v)
        except ValueError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("siblings")
    @classmethod
    def _check_siblings(cls, v: list[str]) -> list[str]:
        checked: list[str] = []
        for item in v:
            try:
                checked.append(normalize_hex256(item))
            except ValueError as exc:
                raise ValueError(f"兄弟哈希非法：{exc}") from exc
        return checked


class BundleEntryIn(BaseModel):
    """合并件中为单笔付款保留的最小旁支。"""

    txid: str = _hex_field(f"付款交易 txid，{HEX_DESC}")
    position: int = Field(..., ge=0, description="块内交易位置，从 0 起算")
    sibling_levels: list[int] = Field(
        ...,
        description="每个旁支哈希所在的层号（0=叶子层），与 sibling_hashes 一一对应；"
        "只包含重算根必需的外部旁支，层号严格递增",
    )
    sibling_hashes: list[str] = Field(
        ..., description="外部旁支哈希（显示序），与 sibling_levels 一一对应"
    )

    @field_validator("txid")
    @classmethod
    def _check_txid(cls, v: str) -> str:
        try:
            return normalize_hex256(v)
        except ValueError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("sibling_hashes")
    @classmethod
    def _check_hashes(cls, v: list[str]) -> list[str]:
        checked: list[str] = []
        for item in v:
            try:
                checked.append(normalize_hex256(item))
            except ValueError as exc:
                raise ValueError(f"旁支哈希非法：{exc}") from exc
        return checked


class MerkleBundleIn(BaseModel):
    """先前合并产生（或外部同构生成）的合并件，可作为再次合并的输入。"""

    kind: Literal["bundle"] = Field("bundle", description="条目类型：bundle=先前合并件")
    merkle_root: str = _hex_field(f"该合并件声明的可信 Merkle 根，{HEX_DESC}")
    tx_count: int = Field(..., ge=1, le=MAX_TX_COUNT, description="区块交易总数（叶子数）")
    entries: list[BundleEntryIn] = Field(
        ..., min_length=1, max_length=MAX_BUNDLE_ENTRIES, description="合并件保留的全部付款条目"
    )

    @field_validator("merkle_root")
    @classmethod
    def _check_root(cls, v: str) -> str:
        try:
            return normalize_hex256(v)
        except ValueError as exc:
            raise ValueError(str(exc)) from exc


# --------------------------------------------------------------------------- #
# 请求
# --------------------------------------------------------------------------- #


class MergeRequest(BaseModel):
    """一次合并请求：可信根 + 交易总数 + 至多 32 份证明/合并件。"""

    model_config = ConfigDict(
        json_schema_extra={
            "title": "MerkleProofMergeRequest",
            "description": "离线合并同一区块的多份付款入块凭证",
        }
    )

    merkle_root: str = _hex_field(f"调用方可信的区块 Merkle 根，{HEX_DESC}")
    tx_count: int = Field(
        ..., ge=1, le=MAX_TX_COUNT, description="区块交易总数（Merkle 树叶子数）"
    )
    items: list[MerkleProofIn | MerkleBundleIn] = Field(
        ...,
        min_length=1,
        max_length=MAX_BATCH_ITEMS,
        description="本批提交的凭证，至多 32 份；proof 为单笔证明，bundle 为先前合并件",
    )

    @field_validator("merkle_root")
    @classmethod
    def _check_root(cls, v: str) -> str:
        try:
            return normalize_hex256(v)
        except ValueError as exc:
            raise ValueError(str(exc)) from exc


class VerifyRequest(BaseModel):
    """审计员验件请求：可信根 + 交易总数 + 待核对 txid 清单 + 合并件。"""

    merkle_root: str = _hex_field(f"审计员自己可信的区块 Merkle 根，{HEX_DESC}")
    tx_count: int = Field(..., ge=1, le=MAX_TX_COUNT, description="区块交易总数（叶子数）")
    expected_txids: list[str] = Field(
        ...,
        min_length=1,
        max_length=MAX_BUNDLE_ENTRIES,
        description="审计员待核对的付款 txid 清单；与合并件条目必须一一对应，少一笔多一笔都不通过",
    )
    bundle: MerkleBundleIn = Field(..., description="待验的合并件")

    @field_validator("merkle_root")
    @classmethod
    def _check_root(cls, v: str) -> str:
        try:
            return normalize_hex256(v)
        except ValueError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("expected_txids")
    @classmethod
    def _check_expected(cls, v: list[str]) -> list[str]:
        checked: list[str] = []
        for item in v:
            try:
                checked.append(normalize_hex256(item))
            except ValueError as exc:
                raise ValueError(f"expected_txids 中存在非法 txid：{exc}") from exc
        return checked


# --------------------------------------------------------------------------- #
# 响应
# --------------------------------------------------------------------------- #


class BundleEntryOut(BundleEntryIn):
    """合并件输出条目（结构与入参一致，便于再次提交合并）。"""


class MerkleBundleOut(BaseModel):
    """合并结果：只带重算根必需旁支的自洽合并件。"""

    merkle_root: str = Field(..., description="重算并核验通过的可信 Merkle 根（显示序）")
    tx_count: int = Field(..., description="区块交易总数")
    entry_count: int = Field(..., description="合并件覆盖的付款笔数")
    entries: list[BundleEntryOut] = Field(
        ..., description="按块内位置升序排列的付款条目，每条只保留外部旁支"
    )


class MergeResponse(BaseModel):
    accepted: bool = Field(True, description="全部凭证核验通过且成功合并")
    summary_zh: str
    merkle_root: str
    tx_count: int
    batch_item_count: int = Field(..., description="本批提交的凭证份数")
    bundle: MerkleBundleOut


class VerifyFailure(BaseModel):
    code: str = Field(..., description="失败原因码")
    message_zh: str
    details: dict[str, Any] = Field(default_factory=dict)


class VerifyResponse(BaseModel):
    valid: bool = Field(..., description="合并件是否完全通过审计员核对")
    summary_zh: str
    merkle_root: str
    tx_count: int
    expected_count: int
    bundle_entry_count: int
    matched_txids: list[str] = Field(
        default_factory=list, description="核对一致的 txid（按位置升序）；失败时可能为空"
    )
    failure: VerifyFailure | None = None


class ErrorEnvelope(BaseModel):
    """422 错误信封（整批拒绝）。"""

    error: VerifyFailure
