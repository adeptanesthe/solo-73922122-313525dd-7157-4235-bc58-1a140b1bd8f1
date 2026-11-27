"""FastAPI 应用：离线比特币 Merkle 入块凭证合并 / 验件服务。

启动：
    uvicorn app.main:app --host 0.0.0.0 --port 8000
然后打开 /docs，使用预置合成示例直接 Try it out。
"""

from __future__ import annotations

from fastapi import Body, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse

from .engine import ProofInputError, merge_proofs, verify_bundle
from .models import (
    ErrorEnvelope,
    MergeRequest,
    MergeResponse,
    VerifyRequest,
    VerifyResponse,
)
from .synthetic import (
    BLOCK,
    BATCH_A_POSITIONS,
    BATCH_B_POSITIONS,
    EXAMPLE_MERGE_BATCH_A,
    EXAMPLE_MERGE_BATCH_B,
    EXAMPLE_MERGE_ONCE,
    EXAMPLE_MERGE_TAMPERED,
    MERGE_BODY_EXAMPLES,
    PAYMENT_POSITIONS,
    PAYMENT_TXIDS,
    TRUSTED_ROOT,
    TX_COUNT,
    bundle_item,
    proof_item,
)

app = FastAPI(
    title="离线 Merkle 入块凭证合并 / 验件服务",
    description=(
        "钱包财务分批收到同一比特币区块的付款入块凭证，本服务在**完全离线**前提下：\n\n"
        "- 给定可信 Merkle 根与交易总数，一次提交**最多 32 份**单笔证明或先前合并件\n"
        "- 逐份核验：双 SHA-256、按位置逐层配对，奇数层末项与自身配对；"
        "一份不符即指出是哪份并**拒绝整批**\n"
        "- 合并件保留每笔付款的块内位置，只带重算根必需的外部旁支；"
        "**分批合并与一次合并结果一致**\n"
        "- 审计员凭自己的可信根、交易总数和待核对 txid 清单验件，"
        "**少一笔或多一笔都不通过**\n\n"
        "所有哈希均为 64 位 hex，按比特币 RPC / 浏览器**显示字节序**；"
        "内部按显示序拼接做双 SHA-256，与节点内部字节序算法等价。\n\n"
        "打开下方 `POST /api/merkle/merge` → **Try it out**，请求体已预置合成示例。"
    ),
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


@app.exception_handler(ProofInputError)
async def proof_input_error_handler(_: Request, exc: ProofInputError) -> JSONResponse:
    return JSONResponse(
        status_code=422,
        content=ErrorEnvelope(
            error={
                "code": exc.code,
                "message_zh": exc.message_zh,
                "details": exc.details,
            }
        ).model_dump(),
    )


@app.exception_handler(RequestValidationError)
async def request_validation_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    return JSONResponse(
        status_code=422,
        content={
            "error": {
                "code": "schema_validation_failed",
                "message_zh": "请求体未通过结构校验",
                "details": {"errors": exc.errors()},
            }
        },
    )


@app.get("/", include_in_schema=False)
async def root() -> RedirectResponse:
    return RedirectResponse(url="/docs")


@app.get("/healthz", tags=["meta"], summary="健康检查")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.post(
    "/api/merkle/merge",
    response_model=MergeResponse,
    tags=["Merkle 凭证合并"],
    summary="逐份核验并合并最多 32 份证明/合并件，输出最小旁支合并件",
    responses={422: {"model": ErrorEnvelope, "description": "任一凭证不符或结构非法，整批拒绝"}},
)
async def post_merge(
    payload: MergeRequest = Body(..., openapi_examples=MERGE_BODY_EXAMPLES),
) -> MergeResponse:
    return merge_proofs(payload)


@app.post(
    "/api/merkle/verify",
    response_model=VerifyResponse,
    tags=["Merkle 凭证验件"],
    summary="审计员用可信根、交易总数与 txid 清单核对合并件",
)
async def post_verify(payload: VerifyRequest) -> VerifyResponse:
    # 清单重复等请求级错误仍以 422 信封返回；业务核对失败在 200 中给 valid=false
    return verify_bundle(payload)


@app.get(
    "/api/demo",
    tags=["Merkle 凭证合并"],
    summary="合成数据全流程：一次合并 vs 分批合并、验件、篡改拒绝",
)
async def demo() -> dict:
    # ① 一次合并
    once_req = MergeRequest.model_validate(EXAMPLE_MERGE_ONCE)
    once = merge_proofs(once_req)

    # ② 分批：先各自合并，再把两个 bundle 一起提交
    batch_a = merge_proofs(MergeRequest.model_validate(EXAMPLE_MERGE_BATCH_A))
    batch_b = merge_proofs(MergeRequest.model_validate(EXAMPLE_MERGE_BATCH_B))
    recombo_req = MergeRequest(
        merkle_root=TRUSTED_ROOT,
        tx_count=TX_COUNT,
        items=[
            bundle_item(batch_a.model_dump(mode="json")),
            bundle_item(batch_b.model_dump(mode="json")),
        ],
    )
    recombo = merge_proofs(recombo_req)

    # ③ 审计员验件（正确 / 少一笔）
    bundle_payload = recombo.bundle.model_dump(mode="json")
    verify_ok = verify_bundle(
        VerifyRequest(
            merkle_root=TRUSTED_ROOT,
            tx_count=TX_COUNT,
            expected_txids=PAYMENT_TXIDS,
            bundle=bundle_payload,
        )
    )
    verify_missing = verify_bundle(
        VerifyRequest(
            merkle_root=TRUSTED_ROOT,
            tx_count=TX_COUNT,
            expected_txids=PAYMENT_TXIDS[:-1],
            bundle=bundle_payload,
        )
    )

    # ④ 篡改批被拒（捕获 422 信封内容用于展示）
    tampered_envelope: dict
    try:
        merge_proofs(MergeRequest.model_validate(EXAMPLE_MERGE_TAMPERED))
    except ProofInputError as exc:
        tampered_envelope = {"error": exc.to_detail()}

    equivalent = once.bundle.model_dump() == recombo.bundle.model_dump()

    return {
        "note_zh": (
            "合成区块 13 笔交易（含奇数层自配对），钱包 5 笔付款位置 "
            f"{PAYMENT_POSITIONS}；数据全部虚构、离线生成"
        ),
        "block": {
            "tx_count": BLOCK["tx_count"],
            "merkle_root": BLOCK["merkle_root"],
            "payment_positions": PAYMENT_POSITIONS,
            "batch_a_positions": BATCH_A_POSITIONS,
            "batch_b_positions": BATCH_B_POSITIONS,
        },
        "merge_once_request": EXAMPLE_MERGE_ONCE,
        "merge_once_result": once.model_dump(mode="json"),
        "merge_bundles_request": recombo_req.model_dump(mode="json"),
        "merge_bundles_result": recombo.model_dump(mode="json"),
        "batch_and_once_identical": equivalent,
        "verify_request": {
            "merkle_root": TRUSTED_ROOT,
            "tx_count": TX_COUNT,
            "expected_txids": PAYMENT_TXIDS,
            "bundle": recombo.bundle.model_dump(mode="json"),
        },
        "verify_ok_result": verify_ok.model_dump(mode="json"),
        "verify_missing_one_result": verify_missing.model_dump(mode="json"),
        "tampered_batch_rejected": tampered_envelope,
    }


@app.get(
    "/api/synthetic-block",
    tags=["Merkle 凭证合并"],
    summary="查看内置合成区块的全部 txid、各层节点与可信根",
)
async def synthetic_block() -> dict:
    return {
        "note_zh": BLOCK["block_note"],
        "tx_count": BLOCK["tx_count"],
        "txids": BLOCK["txids"],
        "tree_levels": BLOCK["tree_levels"],
        "merkle_root": BLOCK["merkle_root"],
        "payment_positions": PAYMENT_POSITIONS,
        "single_proof_example": proof_item(PAYMENT_POSITIONS[0], BLOCK),
    }
