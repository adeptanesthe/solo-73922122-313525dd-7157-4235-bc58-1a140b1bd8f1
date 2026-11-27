"""HTTP 层测试：/docs、OpenAPI 示例、合并/验件接口、422 错误信封。"""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app
from app.synthetic import (
    BLOCK,
    EXAMPLE_MERGE_BATCH_A,
    EXAMPLE_MERGE_BATCH_B,
    EXAMPLE_MERGE_ONCE,
    EXAMPLE_MERGE_TAMPERED,
    EXAMPLE_MERGE_BAD_SELF_PAIR,
    PAYMENT_POSITIONS,
    PAYMENT_TXIDS,
    TRUSTED_ROOT,
    TX_COUNT,
)

client = TestClient(app)


def test_healthz():
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_root_redirects_to_docs():
    r = client.get("/", follow_redirects=False)
    assert r.status_code in (302, 307)
    assert r.headers["location"] == "/docs"


def test_docs_and_openapi_examples_present():
    r = client.get("/docs")
    assert r.status_code == 200
    assert "swagger" in r.text.lower()

    schema = client.get("/openapi.json").json()
    assert "/api/merkle/merge" in schema["paths"]
    assert "/api/merkle/verify" in schema["paths"]
    examples = schema["paths"]["/api/merkle/merge"]["post"]["requestBody"][
        "content"
    ]["application/json"]["examples"]
    assert {
        "1_merge_once",
        "2_merge_batch_a",
        "3_merge_batch_b",
        "4_tampered_proof",
        "5_bad_self_pair",
    } <= set(examples)


def test_synthetic_block_endpoint():
    r = client.get("/api/synthetic-block")
    assert r.status_code == 200
    body = r.json()
    assert body["tx_count"] == TX_COUNT
    assert body["merkle_root"] == TRUSTED_ROOT
    assert len(body["txids"]) == TX_COUNT


def test_merge_once_over_http():
    r = client.post("/api/merkle/merge", json=EXAMPLE_MERGE_ONCE)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["accepted"] is True
    assert body["bundle"]["entry_count"] == len(PAYMENT_POSITIONS)
    assert body["bundle"]["merkle_root"] == TRUSTED_ROOT
    # 位置升序
    positions = [e["position"] for e in body["bundle"]["entries"]]
    assert positions == sorted(positions)


def test_batch_merge_then_recombine_equals_one_shot():
    once = client.post("/api/merkle/merge", json=EXAMPLE_MERGE_ONCE).json()

    a = client.post("/api/merkle/merge", json=EXAMPLE_MERGE_BATCH_A).json()
    b = client.post("/api/merkle/merge", json=EXAMPLE_MERGE_BATCH_B).json()
    recombo_req = {
        "merkle_root": TRUSTED_ROOT,
        "tx_count": TX_COUNT,
        "items": [
            {"kind": "bundle", **{k: a["bundle"][k] for k in ("merkle_root", "tx_count", "entries")}},
            {"kind": "bundle", **{k: b["bundle"][k] for k in ("merkle_root", "tx_count", "entries")}},
        ],
    }
    r = client.post("/api/merkle/merge", json=recombo_req)
    assert r.status_code == 200, r.text
    recombo = r.json()
    assert recombo["bundle"] == once["bundle"]


def test_verify_ok_over_http():
    bundle = client.post("/api/merkle/merge", json=EXAMPLE_MERGE_ONCE).json()["bundle"]
    r = client.post(
        "/api/merkle/verify",
        json={
            "merkle_root": TRUSTED_ROOT,
            "tx_count": TX_COUNT,
            "expected_txids": PAYMENT_TXIDS,
            "bundle": {"kind": "bundle", **bundle},
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["valid"] is True
    assert body["matched_txids"] == PAYMENT_TXIDS
    assert body["failure"] is None


def test_verify_missing_one_returns_200_invalid():
    bundle = client.post("/api/merkle/merge", json=EXAMPLE_MERGE_ONCE).json()["bundle"]
    r = client.post(
        "/api/merkle/verify",
        json={
            "merkle_root": TRUSTED_ROOT,
            "tx_count": TX_COUNT,
            "expected_txids": PAYMENT_TXIDS[:-1],
            "bundle": {"kind": "bundle", **bundle},
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["valid"] is False
    assert body["failure"]["code"] == "txid_set_mismatch"
    assert set(body["failure"]["details"]["extra_txids"]) == {PAYMENT_TXIDS[-1]}
    assert body["failure"]["details"]["missing_txids"] == []


def test_tampered_proof_rejected_with_item_index():
    r = client.post("/api/merkle/merge", json=EXAMPLE_MERGE_TAMPERED)
    assert r.status_code == 422
    err = r.json()["error"]
    assert err["code"] == "root_mismatch"
    assert err["details"]["item_index"] == 2
    assert err["details"]["item_kind"] == "proof"
    assert err["details"]["trusted_root"] == TRUSTED_ROOT
    assert err["details"]["rebuilt_root"] != TRUSTED_ROOT


def test_bad_self_pair_rejected():
    r = client.post("/api/merkle/merge", json=EXAMPLE_MERGE_BAD_SELF_PAIR)
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "invalid_proof_path"


def test_bad_hex_returns_schema_envelope():
    payload = {
        "merkle_root": "not-a-hash",
        "tx_count": TX_COUNT,
        "items": [],
    }
    r = client.post("/api/merkle/merge", json=payload)
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "schema_validation_failed"


def test_33_items_rejected_by_schema():
    items = [
        {
            "kind": "proof",
            "txid": BLOCK["txids"][i % TX_COUNT],
            "position": i % TX_COUNT,
            "siblings": [],
        }
        for i in range(33)
    ]
    r = client.post(
        "/api/merkle/merge",
        json={"merkle_root": TRUSTED_ROOT, "tx_count": TX_COUNT, "items": items},
    )
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "schema_validation_failed"


def test_verify_duplicate_expected_txid_422():
    bundle = client.post("/api/merkle/merge", json=EXAMPLE_MERGE_ONCE).json()["bundle"]
    r = client.post(
        "/api/merkle/verify",
        json={
            "merkle_root": TRUSTED_ROOT,
            "tx_count": TX_COUNT,
            "expected_txids": [PAYMENT_TXIDS[0], PAYMENT_TXIDS[0]],
            "bundle": {"kind": "bundle", **bundle},
        },
    )
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "duplicate_expected_txid"


def test_demo_endpoint_full_flow():
    r = client.get("/api/demo")
    assert r.status_code == 200
    body = r.json()
    assert body["batch_and_once_identical"] is True
    assert body["verify_ok_result"]["valid"] is True
    assert body["verify_missing_one_result"]["valid"] is False
    assert body["tampered_batch_rejected"]["error"]["details"]["item_index"] == 2
