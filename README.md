# 离线比特币 Merkle 入块凭证合并 / 验件服务（FastAPI + Docker Compose）

钱包财务**分批**收到同一比特币区块的多笔付款入块凭证（SPV Merkle proof），需要把它们
合成**一份**交给审计员。本服务在完全离线、不连节点 / 不查链的前提下：

- 给定**可信 Merkle 根与交易总数**，一次提交**最多 32 份**凭证（单笔证明或先前合并件）；
- **逐份核验**：按比特币字节序做双 SHA-256、逐层配对，奇数层末项与自身配对；
  有一份不符就**指出是哪一份并拒绝整批**；
- 合并件保留每笔付款的块内位置，**只带重算根必需的外部旁支**；
- **分批合并与一次合并得到完全相同**的付款集合与旁支；
- 审计员凭自己的可信根、交易总数和待核对 txid 清单验件，**少一笔或多一笔都不通过**。

---

## 1. 用 Docker Compose 启动

```bash
cd /path/to/workspace
docker compose up --build
```

启动后：

- Swagger 演示台：<http://localhost:8000/docs>
- 健康检查：<http://localhost:8000/healthz>
- 合成数据全流程：<http://localhost:8000/api/demo>
- 合成区块明细（txid / 各层节点 / 根）：<http://localhost:8000/api/synthetic-block>

在 `/docs` 打开 `POST /api/merkle/merge` → **Try it out**，请求体已内置 5 个可在
**Examples** 下拉切换的合成示例，直接 **Execute** 即可：

1. **默认：5 份单笔证明一次合并**（13 笔的块，叶子层/第一层均为奇数，含自配对）；
2. **分批合并·第一批**（位置 0/5/12，3 份）；
3. **分批合并·第二批**（位置 3/8，2 份）—— 先各自合并，再把两个 bundle 一起提交，
   结果与示例 1 完全一致；
4. **篡改示例**：第 3 份（`item_index=2`）兄弟哈希被改，返回 422 并指出是哪份；
5. **违反自配对**：奇数层末项的兄弟哈希不等于节点自身，被拒。

> 端口冲突时把 `docker-compose.yml` 中的 `"8000:8000"` 改成例如 `"18000:8000"`。

## 2. 不用 Docker 的本地运行

```bash
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

运行测试：

```bash
pip install pytest httpx
python -m pytest tests -q
```

---

## 3. 数据约定（字节序）

所有十六进制字段（`txid`、`siblings`、`sibling_hashes`、`merkle_root`）均为 **64 位
hex，按比特币 RPC / 区块浏览器显示字节序**（`getblock` 里 txid、merkleroot 的打印序），
大小写不敏感，服务统一归一化为小写。

比特币节点的实际 Merkle 计算在**内部字节序**进行（见 Bitcoin Core `merkle.cpp`）：

1. 显示序 txid 先字节反转成内部 32 字节；
2. 每层把两个内部字节序子串直接拼接，做**双 SHA-256**（`sha256(sha256(x))`）；
3. 仅最终根在展示时再反转回显示序。

> 注意 reverse 与哈希不可交换，**不能**在显示序上直接拼接哈希。本服务严格复刻节点
> 流程；证明里的 sibling 给显示序 hex，每步先反转再参与计算。已用真实主链区块
> （区块 170、150000、200000、250000，含 388 笔交易的大块）独立解析交叉验证通过。

**奇数节点规则**：某层节点数为奇数时，最后一个节点与**自身**配对，即父节点为
`H(x || x)`；该层不存在“别的兄弟”，自配对层在合并件中不占旁支条目。

---

## 4. 接口

### 4.1 `POST /api/merkle/merge` —— 逐份核验并合并

请求：

```jsonc
{
  "merkle_root": "<64-hex 可信根，显示序>",
  "tx_count": 13,                       // 区块交易总数（Merkle 叶子数）
  "items": [                            // 1..32 份，proof 或 bundle 混合
    {
      "kind": "proof",
      "txid": "<64-hex>",
      "position": 0,                    // 块内位置，从 0 起算
      "siblings": ["<64-hex>", "..."]   // 逐层兄弟，叶子层→根下层；层数=树深
    },
    {
      "kind": "bundle",                 // 先前合并件，可再次提交
      "merkle_root": "<64-hex>",
      "tx_count": 13,
      "entries": [
        {
          "txid": "<64-hex>",
          "position": 3,
          "sibling_levels": [0, 1, 3],  // 旁支所在层号（0=叶子层），严格递增
          "sibling_hashes": ["...", "...", "..."]
        }
      ]
    }
  ]
}
```

处理流程：

1. 对每份 `proof` 用 `eval_proof(txid, position, siblings, tx_count)` 独立重算根，
   与可信根比对；路径层数、自配对规则一并校验；
2. 对每份 `bundle` 先核对其声明根 / 交易总数，再用全局自底向上重算独立验证；
3. **任一份不符立即停止**，返回 **422**，错误信封带 `item_index`（从 0 起）、
   `item_kind`、原因码与重算根等细节，**整批拒绝、不产生合并件**；
4. 全部通过后取覆盖位置的并集（同一笔重复提交幂等），按最小旁支规则裁剪输出，
   并对输出再做一次独立重算自检。

合并件输出（`bundle`）：

- `entries[]` 按块内位置升序，每条保留 `txid`、`position` 与**外部旁支**
  （`sibling_levels` + `sibling_hashes` 一一对应）；
- 某层兄弟子树已被合并件完全覆盖 → 该层由其它条目重算，**省略**；
- 奇数层末项自配对 → 无兄弟，**省略**；
- 因此合并件是**自洽且最小**的：审计员无需任何原始证明即可重算根。

### 4.2 `POST /api/merkle/verify` —— 审计员验件

请求：

```jsonc
{
  "merkle_root": "<审计员自己可信的根>",
  "tx_count": 13,
  "expected_txids": ["<64-hex>", "..."],   // 待核对清单，必须唯一
  "bundle": { /* 待验合并件，结构同上 */ }
}
```

核对项（任一不过即 `valid=false`，HTTP 200，失败原因在 `failure` 中）：

- 合并件声明根 == 可信根；`tx_count` 一致；
- 合并件 txid 集合与 `expected_txids` **完全相等**：少一笔 → `missing_txids`，
  多一笔 → `extra_txids`；
- 合并件内部无重复位置 / 重复 txid；旁支最小性、自配对、外部旁支一致性；
- 仅凭合并件旁支自底向上重算的根 == 可信根。

请求级错误（如清单本身有重复 txid、结构非法）返回 **422** 错误信封。

### 4.3 错误信封（422）

```json
{
  "error": {
    "code": "root_mismatch",
    "message_zh": "第 2 份证明重算根与可信 Merkle 根不符，整批拒绝",
    "details": {
      "item_index": 2,
      "item_kind": "proof",
      "txid": "…",
      "trusted_root": "…",
      "rebuilt_root": "…"
    }
  }
}
```

主要原因码：`root_mismatch`、`invalid_proof_path`、`position_out_of_range`、
`bundle_root_mismatch`、`bundle_tx_count_mismatch`、`missing_external_sibling`、
`redundant_internal_sibling`、`inconsistent_sibling_hash`、
`self_pair_level_included`、`levels_not_strictly_increasing`、
`duplicate_position`、`duplicate_txid`、`schema_validation_failed`。

---

## 5. 为什么分批合并与一次合并必然相同

合并结果只取决于两个量：

1. **覆盖位置的并集** `C = {position}`（并集与到达顺序、分批方式无关）；
2. 每个位置的原始路径哈希（由单笔证明密码学确定，合并件只是其稀疏投影）。

最小旁支裁剪规则是 `C` 的纯函数：对每个被覆盖叶子的每一层，当且仅当该层兄弟
子树的叶子区间**不被 `C` 完全包含**时保留旁支。因此无论怎么分批、合并几轮，
最终 `C` 与保留规则都相同，输出的 `entries`（位置 + 层号 + 哈希）逐字节一致。
测试对多种树规模、随机三分组、不同分块大小（17 / 32）做了等价性断言。

---

## 6. 目录结构

```
app/
  merkle.py     # 双 SHA-256、内部字节序协议、建树/证明/重算、奇数自配对
  models.py     # Pydantic 请求/响应模型与校验（32 份上限、hex 校验等）
  engine.py     # 逐份核验、最小旁支裁剪、分批合并、审计验件、错误码
  synthetic.py  # 13 笔合成区块与 /docs 示例（含篡改、自配对反例）
  main.py       # FastAPI 路由、422 异常处理、/api/demo 全流程
tests/
  test_merkle.py  # 已知答案、真实区块向量、独立内部字节序 oracle、全叶子证明
  test_engine.py  # 最小旁支、分批等价、逐份拒绝、验件 missing/extra、上限
  test_api.py     # /docs、OpenAPI 示例、HTTP 合并/验件、422 信封
Dockerfile
docker-compose.yml
requirements.txt
```

## 7. 实测结果

在交付环境（Python 3.11，FastAPI 0.165.0 / Pydantic 2.14 / uvicorn 0.54）：

- `pytest tests -q`：**144 passed**。
  - 双 SHA-256 已知答案、创世块/区块 1 单交易根、**真实主链区块 170 端到端向量**；
  - 独立“内部字节序” oracle（reverse→拼接→hash256→reverse）对 1..40 及 63/64/65/…
    等规模逐树比对，与本实现完全一致；
  - 随机树**每一个叶子**的证明生成 + 重算；任意层篡改必失败；自配对层强制自身；
  - 合并件最小性（内部层/自配对层省略、外部层必备）、裁剪后哈希数严格少于全量证明；
  - 分批合并等价性：随机三分组多轮合并 == 一次合并；64/100/200 笔大树按
    17 / 32 两种分块结果逐字节一致；全覆盖时无任何外部旁支仍能重算根；
  - 逐份拒绝：篡改 sibling、错根、位置越界、自配对违规、bundle 根/计数不符、
    缺失/冗余旁支、旁支不一致均命中对应原因码与 `item_index`；
  - 验件：通过、清单少一笔（extra）、件里缺一笔（missing）、不可信根、计数不符、
    清单重复、篡改旁支；33 份 / 空 items / 非法 hex 被 schema 拒绝。
- **真实区块交叉验证**：独立编写区块解析脚本（`.tools/verify_real_block.py`，仅用于
  取测试向量），对真实主链区块 170（2 笔）、150000（10 笔）、200000（388 笔）、
  250000（156 笔）解析全部 txid 后，用本服务原语重算 Merkle 根，**四个区块均与
  区块头可信根完全一致**，且每笔交易的证明生成/重算全部通过。
- 真实 `uvicorn` 启动后用 `curl` 试跑关键请求（见下节）。

### 关键请求试跑

```bash
curl -s localhost:8000/healthz
curl -s localhost:8000/api/demo | python -m json.tool
curl -s -X POST localhost:8000/api/merkle/merge \
  -H 'Content-Type: application/json' -d @merge.json
```

## 8. 边界与待办

- 交付沙箱**没有 Docker CLI / daemon**，`docker compose up --build` 未能在此实际
  执行；镜像构建由“同版本依赖在本机装好并跑通全部测试 + Dockerfile 为标准
  python:3.11-slim 流程 + compose YAML 解析通过”间接保证，需在有 Docker 的环境
  做首次构建确认。
- 服务保持**离线**：不验证 txid 是否真实上链，可信根与交易总数由调用方/审计员
  自行从可信来源获得；服务只负责证明的密码学正确性与集合一致性。
- 合并件条目上限默认 65536、单批凭证上限固定 32（需求约束）；树叶子数上限
  1,048,576，超出返回 schema 错误。
- 未实现鉴权 / 限流（定位为本地 Docker 离线工具）；部署到共享环境需自行补上。
- 目前合并件为 JSON 结构；如需对接 Bitcoin Core `verifytxoutproof` 的二进制
  `CMerkleBlock` 格式，可再加一层序列化适配（字节序与哈希规则已与节点一致）。
