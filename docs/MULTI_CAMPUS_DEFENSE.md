# 多院区共用服务 · 联防边界与合规回执契约（M8）

> 模块：`src/lab_cas_query/multi_campus_joint_defense/`
> 兼容导入：`lab_cas_query.campus_joint_defense`（别名包）、`lab_cas_query.multi_campus_compliance`（别名模块）
> 测试：`tests/test_multi_campus_joint_defense.py`
> 演示：`PYTHONPATH=src python3 -m lab_cas_query.cli campus-demo`

## 1. 要解决的两个对称失败

多院区共用同一套试剂检索与危化词典服务时，新易制毒规则在**单个院区**触发拦截后：

1. **同义名越权（漏防）**：管控若只绑定触发时的字面词，外院客户端仍可用旧同义名（如 v1 的 `氯仿`，而 v2 新增 `哥罗仿`）归约到同一 CAS 并领料。
2. **全院一刀切（误防）**：若把新拦截简单放大为全院封禁，会同时拦住外院**已批课题的合规专批**（审批范围限定了院区、课题、领用人、对象、数量与时间窗）。

M8 的裁定原则：**联防边界按“可核实的受控对象”传播，放行例外按“可核实的审批范围”收敛**；两者都落到持久化、带摘要与签名的工单/回执上。

## 2. 核心对象

### 2.1 可核实受控对象 `ControlledObjectRef`

- 锚点是通过国际 CAS 校验位核验的标准号 `canonical_cas`，对象键 `object_key = CAS:<cas>`；
- `cluster_digest = SHA-256(cas + 规范名 + IUPAC + 分子式 + 词典全部别名 + 并查集簇成员 + 词典版本/摘要)`，顺序无关；
- 因此 `哥罗仿`、`氯仿`、`CHCl₃`、`Chloroform` 在同一激活词典下归约出**相同** `object_key` 与 `cluster_digest`；换版新增同义词会演进簇摘要，但 CAS 锚不变，不影响既有专批对同一对象的效力；
- 无法归约到合法 CAS 的查询为 `resolved=False`，裁定 `OOD_REJECTED`，且任何专批都不能为不可核实对象背书。

### 2.2 合规专批 `SpecialApproval`（审批范围）

由 `POST /api/campus/approvals` 登记，字段即审批范围：

| 维度 | 字段 | 核验规则 |
| --- | --- | --- |
| 受控对象 | `object_cas` | 必须通过 CAS 校验位；与请求归约 CAS 严格相等 |
| 院区 | `campus_id` | 等于请求 `campus_id`，或显式 `"*"` 联邦通用 |
| 课题 | `project_id` | 请求携带课题号时必须一致 |
| 领用人 | `requester` | 与请求 `requester` 一致（`"*"` 为通用） |
| 状态 | `status` | 仅 `APPROVED`；`REVOKED` 立即失效 |
| 时间窗 | `valid_from/valid_until` | UTC 半开 `[from, until)`，`from < until` |
| 数量 | `quantity_limit/quantity_unit` | mg/g/kg 与 mL/L/毫升/升归一到 g/mL 后比较 |
| 动作 | `approved_action` | `PURCHASE_REQUISITION`/`REQUISITION`/`PURCHASE`/`ALL` 覆盖领料 |

审批范围快照计算 `approval_digest`（确定性 SHA-256），登记即落 `campus_special_approvals` 表。样例：`sample_data/campus_special_approvals.json`。

### 2.3 联防边界指令 `JointDefenseDirective`

首个院区对某受控对象触发 `BLOCK_PRECURSOR`/`BLOCK_BAN` 且无匹配专批时，自动建立（或复用）对象级 ACTIVE 指令：

- 以 `object_key` 为键，`origin_campus` 记录触发院区与触发单号/查询/规则；
- `covered_campuses=("*",)` 表示联邦内全部院区受同一边界约束；
- `covered_aliases` 固化触发时核实的全部同义名（含旧名）与 `cluster_digest`；
- `permit_exception_allowed`：`BLOCK_PRECURSOR` 允许审批范围例外；`BLOCK_BAN`（剧毒名录严禁）默认绝对执行，专批不可覆盖（可用构造参数 `allow_ban_permit_exception=True` 显式放开）；
- 存储层对 `(object_key) WHERE status='ACTIVE'` 建部分唯一索引，保证同一对象只有一条现行边界。

### 2.4 合规回执 `ComplianceReceipt`

每个单号裁定签发一张回执，字段绑定：单号/工单号、院区/领用人/课题、裁定动作、`object_key`、`lexicon_version/lexicon_digest/cluster_digest/policy_digest`、命中的 `approval_id`/`directive_id`、原因码、签发/过期时间与 `receipt_signature = SHA-256(签名负载)`。

- `receipt_kind`：`RELEASE`（`ALLOW` / `ALLOW_SPECIAL_APPROVAL`）、`INTERCEPTION`（`JOINT_DEFENSE_BLOCKED` / `OOD_REJECTED`）、`HOLD`（`LICENSE_REQUIRED`）；
- 回执与工单在同一 SQLite 事务写入，`campus_compliance_receipts.order_id` 唯一。

## 3. 裁定矩阵

`adjudicate_boundary(...)` 为纯函数，输出 `BoundaryVerdict`（含逐项审批证据 `ApprovalMatchEvidence` 与原因码）：

| 条件 | `compliance_decision` | `allowed` | 回执类型 |
| --- | --- | --- | --- |
| 对象不可核实 / OOD | `OOD_REJECTED` | false | INTERCEPTION |
| 命中 `BLOCK_BAN`（且未配置专批例外），即使有专批 | `JOINT_DEFENSE_BLOCKED`（`ABSOLUTE_BAN_NO_SCOPE_EXCEPTION`） | false | INTERCEPTION |
| 命中 `BLOCK_PRECURSOR`/联防指令，且专批全部维度核验通过 | `ALLOW_SPECIAL_APPROVAL`（`SPECIAL_APPROVAL_SCOPE_MATCHED`） | true | RELEASE |
| 命中 `BLOCK_PRECURSOR`/联防指令，无有效专批 | `JOINT_DEFENSE_BLOCKED`（`NO_MATCHING_APPROVAL_SCOPE` + 失配维度码） | false | INTERCEPTION |
| 命中 `RESTRICT_LICENSE` 且专批/许可核验通过 | `ALLOW_SPECIAL_APPROVAL` | true | RELEASE |
| 命中 `RESTRICT_LICENSE` 无有效专批 | `LICENSE_REQUIRED` | false（非硬拦截） | HOLD |
| 无管控规则 | `ALLOW` | true | RELEASE |

多个专批同时命中时按“院区精确 > 领用人精确 > 课题精确 > `approval_id`”确定性选择。

典型叙事（`campus-demo` 可复现，时间锚 `2026-12-06T08:00:00Z`）：

1. v1 下西院区凭 `SP-WEST-2026-CHCL3-01` 用旧名 `氯仿` 获得 v1 摘要 `ALLOW_SPECIAL_APPROVAL` 放行回执（可被院区网关缓存）；
2. 发布激活 v2（三氯甲烷升级 `R-CHCL3-V2-BLOCK`，新增 `哥罗仿`）→ M3 激活回调触发 M8 批量失效旧 RELEASE 回执；
3. 东院区用 `哥罗仿` 触发拦截，建立 `JDD-*`（对象 `CAS:67-66-3`，覆盖 `氯仿/哥罗仿/CHCl₃/Chloroform`）；
4. 北院区用旧名 `氯仿` 且仅有过期专批 → 同一 `object_key/cluster_digest`、同一指令下 `JOINT_DEFENSE_BLOCKED`，证据含 `APPROVAL_WINDOW_NOT_ACTIVE` 等；
5. 西院区在审批范围（院区 WEST + 课题 + `WEST-PI-LIN` + 250mL ≤ 5000mL + 窗口内）内用 `氯仿` 领料 → `ALLOW_SPECIAL_APPROVAL`，签发绑定 v2 摘要的新回执，验签与摘要对账通过。

## 4. 规则更新与旧回执失效

两条互补路径保证“规则更新后，旧缓存放行回执应当失效”：

1. **持久化批量失效**：`HazardDictReleaseService` 新增 `on_active_version_changed` 回调；应用在词典激活/切换/回切后调用
   `MultiCampusJointDefenseService.handle_lexicon_switch(receipt)` →
   `invalidate_release_receipts_for_rule_update(new_lexicon_digest=新摘要)`，
   把所有 `receipt_kind='RELEASE'` 且状态为 `ISSUED/VALID`、摘要不等于新激活摘要的回执置为 `INVALIDATED` 并记录原因与时间。拦截回执是合规证据，不失效。
   也可手动 `POST /api/campus/receipts/invalidate`。
2. **核验时摘要对账**：`verify_receipt`（按 `receipt_id` 或直接出示缓存回执 JSON）重算签名、比对当前激活词典摘要、回执状态、过期时间与关联专批当前有效性。
   即使客户端缓存的回执体仍写着 `ISSUED`，只要其 `lexicon_digest` 落后于当前激活版本，即返回 `valid=false` 与 `STALE_LEXICON_DIGEST_RULE_UPDATE`；篡改签名负载则返回 `RECEIPT_SIGNATURE_MISMATCH`。

注意区分：**旧放行回执失效 ≠ 已批专批失效**。专批绑定的是稳定 CAS 对象与审批范围；换版补充同义词只演进 `cluster_digest`，西院区专批在其时间窗/范围继续有效，只需按新摘要重新裁定并换取新回执。

## 5. 并发与单号幂等

`adjudicate_order(order_id, ...)` 的幂等保证：

- `campus_compliance_orders.order_id` 主键、`work_order_id` 唯一、`campus_compliance_receipts.order_id` 唯一；工单与回执单事务原子写入；
- 服务内按 `order_id` 维护 `threading.Lock`（`ThreadingHTTPServer` 同进程并发），双重检查后才评估与写入；
- 跨进程/跨服务实例竞争由 SQLite 主键冲突兜底：`IntegrityError` 后回查已落盘工单并回放；
- 首次裁定把 `lexicon_version/lexicon_digest/cluster_digest/policy_digest/rule_digest` 固化进 `digest_summary` 与 `result_json`；同单号重试/并发查单返回**同一 `work_order_id` 与 `receipt_id`**，摘要沿用首次值，不重新建工单、不重新签发回执；回放时仅把回执当前状态（可能已被换版失效）刷新进响应，`replay_count` 递增；
- 8 线程同单号压测：唯一回执数 = 1、唯一工单数 = 1、创建者仅 1 个（见 `test_concurrent_same_order_creates_single_work_order` 与 CLI 并发探针）。

## 6. HTTP 接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `POST` | `/api/campus/approvals` | 登记合规专批（body 为审批对象或 `{"approval": {...}}`） |
| `GET` | `/api/campus/approvals` | 按 `campus_id/object_cas/status` 查询专批 |
| `POST` | `/api/campus/joint-defense/trigger` | 对一次院区查询显式触发/复用联防指令 |
| `GET` | `/api/campus/directives` | 查询联防指令（`object_cas/campus_id/status`） |
| `POST` | `/api/campus/orders/check` | **主入口**：单号合规裁定，返回拦截结果 + 回执（幂等） |
| `POST` | `/api/campus/orders/retry` | 同单号重试，语义同 check |
| `GET` | `/api/campus/orders?order_id=` | 按单号查单（不增加重试计数）；亦支持 `/api/campus/orders/<order_id>` |
| `GET` | `/api/campus/receipts/verify?receipt_id=` | 核验已落盘回执 |
| `POST` | `/api/campus/receipts/verify` | 核验 `{"receipt": <缓存回执>}` 或 `{"receipt_id": ...}` |
| `GET` | `/api/campus/receipts` | 按 `order_id/status` 列回执 |
| `POST` | `/api/campus/receipts/invalidate` | 手动按新摘要失效旧放行回执 |
| `GET` | `/api/campus/overview` | 工单/回执/专批/指令计数与当前词典摘要 |

此外 `POST /api/query/rewrite` 在请求体携带 `campus_id`（可选 `order_id/project_id/quantity_value/quantity_unit/approval_id/now`）时，会在既有 M1–M7 结果上附加 `campus_compliance` 字段，使试剂检索主入口直接交出联防拦截结果与回执；缺省行为完全不变。

### 调用示例

```bash
# 东院区新词条触发拦截
curl -s -X POST 127.0.0.1:8000/api/campus/orders/check \
  -H 'Content-Type: application/json' \
  -d '{"order_id":"ORD-EAST-1","campus_id":"CAMPUS-EAST","query":"哥罗仿"}'

# 西院区凭已批专批用旧同义名领料
curl -s -X POST 127.0.0.1:8000/api/campus/orders/check \
  -H 'Content-Type: application/json' \
  -d '{"order_id":"ORD-WEST-1","campus_id":"CAMPUS-WEST","query":"氯仿",
       "requester":"WEST-PI-LIN","project_id":"PRJ-WEST-NEURO-2026-07",
       "quantity_value":250,"quantity_unit":"mL",
       "approval_id":"SP-WEST-2026-CHCL3-01"}'

# 核验缓存回执
curl -s -X POST 127.0.0.1:8000/api/campus/receipts/verify \
  -H 'Content-Type: application/json' \
  -d '{"receipt":{"receipt_id":"RCP-...","lexicon_digest":"<old>", ...}}'
```

## 7. Python 用法

```python
from lab_cas_query.core.reagent_vault_db import ReagentVaultDB, load_policy_config
from lab_cas_query.api import LabCasQueryApplication

db = ReagentVaultDB("./data/vault.sqlite3")
app = LabCasQueryApplication(db=db, policy=load_policy_config(), bootstrap_sample_lexicon=False)
app.releases.publish_from_json_file("sample_data/hazard_dict_v2.json", activate=True)
app.campus_defense.load_special_approvals("sample_data/campus_special_approvals.json")

result = app.campus_defense.adjudicate_order(
    order_id="ORD-0001", campus_id="CAMPUS-WEST", query="氯仿",
    requester="WEST-PI-LIN", project_id="PRJ-WEST-NEURO-2026-07",
    quantity_value=250, quantity_unit="mL",
    approval_id="SP-WEST-2026-CHCL3-01",
)
print(result.compliance_decision, result.receipt.receipt_id)
```

## 8. 存储表

`campus_special_approvals`、`joint_defense_directives`（含对象级 ACTIVE 唯一索引）、
`campus_compliance_orders`（`order_id` 主键）、`campus_compliance_receipts`（`order_id` 唯一），
均在同一 SQLite WAL 库中由 `CampusComplianceStore` 自动建表，与 M3/M7 表共存。

## 9. 新增原因码

| 原因码 | 含义 |
| --- | --- |
| `UNVERIFIABLE_CONTROLLED_OBJECT` | 查询无法归约到校验合法的 CAS，专批不可背书 |
| `JOINT_DEFENSE_DIRECTIVE:<id>` | 命中单院区触发的跨院区联防指令 |
| `LEXICON_BLOCK_RULE:<rule_id>` | 当前激活词典的阻断规则命中 |
| `NO_MATCHING_APPROVAL_SCOPE` | 存在管控但无任一专批范围全部通过 |
| `APPROVAL_CAMPUS_SCOPE_MISMATCH` | 专批院区与请求院区不一致 |
| `APPROVAL_PROJECT_SCOPE_MISMATCH` | 课题范围不一致 |
| `APPROVAL_REQUESTER_SCOPE_MISMATCH` | 领用人不一致 |
| `APPROVAL_WINDOW_NOT_ACTIVE` | 不在半开审批时间窗内 |
| `APPROVAL_STATUS_REVOKED` | 专批已撤销 |
| `QUANTITY_EXCEEDS_APPROVED_LIMIT` | 领用数量超专批上限 |
| `APPROVAL_ACTION_NOT_COVERED` | 专批动作不覆盖领料 |
| `ABSOLUTE_BAN_NO_SCOPE_EXCEPTION` | 剧毒严禁类规则不接受专批例外 |
| `STALE_LEXICON_DIGEST_RULE_UPDATE` | 回执摘要落后于当前激活词典，旧放行回执失效 |
| `RECEIPT_STATUS_INVALIDATED` | 回执已被规则更新批量失效 |
| `RECEIPT_SIGNATURE_MISMATCH` | 回执签名负载被篡改 |
