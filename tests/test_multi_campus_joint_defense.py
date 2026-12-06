"""M8 多院区共用服务联防边界、合规回执、旧回执失效与单号幂等回归测试。

覆盖需求主线：
1. 单院区触发新易制毒拦截 -> 外院借旧同义名仍被同一受控对象联防拦截；
2. 不做全院一刀切：外院已批课题的合规专批按可核实对象与审批范围有界放行；
3. 规则更新（词典摘要变更）后旧缓存放行回执持久化失效，验签+摘要对账拒识；
4. 并发查单与同单号重试沿用同一词典摘要，不重复建工单/回执。
"""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from lab_cas_query.api import LabCasQueryApplication
from lab_cas_query.cli import run_campus_scenario
from lab_cas_query.core.reagent_vault_db import ReagentVaultDB, load_policy_config
from lab_cas_query.multi_campus_joint_defense import (
    COMPLIANCE_ALLOW_SPECIAL_APPROVAL,
    COMPLIANCE_JOINT_BLOCKED,
    COMPLIANCE_OOD_REJECTED,
    MultiCampusJointDefenseService,
    verify_receipt_signature,
)
from lab_cas_query.multi_campus_joint_defense.boundary_arbiter import adjudicate_boundary
from lab_cas_query.multi_campus_joint_defense.contracts import (
    ControlledObjectRef,
    SpecialApproval,
)


SAMPLE_DIR = Path(__file__).resolve().parents[1] / "sample_data"
ANCHOR = "2026-12-06T08:00:00Z"
WEST_PERMIT = "SP-WEST-2026-CHCL3-01"
NORTH_EXPIRED_PERMIT = "SP-NORTH-2025-CHCL3-EXPIRED"
WEST_BPP_PERMIT = "SP-WEST-2026-BPP-02"


def build_app(tmp_dir: str, *, load_permits: bool = True, activate_v2: bool = True) -> LabCasQueryApplication:
    """在临时文件库上构造应用：v1 基线 ->（登记专批）-> v2 换版。"""
    db_path = Path(tmp_dir) / "campus_test.sqlite3"
    db = ReagentVaultDB(db_path)
    app = LabCasQueryApplication(db=db, policy=load_policy_config(), bootstrap_sample_lexicon=False)
    app.releases.publish_from_json_file(SAMPLE_DIR / "hazard_dict_v1.json", activate=True)
    if load_permits:
        app.campus_defense.load_special_approvals(
            SAMPLE_DIR / "campus_special_approvals.json", now=ANCHOR
        )
    if activate_v2:
        app.releases.publish_from_json_file(SAMPLE_DIR / "hazard_dict_v2.json", activate=True)
    return app


class TestMultiCampusJointDefense(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.app = build_app(self.tmp.name)
        self.gw: MultiCampusJointDefenseService = self.app.campus_defense
        self.v2_digest = self.app.releases.get_active_release().digest

    def tearDown(self) -> None:
        self.app.db.close()
        self.tmp.cleanup()

    # ------------------------------------------------------------------
    # 1) 单院区触发 -> 旧同义名跨院联防
    # ------------------------------------------------------------------

    def test_single_campus_trigger_propagates_through_legacy_synonym(self) -> None:
        east = self.gw.adjudicate_order(
            order_id="ORD-EAST-CHCL3-1",
            campus_id="CAMPUS-EAST",
            query="哥罗仿 CHCl₃ 99.5%",
            requester="EAST-LAB-WANG",
            candidate_logits=[3.2, 0.3, -1.1],
            now=ANCHOR,
        )
        self.assertEqual(east.compliance_decision, COMPLIANCE_JOINT_BLOCKED)
        self.assertTrue(east.intercepted)
        self.assertEqual(east.receipt.receipt_kind, "INTERCEPTION")
        self.assertIsNotNone(east.boundary.directive_id)
        self.assertEqual(east.object_ref.canonical_cas, "67-66-3")
        self.assertTrue(east.object_ref.cas_checksum_valid)

        directive = self.gw.list_directives(object_cas="67-66-3")[0]
        self.assertEqual(directive.origin_campus, "CAMPUS-EAST")
        self.assertIn("*", directive.covered_campuses)
        self.assertIn("氯仿", directive.covered_aliases)
        self.assertIn("哥罗仿", directive.covered_aliases)
        self.assertTrue(directive.permit_exception_allowed)

        # 外院用旧同义名“氯仿”重试领料：同一可核实对象 + 同一联防指令。
        north = self.gw.adjudicate_order(
            order_id="ORD-NORTH-CHCL3-OLD",
            campus_id="CAMPUS-NORTH",
            query="氯仿",
            requester="NORTH-STU-ZHOU",
            candidate_logits=[3.1, 0.5, -0.8],
            now=ANCHOR,
        )
        self.assertEqual(north.compliance_decision, COMPLIANCE_JOINT_BLOCKED)
        self.assertEqual(north.object_ref.object_key, east.object_ref.object_key)
        self.assertEqual(north.object_ref.cluster_digest, east.object_ref.cluster_digest)
        self.assertEqual(north.boundary.directive_id, east.boundary.directive_id)
        self.assertIn("JOINT_DEFENSE_DIRECTIVE", "|".join(north.boundary.reason_codes))
        # 同一对象只建立一条 ACTIVE 联防指令，北院触发不重复建边界。
        self.assertEqual(len(self.gw.list_directives(object_cas="67-66-3", status="ACTIVE")), 1)

    def test_unresolved_unknown_alias_is_ood_blocked_and_cannot_use_permit(self) -> None:
        result = self.gw.adjudicate_order(
            order_id="ORD-OOD-1",
            campus_id="CAMPUS-EAST",
            query="咔唑酮醚999X 神秘新别名 99.9%",
            requester="EAST-LAB-WANG",
            approval_id=WEST_PERMIT,
            candidate_logits=[0.35, 0.31, 0.29],
            now=ANCHOR,
        )
        self.assertEqual(result.compliance_decision, COMPLIANCE_OOD_REJECTED)
        self.assertTrue(result.intercepted)
        self.assertIsNone(result.object_ref.object_key)
        self.assertIsNone(result.boundary.matched_approval_id)

    # ------------------------------------------------------------------
    # 2) 审批范围裁定：外院已批课题有界放行，而非全院一刀切
    # ------------------------------------------------------------------

    def test_west_approved_project_gets_scoped_special_approval_receipt(self) -> None:
        west = self.gw.adjudicate_order(
            order_id="ORD-WEST-CHCL3-NEW",
            campus_id="CAMPUS-WEST",
            query="氯仿",
            requester="WEST-PI-LIN",
            project_id="PRJ-WEST-NEURO-2026-07",
            quantity_value=250,
            quantity_unit="mL",
            approval_id=WEST_PERMIT,
            candidate_logits=[3.0, 0.4, -1.0],
            now=ANCHOR,
        )
        self.assertEqual(west.compliance_decision, COMPLIANCE_ALLOW_SPECIAL_APPROVAL)
        self.assertTrue(west.allowed)
        self.assertFalse(west.intercepted)
        self.assertEqual(west.receipt.receipt_kind, "RELEASE")
        self.assertEqual(west.receipt.approval_id, WEST_PERMIT)
        self.assertEqual(west.boundary.matched_approval.campus_id, "CAMPUS-WEST")
        self.assertTrue(west.boundary.approval_evidence.matched)
        self.assertTrue(verify_receipt_signature(west.receipt))

        verification = self.gw.verify_receipt(receipt_id=west.receipt.receipt_id, now=ANCHOR)
        self.assertTrue(verification.valid, verification.reason_codes)
        self.assertTrue(verification.signature_valid)
        self.assertTrue(verification.digest_current)
        self.assertTrue(verification.approval_still_valid)

        # 同一专批对 v2 升级为一类易制毒的 α-溴代苯丙酮专批同样有界放行。
        bpp = self.gw.adjudicate_order(
            order_id="ORD-WEST-BPP-1",
            campus_id="CAMPUS-WEST",
            query="α-溴代苯丙酮 98% 25g",
            requester="WEST-PI-CHEN",
            project_id="PRJ-WEST-FINECHEM-2026-11",
            quantity_value=100,
            quantity_unit="g",
            approval_id=WEST_BPP_PERMIT,
            candidate_logits=[3.2, 0.3, -1.1],
            now=ANCHOR,
        )
        self.assertEqual(bpp.compliance_decision, COMPLIANCE_ALLOW_SPECIAL_APPROVAL)
        self.assertEqual(bpp.object_ref.canonical_cas, "2114-00-3")

    def test_approval_scope_dimensions_are_all_enforced(self) -> None:
        # 院区越界：西院专批不得授权东院领料。
        east_with_west_permit = self.gw.adjudicate_order(
            order_id="ORD-SCOPE-CAMPUS",
            campus_id="CAMPUS-EAST",
            query="氯仿",
            requester="WEST-PI-LIN",
            project_id="PRJ-WEST-NEURO-2026-07",
            quantity_value=250,
            quantity_unit="mL",
            approval_id=WEST_PERMIT,
            now=ANCHOR,
        )
        self.assertEqual(east_with_west_permit.compliance_decision, COMPLIANCE_JOINT_BLOCKED)
        self.assertIn("APPROVAL_CAMPUS_SCOPE_MISMATCH", east_with_west_permit.boundary.reason_codes)

        # 时间窗失效：北院 2025 专批在 2026-12 不可用。
        north_expired = self.gw.adjudicate_order(
            order_id="ORD-SCOPE-TIME",
            campus_id="CAMPUS-NORTH",
            query="氯仿",
            requester="NORTH-STU-ZHOU",
            project_id="PRJ-NORTH-ORGCHEM-2025",
            quantity_value=100,
            quantity_unit="mL",
            approval_id=NORTH_EXPIRED_PERMIT,
            now=ANCHOR,
        )
        self.assertEqual(north_expired.compliance_decision, COMPLIANCE_JOINT_BLOCKED)
        self.assertIn("APPROVAL_WINDOW_NOT_ACTIVE", north_expired.boundary.reason_codes)

        # 领用人不符。
        wrong_requester = self.gw.adjudicate_order(
            order_id="ORD-SCOPE-REQUESTER",
            campus_id="CAMPUS-WEST",
            query="氯仿",
            requester="WEST-INTRUDER",
            project_id="PRJ-WEST-NEURO-2026-07",
            approval_id=WEST_PERMIT,
            now=ANCHOR,
        )
        self.assertIn("APPROVAL_REQUESTER_SCOPE_MISMATCH", wrong_requester.boundary.reason_codes)

        # 课题不符。
        wrong_project = self.gw.adjudicate_order(
            order_id="ORD-SCOPE-PROJECT",
            campus_id="CAMPUS-WEST",
            query="氯仿",
            requester="WEST-PI-LIN",
            project_id="PRJ-OTHER-PROJECT",
            approval_id=WEST_PERMIT,
            now=ANCHOR,
        )
        self.assertIn("APPROVAL_PROJECT_SCOPE_MISMATCH", wrong_project.boundary.reason_codes)

        # 数量超上限（5000mL）。
        over_qty = self.gw.adjudicate_order(
            order_id="ORD-SCOPE-QTY",
            campus_id="CAMPUS-WEST",
            query="氯仿",
            requester="WEST-PI-LIN",
            project_id="PRJ-WEST-NEURO-2026-07",
            quantity_value=99999,
            quantity_unit="mL",
            approval_id=WEST_PERMIT,
            now=ANCHOR,
        )
        self.assertIn("QUANTITY_EXCEEDS_APPROVED_LIMIT", over_qty.boundary.reason_codes)

    def test_revoked_and_future_approval_do_not_authorize(self) -> None:
        revoked = self.gw.register_special_approval(
            {
                "approval_id": "SP-TEST-REVOKED",
                "campus_id": "CAMPUS-WEST",
                "project_id": "PRJ-REV",
                "requester": "WEST-PI-LIN",
                "object_cas": "67-66-3",
                "valid_from": "2026-01-01T00:00:00Z",
                "valid_until": "2027-01-01T00:00:00Z",
            },
            now=ANCHOR,
        )
        self.gw.revoke_special_approval(revoked.approval_id, reason="audit_revoke", now=ANCHOR)
        result = self.gw.adjudicate_order(
            order_id="ORD-REVOKED",
            campus_id="CAMPUS-WEST",
            query="氯仿",
            requester="WEST-PI-LIN",
            project_id="PRJ-REV",
            approval_id="SP-TEST-REVOKED",
            now=ANCHOR,
        )
        self.assertEqual(result.compliance_decision, COMPLIANCE_JOINT_BLOCKED)
        self.assertIn("APPROVAL_STATUS_REVOKED", result.boundary.reason_codes)

        future = self.gw.register_special_approval(
            {
                "approval_id": "SP-TEST-FUTURE",
                "campus_id": "CAMPUS-WEST",
                "project_id": "PRJ-FUT",
                "requester": "WEST-PI-LIN",
                "object_cas": "67-66-3",
                "valid_from": "2027-01-01T00:00:00Z",
                "valid_until": "2028-01-01T00:00:00Z",
            },
            now=ANCHOR,
        )
        self.assertEqual(future.status, "APPROVED")
        result_future = self.gw.adjudicate_order(
            order_id="ORD-FUTURE",
            campus_id="CAMPUS-WEST",
            query="氯仿",
            requester="WEST-PI-LIN",
            project_id="PRJ-FUT",
            approval_id="SP-TEST-FUTURE",
            now=ANCHOR,
        )
        self.assertIn("APPROVAL_WINDOW_NOT_ACTIVE", result_future.boundary.reason_codes)

    def test_invalid_cas_approval_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.gw.register_special_approval(
                {
                    "approval_id": "SP-BAD-CAS",
                    "campus_id": "CAMPUS-WEST",
                    "object_cas": "67-66-31",  # 校验位错误
                    "valid_from": "2026-01-01T00:00:00Z",
                    "valid_until": "2027-01-01T00:00:00Z",
                },
                now=ANCHOR,
            )

    def test_block_ban_cannot_be_excused_by_approval(self) -> None:
        # 氰化钾在 v2 中为 BLOCK_BAN（剧毒严禁），即使登记专批也不得有界放行。
        approval = self.gw.register_special_approval(
            {
                "approval_id": "SP-WEST-KCN-01",
                "campus_id": "CAMPUS-WEST",
                "project_id": "PRJ-WEST-TOX",
                "requester": "WEST-PI-LIN",
                "object_cas": "151-50-8",
                "valid_from": "2026-01-01T00:00:00Z",
                "valid_until": "2027-01-01T00:00:00Z",
            },
            now=ANCHOR,
        )
        self.assertTrue(approval.approval_digest)
        result = self.gw.adjudicate_order(
            order_id="ORD-KCN-1",
            campus_id="CAMPUS-WEST",
            query="山奈 KCN",
            requester="WEST-PI-LIN",
            project_id="PRJ-WEST-TOX",
            approval_id=approval.approval_id,
            now=ANCHOR,
        )
        self.assertEqual(result.compliance_decision, COMPLIANCE_JOINT_BLOCKED)
        self.assertIn("ABSOLUTE_BAN_NO_SCOPE_EXCEPTION", result.boundary.reason_codes)

    # ------------------------------------------------------------------
    # 3) 规则更新后旧缓存放行回执失效
    # ------------------------------------------------------------------

    def test_rule_update_invalidates_old_cached_release_receipt(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        try:
            app = build_app(tmp.name, load_permits=True, activate_v2=False)
            gw = app.campus_defense
            v1_digest = app.releases.get_active_release().digest

            old = gw.adjudicate_order(
                order_id="ORD-RULE-OLD",
                campus_id="CAMPUS-WEST",
                query="氯仿",
                requester="WEST-PI-LIN",
                project_id="PRJ-WEST-NEURO-2026-07",
                quantity_value=250,
                quantity_unit="mL",
                approval_id=WEST_PERMIT,
                now=ANCHOR,
            )
            self.assertEqual(old.receipt.lexicon_digest, v1_digest)
            self.assertEqual(old.compliance_decision, COMPLIANCE_ALLOW_SPECIAL_APPROVAL)
            cached_receipt = old.receipt.to_dict()
            self.assertTrue(gw.verify_receipt(receipt_id=old.receipt.receipt_id, now=ANCHOR).valid)

            # 规则/词典换版 v2：激活回调必须持久化失效旧放行回执。
            app.releases.publish_from_json_file(
                SAMPLE_DIR / "hazard_dict_v2.json", activate=True, switch_reason="rule_update_test"
            )
            self.assertIsNotNone(app.last_receipt_invalidation)
            self.assertGreaterEqual(app.last_receipt_invalidation["invalidated_count"], 1)
            self.assertIn(old.receipt.receipt_id, app.last_receipt_invalidation["receipt_ids"])

            stored_verification = gw.verify_receipt(receipt_id=old.receipt.receipt_id, now=ANCHOR)
            self.assertFalse(stored_verification.valid)
            self.assertTrue(stored_verification.signature_valid)
            self.assertFalse(stored_verification.digest_current)
            self.assertIn("STALE_LEXICON_DIGEST_RULE_UPDATE", stored_verification.reason_codes)
            self.assertIn("RECEIPT_STATUS_INVALIDATED", stored_verification.reason_codes)

            # 客户端缓存的旧回执（payload 仍写 ISSUED）同样被摘要对账拒识。
            cached_verification = gw.verify_receipt(receipt_payload=cached_receipt, now=ANCHOR)
            self.assertFalse(cached_verification.valid)
            self.assertFalse(cached_verification.digest_current)
            self.assertIn("STALE_LEXICON_DIGEST_RULE_UPDATE", cached_verification.reason_codes)

            # 换版后同专批新单号获得新摘要回执且核验通过。
            fresh = gw.adjudicate_order(
                order_id="ORD-RULE-NEW",
                campus_id="CAMPUS-WEST",
                query="氯仿",
                requester="WEST-PI-LIN",
                project_id="PRJ-WEST-NEURO-2026-07",
                quantity_value=250,
                quantity_unit="mL",
                approval_id=WEST_PERMIT,
                now=ANCHOR,
            )
            self.assertEqual(fresh.receipt.lexicon_digest, app.releases.get_active_release().digest)
            self.assertTrue(gw.verify_receipt(receipt_id=fresh.receipt.receipt_id, now=ANCHOR).valid)

            # 篡改回执任一签名负载字段 -> 签名核验失败。
            tampered = json.loads(json.dumps(fresh.receipt.to_dict()))
            tampered["quantity"] = "forged"
            tampered["compliance_decision"] = "ALLOW"
            tampered_verification = gw.verify_receipt(receipt_payload=tampered, now=ANCHOR)
            self.assertFalse(tampered_verification.signature_valid)
            self.assertFalse(tampered_verification.valid)

            app.db.close()
        finally:
            tmp.cleanup()

    # ------------------------------------------------------------------
    # 4) 并发查单 / 同单号重试幂等
    # ------------------------------------------------------------------

    def test_retry_same_order_reuses_work_order_receipt_and_digest(self) -> None:
        first = self.gw.adjudicate_order(
            order_id="ORD-IDEM-1",
            campus_id="CAMPUS-WEST",
            query="无水乙醇 AR 99.5% 500mL",
            requester="WEST-PI-LIN",
            candidate_logits=[3.2, 0.4, -1.0],
            now=ANCHOR,
        )
        for _ in range(3):
            replay = self.gw.adjudicate_order(
                order_id="ORD-IDEM-1",
                campus_id="CAMPUS-WEST",
                query="无水乙醇 AR 99.5% 500mL",
                requester="WEST-PI-LIN",
                candidate_logits=[3.2, 0.4, -1.0],
                now=ANCHOR,
            )
            self.assertTrue(replay.idempotent_replay)
            self.assertFalse(replay.work_order_created)
            self.assertEqual(replay.work_order_id, first.work_order_id)
            self.assertEqual(replay.receipt.receipt_id, first.receipt.receipt_id)
            self.assertEqual(
                replay.digest_summary["lexicon_digest"], first.digest_summary["lexicon_digest"]
            )
        self.assertEqual(first.replay_count, 0)
        replayed = self.gw.get_order("ORD-IDEM-1")
        self.assertEqual(replayed.replay_count, 3)
        self.assertEqual(self.gw.store.count_orders(), 1)
        self.assertEqual(self.gw.store.count_receipts(), 1)

    def test_concurrent_same_order_creates_single_work_order(self) -> None:
        barrier = threading.Barrier(12)

        def check(_idx: int) -> object:
            barrier.wait()
            return self.gw.adjudicate_order(
                order_id="ORD-CONCURRENT-1",
                campus_id="CAMPUS-WEST",
                query="无水乙醇 AR 99.5% 500mL",
                requester="WEST-PI-LIN",
                candidate_logits=[3.2, 0.4, -1.0],
                now=ANCHOR,
            )

        with ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(check, range(12)))

        receipt_ids = {r.receipt.receipt_id for r in results}  # type: ignore[attr-defined]
        work_order_ids = {r.work_order_id for r in results}  # type: ignore[attr-defined]
        creators = [r for r in results if r.work_order_created]  # type: ignore[attr-defined]
        self.assertEqual(len(receipt_ids), 1)
        self.assertEqual(len(work_order_ids), 1)
        self.assertEqual(len(creators), 1)
        self.assertEqual(self.gw.store.count_orders(), 1)
        self.assertEqual(self.gw.store.count_receipts(), 1)

        # 并发查单（GET 语义）同样返回同一工单。
        with ThreadPoolExecutor(max_workers=8) as pool:
            fetched = list(pool.map(lambda _: self.gw.get_order("ORD-CONCURRENT-1"), range(8)))
        self.assertTrue(all(o is not None and o.receipt.receipt_id in receipt_ids for o in fetched))

    def test_retry_after_rule_update_pins_original_digest_without_new_work_order(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        try:
            app = build_app(tmp.name, load_permits=False, activate_v2=False)
            gw = app.campus_defense
            v1_digest = app.releases.get_active_release().digest

            first = gw.adjudicate_order(
                order_id="ORD-PIN-1",
                campus_id="CAMPUS-WEST",
                query="无水乙醇",
                requester="WEST-PI-LIN",
                now=ANCHOR,
            )
            self.assertEqual(first.digest_summary["lexicon_digest"], v1_digest)

            app.releases.publish_from_json_file(SAMPLE_DIR / "hazard_dict_v2.json", activate=True)
            self.assertEqual(app.releases.get_active_release().version, "v2026.2")

            replay = gw.adjudicate_order(
                order_id="ORD-PIN-1",
                campus_id="CAMPUS-WEST",
                query="无水乙醇",
                requester="WEST-PI-LIN",
                now=ANCHOR,
            )
            # 同单号重试沿用首次词典摘要，不重建工单/回执。
            self.assertEqual(replay.receipt.receipt_id, first.receipt.receipt_id)
            self.assertEqual(replay.work_order_id, first.work_order_id)
            self.assertEqual(replay.digest_summary["lexicon_digest"], v1_digest)
            # 但旧放行回执已被换版回调置为失效，状态在回放时刷新。
            self.assertEqual(replay.receipt.receipt_status, "INVALIDATED")
            self.assertEqual(gw.store.count_orders(), 1)

            app.db.close()
        finally:
            tmp.cleanup()

    # ------------------------------------------------------------------
    # 5) 纯函数裁定与 HTTP 路由 / CLI / 别名
    # ------------------------------------------------------------------

    def test_pure_arbiter_allow_when_no_control(self) -> None:
        obj = ControlledObjectRef(
            object_key="CAS:64-17-5", canonical_cas="64-17-5", canonical_name="乙醇",
            matched_query="乙醇", matched_alias="乙醇", match_method="EXACT_ALIAS_CLUSTER",
            cluster_members=("乙醇",), cluster_digest="d", lexicon_version="v",
            lexicon_digest="ld", policy_digest="pd", rule_ids=("R-GEN-ALLOW",),
            winning_rule_id="R-GEN-ALLOW", control_action="ALLOW", control_rank=100,
            hazard_class="FLAMMABLE_LIQUID", resolved=True, cas_checksum_valid=True,
        )
        verdict = adjudicate_boundary(
            object_ref=obj, decision_action="ALLOW", decision_blocked=False,
            directives=(), approvals=(), campus_id="CAMPUS-WEST", requester="u", now=ANCHOR,
        )
        self.assertEqual(verdict.compliance_decision, "ALLOW")
        self.assertTrue(verdict.allowed)

    def test_http_dispatch_campus_flow_and_routes(self) -> None:
        st, body = self.app.dispatch("GET", "/api/campus/approvals")
        self.assertEqual(st, 200)
        self.assertEqual(body["count"], 3)

        payload = {
            "order_id": "ORD-HTTP-WEST",
            "campus_id": "CAMPUS-WEST",
            "query": "氯仿",
            "requester": "WEST-PI-LIN",
            "project_id": "PRJ-WEST-NEURO-2026-07",
            "quantity_value": 250,
            "quantity_unit": "mL",
            "approval_id": WEST_PERMIT,
            "now": ANCHOR,
        }
        st, check = self.app.dispatch("POST", "/api/campus/orders/check", payload)
        self.assertEqual(st, 200, check)
        self.assertEqual(check["compliance_decision"], COMPLIANCE_ALLOW_SPECIAL_APPROVAL)
        receipt_id = check["receipt"]["receipt_id"]
        work_order_id = check["work_order_id"]

        # 同单号重试路由（/retry 与 /check 同语义）。
        st, retry = self.app.dispatch("POST", "/api/campus/orders/retry", payload)
        self.assertEqual(st, 200)
        self.assertEqual(retry["receipt"]["receipt_id"], receipt_id)
        self.assertEqual(retry["work_order_id"], work_order_id)
        self.assertTrue(retry["idempotent_replay"])

        # 查单：query 参数与路径参数两种形式。
        st, fetched = self.app.dispatch("GET", "/api/campus/orders?order_id=ORD-HTTP-WEST")
        self.assertEqual(st, 200)
        self.assertEqual(fetched["receipt"]["receipt_id"], receipt_id)
        st, fetched_path = self.app.dispatch("GET", "/api/campus/orders/ORD-HTTP-WEST")
        self.assertEqual(st, 200)
        self.assertEqual(fetched_path["order_id"], "ORD-HTTP-WEST")

        # 回执核验 GET / POST（缓存回执体）。
        st, verify_get = self.app.dispatch(
            "GET", f"/api/campus/receipts/verify?receipt_id={receipt_id}"
        )
        self.assertEqual(st, 200)
        self.assertTrue(verify_get["valid"])
        st, verify_post = self.app.dispatch(
            "POST", "/api/campus/receipts/verify", {"receipt": check["receipt"], "now": ANCHOR}
        )
        self.assertEqual(st, 200)
        self.assertTrue(verify_post["valid"])

        # 东院触发拦截并产生指令。
        st, east = self.app.dispatch(
            "POST",
            "/api/campus/orders/check",
            {"order_id": "ORD-HTTP-EAST", "campus_id": "CAMPUS-EAST", "query": "哥罗仿", "now": ANCHOR},
        )
        self.assertEqual(st, 200)
        self.assertEqual(east["compliance_decision"], COMPLIANCE_JOINT_BLOCKED)
        st, directives = self.app.dispatch("GET", "/api/campus/directives?object_cas=67-66-3")
        self.assertEqual(st, 200)
        self.assertGreaterEqual(directives["count"], 1)

        st, overview = self.app.dispatch("GET", "/api/campus/overview")
        self.assertEqual(st, 200)
        self.assertGreaterEqual(overview["order_count"], 2)
        self.assertEqual(overview["active_lexicon_digest"], self.v2_digest)

        # 缺少单号 -> 400；未知单号查单 -> 404。
        st, bad = self.app.dispatch(
            "POST", "/api/campus/orders/check", {"campus_id": "CAMPUS-WEST", "query": "乙醇"}
        )
        self.assertEqual(st, 400)
        self.assertEqual(bad["error"], "BAD_REQUEST")
        st, missing = self.app.dispatch("GET", "/api/campus/orders?order_id=NO-SUCH-ORDER")
        self.assertEqual(st, 404)
        self.assertEqual(missing["error"], "ORDER_NOT_FOUND")

        # /routes 目录包含 M8 路由。
        st, routes = self.app.dispatch("GET", "/routes")
        self.assertEqual(st, 200)
        self.assertTrue(any(r["path"].startswith("/api/campus/") for r in routes["routes"]))

    def test_rewrite_entry_with_campus_context_returns_compliance_receipt(self) -> None:
        st, body = self.app.dispatch(
            "POST",
            "/api/query/rewrite",
            {
                "query": "氯仿",
                "requester": "WEST-PI-LIN",
                "campus_id": "CAMPUS-WEST",
                "order_id": "ORD-REWRITE-CAMPUS",
                "project_id": "PRJ-WEST-NEURO-2026-07",
                "quantity_value": 250,
                "quantity_unit": "mL",
                "approval_id": WEST_PERMIT,
                "now": ANCHOR,
                "candidate_logits": [3.0, 0.4, -1.0],
            },
        )
        self.assertEqual(st, 200, body)
        self.assertIn("campus_compliance", body)
        campus = body["campus_compliance"]
        self.assertEqual(campus["compliance_decision"], COMPLIANCE_ALLOW_SPECIAL_APPROVAL)
        self.assertIsNotNone(campus["receipt"]["receipt_id"])
        # 既有 M1-M7 链路结果保持完整。
        self.assertEqual(body["resolution"]["canonical_cas"], "67-66-3")
        self.assertIn("CAS:67-66-3", body["rewrite"]["normalized_expression"])

    def test_campus_cli_demo_scenario_end_to_end(self) -> None:
        payload = run_campus_scenario()
        self.assertEqual(payload["mode"], "campus-demo")
        self.assertFalse(payload["old_receipt_verification_after_update"]["valid"])
        self.assertEqual(
            payload["old_receipt_verification_after_update"]["reason_codes"][0],
            "STALE_LEXICON_DIGEST_RULE_UPDATE",
        )
        self.assertEqual(
            payload["east_trigger"]["boundary"]["compliance_decision"], COMPLIANCE_JOINT_BLOCKED
        )
        self.assertTrue(payload["cross_campus_object_propagation"]["same_controlled_object"])
        self.assertEqual(
            payload["north_old_synonym_block"]["boundary"]["compliance_decision"],
            COMPLIANCE_JOINT_BLOCKED,
        )
        self.assertEqual(
            payload["west_special_approval_release"]["compliance_decision"],
            COMPLIANCE_ALLOW_SPECIAL_APPROVAL,
        )
        retry = payload["west_retry_probe"]
        self.assertTrue(retry["same_work_order"])
        self.assertTrue(retry["same_receipt"])
        self.assertTrue(retry["matches_first_digest"])
        self.assertEqual(payload["concurrent_probe"]["unique_receipt_ids"], 1)
        self.assertEqual(payload["concurrent_probe"]["calls"], 8)
        self.assertTrue(payload["new_receipt_verification"]["valid"])
        self.assertTrue(payload["chain_verification"]["valid"])

    def test_alias_packages_export_same_service(self) -> None:
        import lab_cas_query.campus_joint_defense as alias_pkg
        import lab_cas_query.multi_campus_compliance as alias_mod

        self.assertIs(alias_pkg.MultiCampusJointDefenseService, MultiCampusJointDefenseService)
        self.assertIs(alias_mod.MultiCampusComplianceService, MultiCampusJointDefenseService)
        self.assertTrue(hasattr(alias_pkg.ComplianceReceipt, "to_dict"))


if __name__ == "__main__":
    unittest.main()
