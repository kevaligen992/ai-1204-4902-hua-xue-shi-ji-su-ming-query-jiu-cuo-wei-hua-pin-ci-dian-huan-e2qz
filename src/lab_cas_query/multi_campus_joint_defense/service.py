"""M8 多院区共用服务联防合规公开门面。

把试剂检索链路（M1 分词 / M2 同义簇归约 / M4 槽位 / M5 规则裁决）与
危化词典范围入口（M3 激活版本摘要）收敛为“单号 -> 唯一合规工单 + 签名回执”
的多院区联防裁定入口：

* ``adjudicate_order`` 以 ``order_id`` 为幂等键：并发查单与同单号重试
  返回同一工单、同一回执与首次裁定固化的词典/簇摘要，不重复建工单；
* 首个院区的新易制毒拦截在可核实受控对象上建立跨院区联防指令，
  其他院区用旧同义名查询仍归约到同一 CAS 对象并受同一边界约束；
* 审批范围多维核验通过的外院已批课题获得 ``ALLOW_SPECIAL_APPROVAL``
  有界放行回执，避免“全院一刀切封禁”；
* 词典换版回调调用 ``invalidate_release_receipts_for_rule_update``，
  旧摘要签发的放行回执持久化失效；``verify_receipt`` 同时做签名与
  当前词典摘要对账，缓存中的旧回执同样被判失效。
"""

from __future__ import annotations

import sqlite3
import threading
from dataclasses import replace
from pathlib import Path
from typing import Any, Sequence

from lab_cas_query.cas_synonym_cluster.service import CasSynonymClusterService
from lab_cas_query.chem_span_parser.service import ChemSpanParserService
from lab_cas_query.core.reagent_vault_db import ReagentVaultDB, canonical_sha256, load_policy_config
from lab_cas_query.hazard_dict_release.contracts import VersionSwitchReceipt
from lab_cas_query.hazard_dict_release.lexicon_release_engine import utc_now_iso
from lab_cas_query.hazard_dict_release.service import HazardDictReleaseService
from lab_cas_query.purity_slot_binder.service import PuritySlotBinderService
from lab_cas_query.restricted_term_blocker.service import RestrictedTermBlockerService

from .boundary_arbiter import (
    adjudicate_boundary,
    build_controlled_object_ref,
    coerce_utc,
    compute_approval_digest,
    compute_cluster_digest,
    new_id,
    receipt_kind_for_decision,
    sign_receipt,
    verify_receipt_signature,
)
from .compliance_store import CampusComplianceStore, approval_payloads_from_file
from .contracts import (
    APPROVAL_STATUS_APPROVED,
    COMPLIANCE_JOINT_BLOCKED,
    DIRECTIVE_STATUS_ACTIVE,
    RECEIPT_STATUS_ISSUED,
    ReceiptInvalidationReport,
    ReceiptVerification,
    ComplianceOrderResult,
    ComplianceReceipt,
    ControlledObjectRef,
    JointDefenseDirective,
    JointDefenseTriggerResult,
    SpecialApproval,
)


class MultiCampusJointDefenseService:
    """多院区共用服务的联防边界裁定、专批管理、幂等工单与回执服务。"""

    def __init__(
        self,
        db: ReagentVaultDB,
        releases: HazardDictReleaseService | None = None,
        parser: ChemSpanParserService | None = None,
        clusters: CasSynonymClusterService | None = None,
        blocker: RestrictedTermBlockerService | None = None,
        purity_binder: PuritySlotBinderService | None = None,
        policy_digest: str | None = None,
        allow_ban_permit_exception: bool = False,
    ) -> None:
        self.db = db
        self.releases = releases or HazardDictReleaseService(db)
        self.parser = parser or ChemSpanParserService()
        self.clusters = clusters or CasSynonymClusterService()
        policy = load_policy_config()
        self.blocker = blocker or RestrictedTermBlockerService(
            temperature=policy.temperature,
            ood_energy_threshold=policy.ood_energy_threshold,
            ood_similarity_floor=policy.ood_similarity_floor,
            action_ranks=policy.rule_action_ranks,
        )
        self.purity_binder = purity_binder or PuritySlotBinderService(
            grade_synonyms=policy.grade_synonyms
        )
        self.policy_digest = policy_digest or policy.digest()
        self.allow_ban_permit_exception = bool(allow_ban_permit_exception)
        self.store = CampusComplianceStore(db)
        self._order_locks: dict[str, threading.Lock] = {}
        self._locks_guard = threading.Lock()

    # ------------------------------------------------------------------
    # 特殊审批（合规专批）管理
    # ------------------------------------------------------------------

    def register_special_approval(
        self,
        payload: dict[str, Any],
        now: str | None = None,
    ) -> SpecialApproval:
        """登记一条院区合规专批；校验 CAS 可核实性与半开审批时间窗并签名。"""
        approval_id = str(payload["approval_id"]).strip()
        campus_id = str(payload["campus_id"]).strip()
        object_cas = str(payload["object_cas"]).strip()
        valid_from = str(payload["valid_from"]).strip()
        valid_until = str(payload["valid_until"]).strip()
        if not approval_id or not campus_id or not object_cas or not valid_from or not valid_until:
            raise ValueError("SpecialApproval requires approval_id, campus_id, object_cas, valid_from, valid_until")

        from lab_cas_query.cas_synonym_cluster.equivalence_merger import is_valid_cas_format
        from lab_cas_query.hazard_dict_release.lexicon_release_engine import (
            format_utc_timestamp,
            parse_utc_timestamp,
        )

        if not is_valid_cas_format(object_cas):
            raise ValueError(f"SpecialApproval object_cas fails CAS checksum verification: {object_cas}")
        start_dt = parse_utc_timestamp(valid_from)
        end_dt = parse_utc_timestamp(valid_until)
        if start_dt >= end_dt:
            raise ValueError("SpecialApproval window must be half-open [valid_from, valid_until) with start < end")
        norm_from = format_utc_timestamp(start_dt)
        norm_until = format_utc_timestamp(end_dt)
        stamped_at = now or utc_now_iso()

        cluster_digest = str(payload.get("cluster_digest") or "").strip()
        if not cluster_digest:
            try:
                release = self.releases.get_active_release()
                if release.compound_by_cas().get(object_cas) is not None:
                    cluster = next(
                        (c for c in self.clusters.build_clusters(release) if c.canonical_cas == object_cas),
                        None,
                    )
                    cluster_digest = compute_cluster_digest(release, object_cas, cluster)
            except LookupError:
                cluster_digest = ""

        approval = SpecialApproval(
            approval_id=approval_id,
            campus_id=campus_id,
            project_id=str(payload.get("project_id", "")).strip(),
            project_name=str(payload.get("project_name", "")).strip(),
            requester=str(payload.get("requester", "")).strip(),
            requester_name=str(payload.get("requester_name", "")).strip(),
            object_cas=object_cas,
            object_key=f"CAS:{object_cas}",
            cluster_digest=cluster_digest,
            controlled_category=str(payload.get("controlled_category", "")).strip(),
            approved_action=str(payload.get("approved_action", "PURCHASE_REQUISITION")).strip(),
            quantity_limit=(float(payload["quantity_limit"]) if payload.get("quantity_limit") not in (None, "") else None),
            quantity_unit=str(payload.get("quantity_unit", "")).strip(),
            valid_from=norm_from,
            valid_until=norm_until,
            approver=str(payload.get("approver", "")).strip(),
            approval_digest="",
            status=str(payload.get("status", APPROVAL_STATUS_APPROVED)).strip().upper(),
            scope_aliases=tuple(str(a).strip() for a in payload.get("scope_aliases", ()) if str(a).strip()),
            reason=str(payload.get("reason", "")).strip(),
            created_at=str(payload.get("created_at") or stamped_at),
            updated_at=stamped_at,
        )
        digest = compute_approval_digest(approval.to_scope_dict())
        approval = replace(approval, approval_digest=digest)
        self.store.upsert_approval(approval)
        return approval

    def load_special_approvals(self, json_path: str | Path, now: str | None = None) -> list[SpecialApproval]:
        """从 JSON 文件批量登记专批。"""
        return [self.register_special_approval(item, now=now) for item in approval_payloads_from_file(str(json_path))]

    def revoke_special_approval(self, approval_id: str, reason: str = "operator_revoke", now: str | None = None) -> SpecialApproval:
        approval = self.store.get_approval(approval_id)
        if approval is None:
            raise KeyError(f"SpecialApproval not found: {approval_id}")
        at = now or utc_now_iso()
        self.store.update_approval_status(approval_id, "REVOKED", reason, at)
        return replace(approval, status="REVOKED", reason=reason, updated_at=at)

    def list_approvals(self, campus_id: str | None = None, object_cas: str | None = None, status: str | None = None) -> list[SpecialApproval]:
        return self.store.list_approvals(campus_id=campus_id, object_cas=object_cas, status=status)

    # ------------------------------------------------------------------
    # 检索 -> 归约 -> 裁决 链路
    # ------------------------------------------------------------------

    def _run_compliance_chain(
        self,
        query: str,
        candidate_logits: Sequence[float] | None,
    ) -> tuple[Any, Any, Any, Any, tuple[Any, ...], ControlledObjectRef]:
        release = self.releases.get_active_release()
        parsed = self.parser.parse_query(query)
        resolution = self.clusters.resolve_parsed_query(parsed, release)
        purity = (
            self.purity_binder.bind_slots(parsed, candidate_logits=candidate_logits)
            if self.purity_binder is not None
            else None
        )
        decision = self.blocker.evaluate_query(
            resolution=resolution,
            release=release,
            purity_binding=purity,
            candidate_logits=candidate_logits,
        )
        cluster_list = tuple(self.clusters.build_clusters(release))
        object_ref = build_controlled_object_ref(
            raw_query=query,
            resolution=resolution,
            decision=decision,
            release=release,
            clusters=cluster_list,
            policy_digest=self.policy_digest,
        )
        return parsed, resolution, decision, release, cluster_list, object_ref

    # ------------------------------------------------------------------
    # 联防指令触发
    # ------------------------------------------------------------------

    def declare_joint_defense(
        self,
        *,
        campus_id: str,
        query: str,
        order_id: str | None = None,
        ticket_id: str | None = None,
        requester: str = "campus-trigger",
        candidate_logits: Sequence[float] | None = None,
        reason: str = "single_campus_new_precursor_interception",
        now: str | None = None,
    ) -> JointDefenseTriggerResult:
        """对一次院区新易制毒拦截建立（或复用既有）对象级跨院区联防指令。"""
        _, _, decision, release, cluster_list, object_ref = self._run_compliance_chain(query, candidate_logits)
        if not object_ref.resolved or object_ref.canonical_cas is None:
            return JointDefenseTriggerResult(
                directive=None,
                created=False,
                object_ref=object_ref,
                decision=decision.to_dict(),
                message="No verifiable controlled object; joint defense directive not declared",
            )
        if not decision.is_blocked or decision.verdict_action not in {"BLOCK_PRECURSOR", "BLOCK_BAN"}:
            return JointDefenseTriggerResult(
                directive=None,
                created=False,
                object_ref=object_ref,
                decision=decision.to_dict(),
                message=f"Decision {decision.verdict_action} is not a blocking precursor/ban interception",
            )

        existing = self.store.get_active_directive(object_ref.object_key or "")
        if existing is not None:
            return JointDefenseTriggerResult(
                directive=existing,
                created=False,
                object_ref=object_ref,
                decision=decision.to_dict(),
                message=f"Active joint defense directive already exists: {existing.directive_id}",
            )

        moment = coerce_utc(now)
        stamped = moment.strftime("%Y-%m-%dT%H:%M:%SZ")
        compound = release.compound_by_cas().get(object_ref.canonical_cas)
        covered_aliases = tuple(
            sorted(set(object_ref.cluster_members) | set(compound.aliases if compound else ()))
        )
        directive = JointDefenseDirective(
            directive_id=new_id("JDD"),
            object_key=object_ref.object_key or f"CAS:{object_ref.canonical_cas}",
            canonical_cas=object_ref.canonical_cas,
            canonical_name=object_ref.canonical_name,
            cluster_digest=object_ref.cluster_digest,
            origin_campus=campus_id,
            trigger_order_id=order_id,
            trigger_ticket_id=ticket_id,
            trigger_query=query,
            trigger_rule_id=object_ref.winning_rule_id or decision.conflict_report.winning_rule_id,
            control_action=decision.verdict_action,
            action_rank=object_ref.control_rank,
            boundary_scope="FEDERATION_ALL_CAMPUSES",
            covered_campuses=("*",),
            covered_aliases=covered_aliases,
            permit_exception_allowed=decision.verdict_action in {"BLOCK_PRECURSOR", "RESTRICT_LICENSE"},
            lexicon_version=release.version,
            lexicon_digest=release.digest,
            policy_digest=self.policy_digest,
            reason=reason,
            status=DIRECTIVE_STATUS_ACTIVE,
            created_at=stamped,
            updated_at=stamped,
        )
        try:
            self.store.save_directive(directive)
        except sqlite3.IntegrityError:
            concurrent = self.store.get_active_directive(directive.object_key)
            if concurrent is not None:
                return JointDefenseTriggerResult(
                    directive=concurrent,
                    created=False,
                    object_ref=object_ref,
                    decision=decision.to_dict(),
                    message=f"Concurrent directive wins: {concurrent.directive_id}",
                )
            raise
        return JointDefenseTriggerResult(
            directive=directive,
            created=True,
            object_ref=object_ref,
            decision=decision.to_dict(),
            message=f"Joint defense boundary established for {directive.object_key} from campus {campus_id}",
        )

    # ------------------------------------------------------------------
    # 单号幂等裁定（核心入口）
    # ------------------------------------------------------------------

    def adjudicate_order(
        self,
        order_id: str,
        campus_id: str,
        query: str,
        requester: str = "campus-client",
        project_id: str | None = None,
        quantity_value: float | None = None,
        quantity_unit: str = "",
        approval_id: str | None = None,
        candidate_logits: Sequence[float] | None = None,
        request_action: str = "PURCHASE_REQUISITION",
        now: str | None = None,
        auto_declare_defense: bool = True,
    ) -> ComplianceOrderResult:
        """按单号执行多院区合规裁定；同单号并发/重试严格复用同一工单与摘要。"""
        oid = str(order_id or "").strip()
        cid = str(campus_id or "").strip()
        q = str(query or "").strip()
        if not oid:
            raise ValueError("order_id is required for idempotent compliance adjudication")
        if not cid:
            raise ValueError("campus_id is required for multi-campus compliance adjudication")
        if not q:
            raise ValueError("query is required for compliance adjudication")

        existing_row = self.store.get_order_row(oid)
        if existing_row is not None:
            return self._replay_order(oid, count_replay=True)

        with self._locks_guard:
            lock = self._order_locks.setdefault(oid, threading.Lock())
        with lock:
            existing_row = self.store.get_order_row(oid)
            if existing_row is not None:
                return self._replay_order(oid, count_replay=True)

            result = self._evaluate_new_order(
                order_id=oid,
                campus_id=cid,
                query=q,
                requester=str(requester or "campus-client"),
                project_id=str(project_id) if project_id else None,
                quantity_value=quantity_value,
                quantity_unit=str(quantity_unit or ""),
                approval_id=str(approval_id) if approval_id else None,
                candidate_logits=candidate_logits,
                request_action=request_action,
                now=now,
                auto_declare_defense=auto_declare_defense,
            )
            try:
                self.store.insert_order_and_receipt(result, result.receipt)
            except sqlite3.IntegrityError:
                if self.store.get_order_row(oid) is not None:
                    return self._replay_order(oid, count_replay=True)
                raise
            return result

    def get_order(self, order_id: str) -> ComplianceOrderResult | None:
        """按单号查单：返回已落盘工单与当前回执状态，不增加重试计数。"""
        oid = str(order_id or "").strip()
        row = self.store.get_order_row(oid)
        if row is None:
            return None
        return self._replay_order(oid, count_replay=False)

    def _replay_order(self, order_id: str, *, count_replay: bool) -> ComplianceOrderResult:
        row = self.store.get_order_row(order_id)
        if row is None:  # pragma: no cover - 调用方已确认存在
            return None  # type: ignore[return-value]
        replay_count = self.store.increment_replay_count(order_id) if count_replay else int(row["replay_count"])
        import json

        data = json.loads(row["result_json"])
        result = ComplianceOrderResult.from_dict(data, replay_count=replay_count)
        current_receipt = self.store.get_receipt_by_order(order_id)
        if current_receipt is not None:
            result = replace(result, receipt=current_receipt)
        result = replace(result, idempotent_replay=True, work_order_created=False, replay_count=replay_count)
        return result

    def _evaluate_new_order(
        self,
        *,
        order_id: str,
        campus_id: str,
        query: str,
        requester: str,
        project_id: str | None,
        quantity_value: float | None,
        quantity_unit: str,
        approval_id: str | None,
        candidate_logits: Sequence[float] | None,
        request_action: str,
        now: str | None,
        auto_declare_defense: bool,
    ) -> ComplianceOrderResult:
        moment = coerce_utc(now)
        issued_at = moment.strftime("%Y-%m-%dT%H:%M:%SZ")

        _, _, decision, release, _, object_ref = self._run_compliance_chain(query, candidate_logits)
        cas = object_ref.canonical_cas

        directives = self.store.list_directives(object_cas=cas, status=DIRECTIVE_STATUS_ACTIVE) if cas else []
        approvals = self.store.list_approvals(object_cas=cas) if cas else []
        if approval_id is not None and not any(a.approval_id == approval_id for a in approvals):
            explicit = self.store.get_approval(approval_id)
            if explicit is not None:
                approvals = [*approvals, explicit]

        boundary = adjudicate_boundary(
            object_ref=object_ref,
            decision_action=decision.verdict_action,
            decision_blocked=decision.is_blocked,
            directives=directives,
            approvals=approvals,
            campus_id=campus_id,
            requester=requester,
            project_id=project_id,
            quantity_value=quantity_value,
            quantity_unit=quantity_unit,
            request_action=request_action,
            now=moment,
            allow_ban_permit_exception=self.allow_ban_permit_exception,
        )

        # 首个院区触发的新易制毒拦截：为可核实对象建立跨院区联防指令，
        # 然后以包含新指令的证据重裁一次，使边界裁定携带指令编号。
        if (
            auto_declare_defense
            and boundary.compliance_decision == COMPLIANCE_JOINT_BLOCKED
            and object_ref.resolved
            and cas is not None
            and self.store.get_active_directive(object_ref.object_key or "") is None
        ):
            trigger = self.declare_joint_defense(
                campus_id=campus_id,
                query=query,
                order_id=order_id,
                requester=requester,
                candidate_logits=candidate_logits,
                reason="first_campus_block_auto_joint_defense",
                now=issued_at,
            )
            if trigger.directive is not None:
                directives = [*directives, trigger.directive]
                boundary = adjudicate_boundary(
                    object_ref=object_ref,
                    decision_action=decision.verdict_action,
                    decision_blocked=decision.is_blocked,
                    directives=directives,
                    approvals=approvals,
                    campus_id=campus_id,
                    requester=requester,
                    project_id=project_id,
                    quantity_value=quantity_value,
                    quantity_unit=quantity_unit,
                    request_action=request_action,
                    now=moment,
                    allow_ban_permit_exception=self.allow_ban_permit_exception,
                )

        matched_approval = boundary.matched_approval
        expires_at = matched_approval.valid_until if matched_approval is not None else None
        receipt_kind = receipt_kind_for_decision(boundary.compliance_decision)
        receipt_id = new_id("RCP")
        work_order_id = new_id("WO")
        receipt = ComplianceReceipt(
            receipt_id=receipt_id,
            order_id=order_id,
            work_order_id=work_order_id,
            receipt_kind=receipt_kind,
            receipt_status=RECEIPT_STATUS_ISSUED,
            campus_id=campus_id,
            requester=requester,
            project_id=project_id or "",
            compliance_decision=boundary.compliance_decision,
            object_key=object_ref.object_key,
            canonical_cas=cas,
            lexicon_version=release.version,
            lexicon_digest=release.digest,
            cluster_digest=object_ref.cluster_digest,
            policy_digest=self.policy_digest,
            approval_id=boundary.matched_approval_id,
            directive_id=boundary.directive_id,
            reason_codes=boundary.reason_codes,
            issued_at=issued_at,
            expires_at=expires_at,
            receipt_signature="",
        )
        receipt = replace(receipt, receipt_signature=sign_receipt(receipt))

        rule_digest = canonical_sha256(
            {
                "winning_rule_id": object_ref.winning_rule_id,
                "rule_ids": sorted(object_ref.rule_ids),
                "action": object_ref.control_action,
            }
        )
        digest_summary = {
            "lexicon_version": release.version,
            "lexicon_digest": release.digest,
            "cluster_digest": object_ref.cluster_digest,
            "policy_digest": self.policy_digest,
            "rule_digest": rule_digest,
            "digest_algorithm": "sha256-canonical-json",
        }

        return ComplianceOrderResult(
            order_id=order_id,
            work_order_id=work_order_id,
            work_order_created=True,
            idempotent_replay=False,
            replay_count=0,
            created_at=issued_at,
            campus_id=campus_id,
            requester=requester,
            project_id=project_id or "",
            raw_query=query,
            quantity_value=quantity_value,
            quantity_unit=quantity_unit,
            allowed=boundary.allowed,
            intercepted=boundary.intercepted,
            compliance_decision=boundary.compliance_decision,
            object_ref=object_ref,
            decision=decision.to_dict(),
            boundary=boundary,
            receipt=receipt,
            digest_summary=digest_summary,
        )

    # ------------------------------------------------------------------
    # 回执核验与规则更新失效
    # ------------------------------------------------------------------

    def verify_receipt(
        self,
        receipt_id: str | None = None,
        receipt_payload: dict[str, Any] | ComplianceReceipt | None = None,
        now: str | None = None,
    ) -> ReceiptVerification:
        """核验回执签名、当前词典摘要、持久化状态与关联专批有效期。"""
        moment = coerce_utc(now)
        checked_at = moment.strftime("%Y-%m-%dT%H:%M:%SZ")

        if receipt_payload is not None:
            receipt = (
                receipt_payload
                if isinstance(receipt_payload, ComplianceReceipt)
                else ComplianceReceipt.from_dict(receipt_payload)
            )
        elif receipt_id is not None:
            receipt = self.store.get_receipt(receipt_id)
            if receipt is None:
                return ReceiptVerification(
                    valid=False,
                    receipt_id=receipt_id,
                    receipt_status="NOT_FOUND",
                    signature_valid=False,
                    digest_current=None,
                    issued_lexicon_digest=None,
                    current_lexicon_digest=None,
                    approval_still_valid=None,
                    reason_codes=("RECEIPT_NOT_FOUND",),
                    checked_at=checked_at,
                )
        else:
            raise ValueError("verify_receipt requires receipt_id or receipt_payload")

        codes: list[str] = []
        signature_valid = verify_receipt_signature(receipt)
        if not signature_valid:
            codes.append("RECEIPT_SIGNATURE_MISMATCH")

        current_digest: str | None = None
        current_version: str | None = None
        try:
            active = self.releases.get_active_release()
            current_digest = active.digest
            current_version = active.version
        except LookupError:
            codes.append("NO_ACTIVE_LEXICON")

        digest_current: bool | None
        if current_digest is None:
            digest_current = None
        else:
            digest_current = receipt.lexicon_digest == current_digest
            if not digest_current:
                codes.append("STALE_LEXICON_DIGEST_RULE_UPDATE")

        if receipt.receipt_status in {"INVALIDATED", "REVOKED", "EXPIRED"}:
            codes.append(f"RECEIPT_STATUS_{receipt.receipt_status}")

        receipt_expired = False
        if receipt.expires_at:
            try:
                receipt_expired = moment >= coerce_utc(receipt.expires_at)
                if receipt_expired:
                    codes.append("RECEIPT_EXPIRED")
            except Exception:  # noqa: BLE001
                codes.append("RECEIPT_EXPIRY_UNPARSEABLE")

        approval_still_valid: bool | None = None
        if receipt.approval_id:
            approval = self.store.get_approval(receipt.approval_id)
            if approval is None:
                approval_still_valid = False
                codes.append("SPECIAL_APPROVAL_NOT_FOUND")
            else:
                evidence = self._approval_current_evidence(approval, receipt, moment)
                approval_still_valid = evidence.matched
                if not evidence.matched:
                    codes.extend(evidence.mismatch_reasons)

        status_usable = receipt.receipt_status in {RECEIPT_STATUS_ISSUED, "VALID"}
        valid = (
            signature_valid
            and status_usable
            and digest_current is not False
            and not receipt_expired
            and approval_still_valid is not False
        )
        if not codes:
            codes.append("RECEIPT_VALID")

        return ReceiptVerification(
            valid=valid,
            receipt_id=receipt.receipt_id,
            receipt_status=receipt.receipt_status,
            signature_valid=signature_valid,
            digest_current=digest_current,
            issued_lexicon_digest=receipt.lexicon_digest,
            current_lexicon_digest=current_digest,
            approval_still_valid=approval_still_valid,
            reason_codes=tuple(dict.fromkeys(codes)),
            checked_at=checked_at,
        )

    def _approval_current_evidence(self, approval: SpecialApproval, receipt: ComplianceReceipt, moment: Any) -> Any:
        from .boundary_arbiter import evaluate_approval_scope

        return evaluate_approval_scope(
            approval,
            campus_id=receipt.campus_id,
            requester=receipt.requester,
            project_id=receipt.project_id or None,
            quantity_value=None,
            quantity_unit="",
            request_action="PURCHASE_REQUISITION",
            now=moment,
        )

    def invalidate_release_receipts_for_rule_update(
        self,
        new_lexicon_digest: str | None = None,
        new_lexicon_version: str | None = None,
        reason: str = "RULE_UPDATE_STALE_RELEASE_RECEIPT_INVALIDATED",
        now: str | None = None,
    ) -> ReceiptInvalidationReport:
        """规则/词典摘要更新后，批量失效旧摘要签发的放行回执。"""
        at = now or utc_now_iso()
        if new_lexicon_digest is None:
            try:
                active = self.releases.get_active_release()
                new_lexicon_digest = active.digest
                new_lexicon_version = new_lexicon_version or active.version
            except LookupError:
                new_lexicon_digest = None
        ids = self.store.invalidate_release_receipts(
            new_lexicon_digest=new_lexicon_digest,
            reason=reason,
            invalidated_at=at,
        )
        return ReceiptInvalidationReport(
            invalidated_count=len(ids),
            receipt_ids=tuple(ids),
            reason=reason,
            new_lexicon_version=new_lexicon_version,
            new_lexicon_digest=new_lexicon_digest,
            invalidated_at=at,
        )

    def handle_lexicon_switch(self, switch_receipt: VersionSwitchReceipt) -> ReceiptInvalidationReport:
        """M3 激活/切换/回切回调：以新激活摘要为界失效全部旧放行回执。"""
        return self.invalidate_release_receipts_for_rule_update(
            new_lexicon_digest=switch_receipt.active_digest,
            new_lexicon_version=switch_receipt.active_version,
            reason=f"LEXICON_SWITCH:{switch_receipt.active_version}:{switch_receipt.reason}",
        )

    # ------------------------------------------------------------------
    # 查询与总览
    # ------------------------------------------------------------------

    def list_orders(self, campus_id: str | None = None, limit: int = 200) -> list[ComplianceOrderResult]:
        return self.store.list_orders(campus_id=campus_id, limit=limit)

    def list_receipts(self, order_id: str | None = None, status: str | None = None, limit: int = 200) -> list[ComplianceReceipt]:
        return self.store.list_receipts(order_id=order_id, status=status, limit=limit)

    def list_directives(self, object_cas: str | None = None, campus_id: str | None = None, status: str | None = None) -> list[JointDefenseDirective]:
        return self.store.list_directives(object_cas=object_cas, campus_id=campus_id, status=status)

    def overview(self) -> dict[str, Any]:
        active_version = None
        active_digest = None
        try:
            active = self.releases.get_active_release()
            active_version = active.version
            active_digest = active.digest
        except LookupError:
            pass
        receipts = self.store.list_receipts(limit=100000)
        by_decision: dict[str, int] = {}
        by_status: dict[str, int] = {}
        for receipt in receipts:
            by_decision[receipt.compliance_decision] = by_decision.get(receipt.compliance_decision, 0) + 1
            by_status[receipt.receipt_status] = by_status.get(receipt.receipt_status, 0) + 1
        return {
            "service": "multi-campus-joint-defense",
            "active_lexicon_version": active_version,
            "active_lexicon_digest": active_digest,
            "policy_digest": self.policy_digest,
            "approval_count": len(self._all_approvals()),
            "directive_count": len(self.store.list_directives()),
            "order_count": self.store.count_orders(),
            "receipt_count": self.store.count_receipts(),
            "receipts_by_decision": by_decision,
            "receipts_by_status": by_status,
        }

    def _all_approvals(self) -> list[SpecialApproval]:
        return self.store.list_approvals()

    # 语义别名：“查单/合规检查”入口。
    check_order = adjudicate_order
    compliance_check = adjudicate_order
    submit_order = adjudicate_order


# 模块级命名别名，便于按不同命名约定直接导入。
CampusJointDefenseService = MultiCampusJointDefenseService
CampusComplianceService = MultiCampusJointDefenseService
MultiCampusComplianceService = MultiCampusJointDefenseService
