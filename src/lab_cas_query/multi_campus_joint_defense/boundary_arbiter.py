"""多院区联防边界纯函数裁定引擎。

裁定原则（对应需求“按可核实的受控对象与审批范围裁定联防边界”）：

1. 受控对象以校验位合法的标准 CAS 为锚，同义簇摘要覆盖词典内全部
   别名（含旧同义名）；不同院区用旧名/新名查询都会归约到同一
   ``object_key = CAS:<cas>``。
2. 联防边界以对象为键跨院区生效；是否存在“合规专批例外”由
   SpecialApproval 的院区/课题/领用人/对象/时间窗/数量/动作范围
   多维核验决定，任一硬维度不匹配即不得放行。
3. ``BLOCK_BAN``（剧毒严禁）不接受专批例外；``BLOCK_PRECURSOR`` 与
   ``RESTRICT_LICENSE`` 在审批范围核验通过时给出有界放行。
4. 回执签名覆盖单号、院区、对象、词典/簇/策略摘要与裁定结论，
   规则摘要变化即可被验签对账识别为陈旧回执。
"""

from __future__ import annotations

import hmac
import uuid
from datetime import datetime
from typing import Any, Mapping, Sequence

from lab_cas_query.cas_synonym_cluster.contracts import CasResolutionResult, SynonymCluster
from lab_cas_query.cas_synonym_cluster.equivalence_merger import is_valid_cas_format
from lab_cas_query.core.reagent_vault_db import canonical_sha256
from lab_cas_query.hazard_dict_release.contracts import LexiconRelease
from lab_cas_query.hazard_dict_release.lexicon_release_engine import (
    format_utc_timestamp,
    parse_utc_timestamp,
    utc_now_iso,
)
from lab_cas_query.restricted_term_blocker.contracts import BlockDecision

from .contracts import (
    APPROVAL_STATUS_APPROVED,
    APPROVAL_STATUS_REVOKED,
    BOUNDARY_FEDERATION_ALL,
    COMPLIANCE_ALLOW,
    COMPLIANCE_ALLOW_SPECIAL_APPROVAL,
    COMPLIANCE_JOINT_BLOCKED,
    COMPLIANCE_LICENSE_REQUIRED,
    COMPLIANCE_OOD_REJECTED,
    DIRECTIVE_STATUS_ACTIVE,
    PERMIT_EXCEPTION_ACTIONS,
    RECEIPT_KIND_HOLD,
    RECEIPT_KIND_INTERCEPTION,
    RECEIPT_KIND_RELEASE,
    REQUISITION_ACTIONS,
    ApprovalMatchEvidence,
    ApprovalScopeCheck,
    BoundaryVerdict,
    ComplianceReceipt,
    ControlledObjectRef,
    JointDefenseDirective,
    SpecialApproval,
)

# 数量单位 -> 基准单位（质量 g / 体积 mL）换算系数。
_QUANTITY_BASE_FACTORS: Mapping[str, tuple[str, float]] = {
    "mg": ("g", 0.001),
    "g": ("g", 1.0),
    "gram": ("g", 1.0),
    "克": ("g", 1.0),
    "kg": ("g", 1000.0),
    "千克": ("g", 1000.0),
    "ml": ("mL", 1.0),
    "ml.": ("mL", 1.0),
    "mL": ("mL", 1.0),
    "毫升": ("mL", 1.0),
    "l": ("mL", 1000.0),
    "L": ("mL", 1000.0),
    "升": ("mL", 1000.0),
}


def coerce_utc(value: str | datetime | None) -> datetime:
    """把注入时间或当前 UTC 时刻归一化为带时区 datetime，便于确定性测试。"""
    if value is None:
        return parse_utc_timestamp(utc_now_iso())
    if isinstance(value, datetime):
        dt = value
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=parse_utc_timestamp("1970-01-01T00:00:00Z").tzinfo)
        return dt.astimezone(parse_utc_timestamp(utc_now_iso()).tzinfo)
    return parse_utc_timestamp(str(value))


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12].upper()}"


def compute_approval_digest(scope: Mapping[str, Any]) -> str:
    """对审批范围快照计算确定性防篡改摘要。"""
    return canonical_sha256(dict(scope))


def compute_cluster_digest(
    release: LexiconRelease,
    canonical_cas: str,
    cluster: SynonymCluster | None = None,
) -> str:
    """计算受控对象同义簇指纹：CAS 锚 + 规范名/化学式 + 全部别名（含旧名）。"""
    entry = release.compound_by_cas().get(canonical_cas)
    if entry is None:
        members: tuple[str, ...] = tuple(sorted(cluster.members) if cluster else (canonical_cas,))
        identity: dict[str, Any] = {
            "cas": canonical_cas,
            "lexicon_version": release.version,
            "lexicon_digest": release.digest,
            "cluster_members": sorted(set(members)),
        }
        return canonical_sha256(identity)
    cluster_members = tuple(cluster.members) if cluster is not None else ()
    identity = {
        "cas": entry.cas,
        "canonical_name": entry.canonical_name,
        "iupac_name": entry.iupac_name,
        "formula": entry.formula,
        "aliases": sorted(set(entry.aliases)),
        "cluster_members": sorted(set(cluster_members) | set(entry.aliases) | {entry.canonical_name}),
        "lexicon_version": release.version,
        "lexicon_digest": release.digest,
    }
    return canonical_sha256(identity)


def build_controlled_object_ref(
    *,
    raw_query: str,
    resolution: CasResolutionResult,
    decision: BlockDecision,
    release: LexiconRelease,
    clusters: Sequence[SynonymCluster],
    policy_digest: str,
) -> ControlledObjectRef:
    """把 M2/M5 结果装配为跨院区可核实的受控对象身份。"""
    cas = resolution.canonical_cas
    matched_candidate = resolution.candidates[0] if resolution.candidates else None
    cluster = None
    if cas is not None:
        cluster = next((c for c in clusters if c.canonical_cas == cas), None)

    if not resolution.resolved or cas is None:
        return ControlledObjectRef(
            object_key=None,
            canonical_cas=None,
            canonical_name=resolution.canonical_name,
            matched_query=raw_query,
            matched_alias=matched_candidate.matched_alias if matched_candidate else None,
            match_method=resolution.match_method,
            cluster_members=(),
            cluster_digest=canonical_sha256({"unresolved_query": raw_query.strip()}),
            lexicon_version=release.version,
            lexicon_digest=release.digest,
            policy_digest=policy_digest,
            rule_ids=(),
            winning_rule_id=decision.conflict_report.winning_rule_id
            if decision.conflict_report.matched_rule_count > 0
            else None,
            control_action=decision.verdict_action,
            control_rank=decision.conflict_report.winning_rank,
            hazard_class=decision.hazard_class,
            resolved=False,
            cas_checksum_valid=False,
        )

    rule_ids = tuple(
        {
            decision.conflict_report.winning_rule_id,
            *(item.rule_id for item in decision.conflict_report.overridden_rules),
        }
        - {None}
    )
    return ControlledObjectRef(
        object_key=f"CAS:{cas}",
        canonical_cas=cas,
        canonical_name=decision.canonical_name or resolution.canonical_name,
        matched_query=raw_query,
        matched_alias=matched_candidate.matched_alias if matched_candidate else None,
        match_method=resolution.match_method,
        cluster_members=tuple(sorted(set(cluster.members) if cluster is not None else ())),
        cluster_digest=compute_cluster_digest(release, cas, cluster),
        lexicon_version=release.version,
        lexicon_digest=release.digest,
        policy_digest=policy_digest,
        rule_ids=rule_ids,
        winning_rule_id=decision.conflict_report.winning_rule_id,
        control_action=decision.verdict_action,
        control_rank=decision.conflict_report.winning_rank,
        hazard_class=decision.hazard_class,
        resolved=True,
        cas_checksum_valid=is_valid_cas_format(cas),
    )


def _normalize_quantity(value: float | None, unit: str) -> tuple[float, str] | None:
    if value is None:
        return None
    key = (unit or "").strip()
    if key in _QUANTITY_BASE_FACTORS:
        base_unit, factor = _QUANTITY_BASE_FACTORS[key]
        return float(value) * factor, base_unit
    lowered = key.lower()
    if lowered in _QUANTITY_BASE_FACTORS:
        base_unit, factor = _QUANTITY_BASE_FACTORS[lowered]
        return float(value) * factor, base_unit
    return float(value), key


def evaluate_approval_scope(
    approval: SpecialApproval,
    *,
    campus_id: str,
    requester: str,
    project_id: str | None,
    quantity_value: float | None,
    quantity_unit: str,
    request_action: str,
    now: datetime,
) -> ApprovalMatchEvidence:
    """对单个专批执行审批范围多维核验，返回逐项证据与不匹配原因。"""
    checks: list[ApprovalScopeCheck] = []
    reasons: list[str] = []

    # 1) 受控对象：CAS 校验位锚定；簇摘要演进（换版补同义词）不改变对象身份。
    cas_ok = is_valid_cas_format(approval.object_cas) and approval.object_cas == approval.object_cas.strip()
    checks.append(
        ApprovalScopeCheck(
            dimension="CONTROLLED_OBJECT_CAS",
            passed=bool(cas_ok),
            expected="valid_checksum_cas",
            actual=approval.object_cas,
            reason_code="" if cas_ok else "INVALID_APPROVAL_OBJECT_CAS",
        )
    )
    if not cas_ok:
        reasons.append("INVALID_APPROVAL_OBJECT_CAS")

    # 2) 院区审批范围：专批仅对其登记院区（或显式 "*" 联邦通用）生效。
    campus_ok = approval.campus_id == "*" or approval.campus_id == campus_id
    checks.append(
        ApprovalScopeCheck(
            dimension="CAMPUS_SCOPE",
            passed=campus_ok,
            expected=approval.campus_id,
            actual=campus_id,
            reason_code="" if campus_ok else "APPROVAL_CAMPUS_SCOPE_MISMATCH",
        )
    )
    if not campus_ok:
        reasons.append("APPROVAL_CAMPUS_SCOPE_MISMATCH")

    # 3) 课题范围：请求携带课题号时必须与专批课题一致。
    if project_id:
        project_ok = approval.project_id == project_id
        checks.append(
            ApprovalScopeCheck(
                dimension="PROJECT_SCOPE",
                passed=project_ok,
                expected=approval.project_id,
                actual=project_id,
                reason_code="" if project_ok else "APPROVAL_PROJECT_SCOPE_MISMATCH",
            )
        )
        if not project_ok:
            reasons.append("APPROVAL_PROJECT_SCOPE_MISMATCH")
    else:
        checks.append(
            ApprovalScopeCheck(
                dimension="PROJECT_SCOPE",
                passed=True,
                expected=approval.project_id,
                actual=None,
                reason_code="PROJECT_NOT_PROVIDED_SKIP",
            )
        )

    # 4) 领用人范围。
    if requester:
        requester_ok = approval.requester == "*" or approval.requester == requester
        checks.append(
            ApprovalScopeCheck(
                dimension="REQUESTER_SCOPE",
                passed=requester_ok,
                expected=approval.requester,
                actual=requester,
                reason_code="" if requester_ok else "APPROVAL_REQUESTER_SCOPE_MISMATCH",
            )
        )
        if not requester_ok:
            reasons.append("APPROVAL_REQUESTER_SCOPE_MISMATCH")

    # 5) 审批状态。
    status_ok = approval.status == APPROVAL_STATUS_APPROVED
    checks.append(
        ApprovalScopeCheck(
            dimension="APPROVAL_STATUS",
            passed=status_ok,
            expected=APPROVAL_STATUS_APPROVED,
            actual=approval.status,
            reason_code="" if status_ok else f"APPROVAL_STATUS_{approval.status}",
        )
    )
    if not status_ok:
        reasons.append(f"APPROVAL_STATUS_{approval.status}")

    # 6) 半开生效时间窗 [valid_from, valid_until)。
    try:
        start_dt = parse_utc_timestamp(approval.valid_from)
        end_dt = parse_utc_timestamp(approval.valid_until)
        window_ok = start_dt <= now < end_dt
        window_detail = {"from": format_utc_timestamp(start_dt), "until": format_utc_timestamp(end_dt)}
    except Exception:  # noqa: BLE001 - 审批时间非法按不匹配处置
        window_ok = False
        window_detail = {"from": approval.valid_from, "until": approval.valid_until}
    checks.append(
        ApprovalScopeCheck(
            dimension="TIME_WINDOW",
            passed=window_ok,
            expected=window_detail,
            actual=format_utc_timestamp(now),
            reason_code="" if window_ok else "APPROVAL_WINDOW_NOT_ACTIVE",
        )
    )
    if not window_ok:
        reasons.append("APPROVAL_WINDOW_NOT_ACTIVE")

    # 7) 数量上限（同基准单位换算后比较；不可比单位给告警但不伪造拦截）。
    if quantity_value is not None and approval.quantity_limit is not None:
        req_q = _normalize_quantity(quantity_value, quantity_unit)
        cap_q = _normalize_quantity(approval.quantity_limit, approval.quantity_unit)
        if req_q is not None and cap_q is not None and req_q[1] == cap_q[1]:
            qty_ok = req_q[0] <= cap_q[0] + 1e-9
            checks.append(
                ApprovalScopeCheck(
                    dimension="QUANTITY_CAP",
                    passed=qty_ok,
                    expected=f"<={cap_q[0]:g}{cap_q[1]}",
                    actual=f"{req_q[0]:g}{req_q[1]}",
                    reason_code="" if qty_ok else "QUANTITY_EXCEEDS_APPROVED_LIMIT",
                )
            )
            if not qty_ok:
                reasons.append("QUANTITY_EXCEEDS_APPROVED_LIMIT")
        else:
            checks.append(
                ApprovalScopeCheck(
                    dimension="QUANTITY_CAP",
                    passed=True,
                    expected=approval.quantity_limit,
                    actual=quantity_value,
                    reason_code="QUANTITY_UNIT_NOT_COMPARABLE_SKIP",
                )
            )
    else:
        checks.append(
            ApprovalScopeCheck(
                dimension="QUANTITY_CAP",
                passed=True,
                expected=approval.quantity_limit,
                actual=quantity_value,
                reason_code="QUANTITY_NOT_PROVIDED_SKIP"
                if quantity_value is None
                else "APPROVAL_NO_QUANTITY_CAP",
            )
        )

    # 8) 动作类型范围。
    action_ok = approval.approved_action.upper() in REQUISITION_ACTIONS or (
        request_action.upper() in REQUISITION_ACTIONS
        and approval.approved_action.upper() == request_action.upper()
    )
    checks.append(
        ApprovalScopeCheck(
            dimension="APPROVED_ACTION_SCOPE",
            passed=action_ok,
            expected=approval.approved_action,
            actual=request_action,
            reason_code="" if action_ok else "APPROVAL_ACTION_NOT_COVERED",
        )
    )
    if not action_ok:
        reasons.append("APPROVAL_ACTION_NOT_COVERED")

    return ApprovalMatchEvidence(
        approval_id=approval.approval_id,
        matched=not reasons,
        checks=tuple(checks),
        mismatch_reasons=tuple(dict.fromkeys(reasons)),
    )


def _approval_specificity(approval: SpecialApproval, campus_id: str, requester: str, project_id: str | None) -> tuple[int, int, int, str]:
    """多个有效专批同时命中时的确定性选择键：越具体越优先，最后按 approval_id。"""
    return (
        1 if approval.campus_id == campus_id else 0,
        1 if approval.requester in {requester, "*"} and approval.requester != "*" else 0,
        1 if project_id and approval.project_id == project_id else 0,
        approval.approval_id,
    )


def adjudicate_boundary(
    *,
    object_ref: ControlledObjectRef | None,
    decision_action: str,
    decision_blocked: bool,
    directives: Sequence[JointDefenseDirective],
    approvals: Sequence[SpecialApproval],
    campus_id: str,
    requester: str,
    project_id: str | None = None,
    quantity_value: float | None = None,
    quantity_unit: str = "",
    request_action: str = "PURCHASE_REQUISITION",
    now: str | datetime | None = None,
    allow_ban_permit_exception: bool = False,
) -> BoundaryVerdict:
    """纯函数：综合 M5 动作、联防指令与审批范围裁定最终联防边界。"""
    moment = coerce_utc(now)
    object_key = object_ref.object_key if object_ref is not None else None

    # 0) 不可核实对象（OOD / 未归约）：任何专批都不能为不可核实对象背书。
    if object_ref is None or not object_ref.resolved or decision_action == "OOD_REJECTED":
        return BoundaryVerdict(
            compliance_decision=COMPLIANCE_OOD_REJECTED,
            allowed=False,
            intercepted=True,
            boundary_applied=False,
            boundary_kind="UNVERIFIABLE_OBJECT",
            directive_id=None,
            boundary_scope=None,
            covered_campuses=(),
            origin_campus=None,
            object_key=object_key,
            matched_approval_id=None,
            matched_approval=None,
            approval_evidence=None,
            evaluated_approval_ids=tuple(a.approval_id for a in approvals),
            reason_codes=("UNVERIFIABLE_CONTROLLED_OBJECT",),
            resolution_basis="OOD_OR_UNRESOLVED_NO_VERIFIABLE_OBJECT",
        )

    active_directive = next(
        (
            d
            for d in sorted(directives, key=lambda d: d.created_at, reverse=True)
            if d.status == DIRECTIVE_STATUS_ACTIVE and d.object_key == object_key
        ),
        None,
    )
    directive_covers_campus = bool(active_directive and active_directive.covers_campus(campus_id))
    lexicon_blocking = decision_blocked and decision_action in {"BLOCK_BAN", "BLOCK_PRECURSOR"}
    lexicon_license = decision_action == "RESTRICT_LICENSE"
    boundary_applied = lexicon_blocking or directive_covers_campus
    boundary_kind = (
        "JOINT_DEFENSE_DIRECTIVE"
        if directive_covers_campus
        else ("ACTIVE_LEXICON_RULE" if lexicon_blocking else "NONE")
    )

    # 候选专批仅针对同一可核实 CAS 对象。
    candidates = [a for a in approvals if a.object_cas == object_ref.canonical_cas]
    evidences = [
        evaluate_approval_scope(
            a,
            campus_id=campus_id,
            requester=requester,
            project_id=project_id,
            quantity_value=quantity_value,
            quantity_unit=quantity_unit,
            request_action=request_action,
            now=moment,
        )
        for a in candidates
    ]
    matched_pairs = [
        (a, ev)
        for a, ev in zip(candidates, evidences)
        if ev.matched
    ]
    matched_approval: SpecialApproval | None = None
    matched_evidence: ApprovalMatchEvidence | None = None
    if matched_pairs:
        matched_approval, matched_evidence = max(
            matched_pairs,
            key=lambda pair: _approval_specificity(pair[0], campus_id, requester, project_id),
        )

    base_reasons: list[str] = []
    if active_directive is not None and directive_covers_campus:
        base_reasons.append(f"JOINT_DEFENSE_DIRECTIVE:{active_directive.directive_id}")
    if lexicon_blocking:
        base_reasons.append(f"LEXICON_BLOCK_RULE:{object_ref.winning_rule_id or decision_action}")
    if lexicon_license:
        base_reasons.append(f"LEXICON_LICENSE_RULE:{object_ref.winning_rule_id or decision_action}")

    # 1) 审批范围命中 -> 有界专批例外（剧毒严禁默认不可例外）。
    if matched_approval is not None:
        ban_without_exception = decision_action == "BLOCK_BAN" and not allow_ban_permit_exception
        exception_action_allowed = decision_action in PERMIT_EXCEPTION_ACTIONS or (
            decision_action == "BLOCK_BAN" and allow_ban_permit_exception
        )
        if not ban_without_exception and exception_action_allowed and (
            boundary_applied or lexicon_license
        ):
            return BoundaryVerdict(
                compliance_decision=COMPLIANCE_ALLOW_SPECIAL_APPROVAL,
                allowed=True,
                intercepted=False,
                boundary_applied=boundary_applied,
                boundary_kind=boundary_kind,
                directive_id=active_directive.directive_id if active_directive else None,
                boundary_scope=active_directive.boundary_scope if active_directive else None,
                covered_campuses=active_directive.covered_campuses if active_directive else (),
                origin_campus=active_directive.origin_campus if active_directive else None,
                object_key=object_key,
                matched_approval_id=matched_approval.approval_id,
                matched_approval=matched_approval,
                approval_evidence=matched_evidence,
                evaluated_approval_ids=tuple(a.approval_id for a in candidates),
                reason_codes=tuple(
                    [
                        "SPECIAL_APPROVAL_SCOPE_MATCHED",
                        f"APPROVAL:{matched_approval.approval_id}",
                        *base_reasons,
                    ]
                ),
                resolution_basis=(
                    "APPROVAL_SCOPED_BOUNDARY_EXCEPTION("
                    f"approval_id={matched_approval.approval_id},campus={campus_id})"
                ),
            )
        if ban_without_exception:
            return BoundaryVerdict(
                compliance_decision=COMPLIANCE_JOINT_BLOCKED,
                allowed=False,
                intercepted=True,
                boundary_applied=True,
                boundary_kind=boundary_kind,
                directive_id=active_directive.directive_id if active_directive else None,
                boundary_scope=active_directive.boundary_scope if active_directive else None,
                covered_campuses=active_directive.covered_campuses if active_directive else (),
                origin_campus=active_directive.origin_campus if active_directive else None,
                object_key=object_key,
                matched_approval_id=matched_approval.approval_id,
                matched_approval=matched_approval,
                approval_evidence=matched_evidence,
                evaluated_approval_ids=tuple(a.approval_id for a in candidates),
                reason_codes=tuple(["ABSOLUTE_BAN_NO_SCOPE_EXCEPTION", *base_reasons]),
                resolution_basis="BLOCK_BAN_CATALOG_ABSOLUTE_ENFORCEMENT",
            )

    # 2) 无匹配专批：按管控层级拦截或转许可。汇总全部候选专批的失配维度证据。
    mismatch_codes: list[str] = []
    for ev in evidences:
        if not ev.matched:
            mismatch_codes.append(f"APPROVAL_EVALUATED:{ev.approval_id}")
            mismatch_codes.extend(ev.mismatch_reasons)
    failed_evidence = next((ev for ev in evidences if not ev.matched), None)
    mismatch_codes = tuple(dict.fromkeys(mismatch_codes))

    if lexicon_blocking or directive_covers_campus:
        codes = [*base_reasons, "NO_MATCHING_APPROVAL_SCOPE"]
        codes.extend(mismatch_codes)
        return BoundaryVerdict(
            compliance_decision=COMPLIANCE_JOINT_BLOCKED,
            allowed=False,
            intercepted=True,
            boundary_applied=boundary_applied,
            boundary_kind=boundary_kind,
            directive_id=active_directive.directive_id if active_directive else None,
            boundary_scope=active_directive.boundary_scope if active_directive else BOUNDARY_FEDERATION_ALL,
            covered_campuses=active_directive.covered_campuses
            if active_directive
            else ("*",),
            origin_campus=active_directive.origin_campus if active_directive else campus_id,
            object_key=object_key,
            matched_approval_id=None,
            matched_approval=None,
            approval_evidence=failed_evidence,
            evaluated_approval_ids=tuple(a.approval_id for a in candidates),
            reason_codes=tuple(dict.fromkeys(codes)),
            resolution_basis=(
                "OBJECT_CONTROLLED_JOINT_BOUNDARY_NO_APPROVAL_SCOPE"
                if directive_covers_campus
                else "ACTIVE_LEXICON_BLOCK_WITHOUT_APPROVAL"
            ),
        )

    if lexicon_license:
        codes = [*base_reasons, "LICENSE_OR_APPROVAL_REQUIRED"]
        codes.extend(mismatch_codes)
        return BoundaryVerdict(
            compliance_decision=COMPLIANCE_LICENSE_REQUIRED,
            allowed=False,
            intercepted=False,
            boundary_applied=False,
            boundary_kind="ACTIVE_LEXICON_RULE",
            directive_id=None,
            boundary_scope=None,
            covered_campuses=(),
            origin_campus=None,
            object_key=object_key,
            matched_approval_id=None,
            matched_approval=None,
            approval_evidence=failed_evidence,
            evaluated_approval_ids=tuple(a.approval_id for a in candidates),
            reason_codes=tuple(dict.fromkeys(codes)),
            resolution_basis="RESTRICT_LICENSE_WITHOUT_VERIFIED_APPROVAL",
        )

    # 3) 无管控命中：普通放行。
    return BoundaryVerdict(
        compliance_decision=COMPLIANCE_ALLOW,
        allowed=True,
        intercepted=False,
        boundary_applied=False,
        boundary_kind="NONE",
        directive_id=None,
        boundary_scope=None,
        covered_campuses=(),
        origin_campus=None,
        object_key=object_key,
        matched_approval_id=None,
        matched_approval=None,
        approval_evidence=None,
        evaluated_approval_ids=tuple(a.approval_id for a in candidates),
        reason_codes=("NO_CONTROL_RULE_MATCHED",),
        resolution_basis="ACTIVE_LEXICON_ALLOW",
    )


def receipt_kind_for_decision(compliance_decision: str) -> str:
    if compliance_decision in {COMPLIANCE_ALLOW, COMPLIANCE_ALLOW_SPECIAL_APPROVAL}:
        return RECEIPT_KIND_RELEASE
    if compliance_decision == COMPLIANCE_LICENSE_REQUIRED:
        return RECEIPT_KIND_HOLD
    return RECEIPT_KIND_INTERCEPTION


# 命名别名。
adjudicate_campus_boundary = adjudicate_boundary


def sign_receipt(receipt: ComplianceReceipt) -> str:
    """对回执签名负载计算确定性 SHA-256 签名。"""
    return canonical_sha256(receipt.signature_payload())


def verify_receipt_signature(receipt: ComplianceReceipt) -> bool:
    """常量时间比较回执签名，识别篡改。"""
    expected = sign_receipt(
        ComplianceReceipt(
            receipt_id=receipt.receipt_id,
            order_id=receipt.order_id,
            work_order_id=receipt.work_order_id,
            receipt_kind=receipt.receipt_kind,
            receipt_status=receipt.receipt_status,
            campus_id=receipt.campus_id,
            requester=receipt.requester,
            project_id=receipt.project_id,
            compliance_decision=receipt.compliance_decision,
            object_key=receipt.object_key,
            canonical_cas=receipt.canonical_cas,
            lexicon_version=receipt.lexicon_version,
            lexicon_digest=receipt.lexicon_digest,
            cluster_digest=receipt.cluster_digest,
            policy_digest=receipt.policy_digest,
            approval_id=receipt.approval_id,
            directive_id=receipt.directive_id,
            reason_codes=receipt.reason_codes,
            issued_at=receipt.issued_at,
            expires_at=receipt.expires_at,
            receipt_signature="",
        )
    )
    return hmac.compare_digest(expected, receipt.receipt_signature or "")
