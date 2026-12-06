"""M8 多院区共用服务：受控对象、审批范围、联防边界与合规回执数据契约。

本模块把“单院区触发新易制毒拦截”的联防传播与“外院已批课题合规专批”的
审批范围例外统一为可核实的裁定：

* 受控对象以校验位合法的标准 CAS 为锚，叠加顺序无关的同义簇摘要
  （含旧同义名），保证旧名/新名归约到同一受控对象；
* 审批范围（SpecialApproval）按 院区 / 课题 / 领用人 / 对象 / 时间窗 /
  数量上限 / 动作类型 多维核验；
* 联防边界（JointDefenseDirective）以受控对象为键、以触发院区为证据，
  默认覆盖联邦内全部院区，但审批范围命中时给出有界例外；
* 每次查单签发带签名的 ComplianceReceipt；规则摘要变更后旧放行回执
  被持久化标记为 INVALIDATED，验签+摘要对账即拒。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# ---- 网关级合规裁定动作 -------------------------------------------------

COMPLIANCE_ALLOW = "ALLOW"
"""普通检索对象无管控命中，直接放行。"""

COMPLIANCE_ALLOW_SPECIAL_APPROVAL = "ALLOW_SPECIAL_APPROVAL"
"""命中联防管控，但存在范围核验通过的院区合规专批，按审批边界放行并回执。"""

COMPLIANCE_LICENSE_REQUIRED = "LICENSE_REQUIRED"
"""命中 RESTRICT_LICENSE 备案类规则且无有效专批，转许可/备案核验。"""

COMPLIANCE_JOINT_BLOCKED = "JOINT_DEFENSE_BLOCKED"
"""受控对象处于联防边界且无匹配审批范围，跨院区拦截。"""

COMPLIANCE_OOD_REJECTED = "OOD_REJECTED"
"""查询无法归约到可核实受控对象，按 OOD 拒识拦截。"""

RELEASE_DECISIONS: frozenset[str] = frozenset(
    {COMPLIANCE_ALLOW, COMPLIANCE_ALLOW_SPECIAL_APPROVAL}
)
BLOCK_DECISIONS: frozenset[str] = frozenset(
    {COMPLIANCE_JOINT_BLOCKED, COMPLIANCE_OOD_REJECTED}
)

RECEIPT_KIND_RELEASE = "RELEASE"
RECEIPT_KIND_INTERCEPTION = "INTERCEPTION"
RECEIPT_KIND_HOLD = "HOLD"

RECEIPT_STATUS_ISSUED = "ISSUED"
RECEIPT_STATUS_VALID = "VALID"
RECEIPT_STATUS_INVALIDATED = "INVALIDATED"
RECEIPT_STATUS_REVOKED = "REVOKED"
RECEIPT_STATUS_EXPIRED = "EXPIRED"

APPROVAL_STATUS_APPROVED = "APPROVED"
APPROVAL_STATUS_REVOKED = "REVOKED"
APPROVAL_STATUS_EXPIRED = "EXPIRED"

DIRECTIVE_STATUS_ACTIVE = "ACTIVE"
DIRECTIVE_STATUS_SUPERSEDED = "SUPERSEDED"
DIRECTIVE_STATUS_REVOKED = "REVOKED"

BOUNDARY_FEDERATION_ALL = "FEDERATION_ALL_CAMPUSES"
BOUNDARY_CAMPUS_LIST = "CAMPUS_LIST"

# 可覆盖“禁搜拦截”的管控动作（剧毒严禁 BLOCK_BAN 不允许专批例外）。
PERMIT_EXCEPTION_ACTIONS: frozenset[str] = frozenset(
    {"BLOCK_PRECURSOR", "RESTRICT_LICENSE"}
)

REQUISITION_ACTIONS: frozenset[str] = frozenset(
    {"ALL", "PURCHASE", "PURCHASE_REQUISITION", "REQUISITION", "REAGENT_REQUISITION"}
)


@dataclass(frozen=True)
class ControlledObjectRef:
    """经 M1/M2/M3/M5 归约后、可跨院区核实的受控对象身份与同义簇指纹。"""

    object_key: str | None
    canonical_cas: str | None
    canonical_name: str | None
    matched_query: str
    matched_alias: str | None
    match_method: str
    cluster_members: tuple[str, ...]
    cluster_digest: str
    lexicon_version: str
    lexicon_digest: str
    policy_digest: str
    rule_ids: tuple[str, ...]
    winning_rule_id: str | None
    control_action: str
    control_rank: int
    hazard_class: str
    resolved: bool
    cas_checksum_valid: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "object_key": self.object_key,
            "canonical_cas": self.canonical_cas,
            "canonical_name": self.canonical_name,
            "matched_query": self.matched_query,
            "matched_alias": self.matched_alias,
            "match_method": self.match_method,
            "cluster_members": list(self.cluster_members),
            "cluster_digest": self.cluster_digest,
            "lexicon_version": self.lexicon_version,
            "lexicon_digest": self.lexicon_digest,
            "policy_digest": self.policy_digest,
            "rule_ids": list(self.rule_ids),
            "winning_rule_id": self.winning_rule_id,
            "control_action": self.control_action,
            "control_rank": self.control_rank,
            "hazard_class": self.hazard_class,
            "resolved": self.resolved,
            "cas_checksum_valid": self.cas_checksum_valid,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ControlledObjectRef":
        return cls(
            object_key=data.get("object_key"),
            canonical_cas=data.get("canonical_cas"),
            canonical_name=data.get("canonical_name"),
            matched_query=str(data.get("matched_query", "")),
            matched_alias=data.get("matched_alias"),
            match_method=str(data.get("match_method", "")),
            cluster_members=tuple(data.get("cluster_members", ())),
            cluster_digest=str(data.get("cluster_digest", "")),
            lexicon_version=str(data.get("lexicon_version", "")),
            lexicon_digest=str(data.get("lexicon_digest", "")),
            policy_digest=str(data.get("policy_digest", "")),
            rule_ids=tuple(data.get("rule_ids", ())),
            winning_rule_id=data.get("winning_rule_id"),
            control_action=str(data.get("control_action", "ALLOW")),
            control_rank=int(data.get("control_rank", 0)),
            hazard_class=str(data.get("hazard_class", "")),
            resolved=bool(data.get("resolved", False)),
            cas_checksum_valid=bool(data.get("cas_checksum_valid", False)),
        )


@dataclass(frozen=True)
class SpecialApproval:
    """外院已批课题的合规专批：审批范围的全部维度均为可核实字段。"""

    approval_id: str
    campus_id: str
    project_id: str
    project_name: str
    requester: str
    requester_name: str
    object_cas: str
    object_key: str
    cluster_digest: str
    controlled_category: str
    approved_action: str
    quantity_limit: float | None
    quantity_unit: str
    valid_from: str
    valid_until: str
    approver: str
    approval_digest: str
    status: str = APPROVAL_STATUS_APPROVED
    scope_aliases: tuple[str, ...] = field(default_factory=tuple)
    reason: str = ""
    created_at: str = ""
    updated_at: str = ""

    def to_scope_dict(self) -> dict[str, Any]:
        """参与审批摘要签名的稳定范围字段。"""
        return {
            "approval_id": self.approval_id,
            "campus_id": self.campus_id,
            "project_id": self.project_id,
            "project_name": self.project_name,
            "requester": self.requester,
            "requester_name": self.requester_name,
            "object_cas": self.object_cas,
            "object_key": self.object_key,
            "cluster_digest": self.cluster_digest,
            "controlled_category": self.controlled_category,
            "approved_action": self.approved_action.upper(),
            "quantity_limit": self.quantity_limit,
            "quantity_unit": self.quantity_unit,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "approver": self.approver,
            "scope_aliases": sorted(set(self.scope_aliases)),
        }

    def to_dict(self) -> dict[str, Any]:
        data = self.to_scope_dict()
        data.update(
            {
                "approval_digest": self.approval_digest,
                "status": self.status,
                "reason": self.reason,
                "created_at": self.created_at,
                "updated_at": self.updated_at,
            }
        )
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SpecialApproval":
        return cls(
            approval_id=str(data["approval_id"]),
            campus_id=str(data["campus_id"]),
            project_id=str(data.get("project_id", "")),
            project_name=str(data.get("project_name", "")),
            requester=str(data.get("requester", "")),
            requester_name=str(data.get("requester_name", "")),
            object_cas=str(data["object_cas"]).strip(),
            object_key=str(data.get("object_key") or f"CAS:{str(data['object_cas']).strip()}"),
            cluster_digest=str(data.get("cluster_digest", "")),
            controlled_category=str(data.get("controlled_category", "")),
            approved_action=str(data.get("approved_action", "PURCHASE_REQUISITION")),
            quantity_limit=(_as_optional_float(data.get("quantity_limit"))),
            quantity_unit=str(data.get("quantity_unit", "")),
            valid_from=str(data["valid_from"]),
            valid_until=str(data["valid_until"]),
            approver=str(data.get("approver", "")),
            approval_digest=str(data.get("approval_digest", "")),
            status=str(data.get("status", APPROVAL_STATUS_APPROVED)),
            scope_aliases=tuple(data.get("scope_aliases", ()) or ()),
            reason=str(data.get("reason", "")),
            created_at=str(data.get("created_at", "")),
            updated_at=str(data.get("updated_at", "")),
        )


@dataclass(frozen=True)
class ApprovalScopeCheck:
    """审批范围单维度核验证据。"""

    dimension: str
    passed: bool
    expected: Any
    actual: Any
    reason_code: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "dimension": self.dimension,
            "passed": self.passed,
            "expected": self.expected,
            "actual": self.actual,
            "reason_code": self.reason_code,
        }


@dataclass(frozen=True)
class ApprovalMatchEvidence:
    """单个专批与当前领料请求的多维范围核验明细。"""

    approval_id: str
    matched: bool
    checks: tuple[ApprovalScopeCheck, ...]
    mismatch_reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "approval_id": self.approval_id,
            "matched": self.matched,
            "checks": [c.to_dict() for c in self.checks],
            "mismatch_reasons": list(self.mismatch_reasons),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ApprovalMatchEvidence":
        return cls(
            approval_id=str(data["approval_id"]),
            matched=bool(data["matched"]),
            checks=tuple(
                ApprovalScopeCheck(
                    dimension=str(c["dimension"]),
                    passed=bool(c["passed"]),
                    expected=c.get("expected"),
                    actual=c.get("actual"),
                    reason_code=str(c.get("reason_code", "")),
                )
                for c in data.get("checks", ())
            ),
            mismatch_reasons=tuple(data.get("mismatch_reasons", ())),
        )


@dataclass(frozen=True)
class JointDefenseDirective:
    """单院区触发新易制毒拦截后建立的跨院区联防边界指令。"""

    directive_id: str
    object_key: str
    canonical_cas: str
    canonical_name: str | None
    cluster_digest: str
    origin_campus: str
    trigger_order_id: str | None
    trigger_ticket_id: str | None
    trigger_query: str
    trigger_rule_id: str
    control_action: str
    action_rank: int
    boundary_scope: str
    covered_campuses: tuple[str, ...]
    covered_aliases: tuple[str, ...]
    permit_exception_allowed: bool
    lexicon_version: str
    lexicon_digest: str
    policy_digest: str
    reason: str
    status: str = DIRECTIVE_STATUS_ACTIVE
    created_at: str = ""
    updated_at: str = ""

    def covers_campus(self, campus_id: str) -> bool:
        return "*" in self.covered_campuses or campus_id in self.covered_campuses

    def to_dict(self) -> dict[str, Any]:
        return {
            "directive_id": self.directive_id,
            "object_key": self.object_key,
            "canonical_cas": self.canonical_cas,
            "canonical_name": self.canonical_name,
            "cluster_digest": self.cluster_digest,
            "origin_campus": self.origin_campus,
            "trigger_order_id": self.trigger_order_id,
            "trigger_ticket_id": self.trigger_ticket_id,
            "trigger_query": self.trigger_query,
            "trigger_rule_id": self.trigger_rule_id,
            "control_action": self.control_action,
            "action_rank": self.action_rank,
            "boundary_scope": self.boundary_scope,
            "covered_campuses": list(self.covered_campuses),
            "covered_aliases": list(self.covered_aliases),
            "permit_exception_allowed": self.permit_exception_allowed,
            "lexicon_version": self.lexicon_version,
            "lexicon_digest": self.lexicon_digest,
            "policy_digest": self.policy_digest,
            "reason": self.reason,
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "JointDefenseDirective":
        return cls(
            directive_id=str(data["directive_id"]),
            object_key=str(data["object_key"]),
            canonical_cas=str(data["canonical_cas"]),
            canonical_name=data.get("canonical_name"),
            cluster_digest=str(data.get("cluster_digest", "")),
            origin_campus=str(data.get("origin_campus", "")),
            trigger_order_id=data.get("trigger_order_id"),
            trigger_ticket_id=data.get("trigger_ticket_id"),
            trigger_query=str(data.get("trigger_query", "")),
            trigger_rule_id=str(data.get("trigger_rule_id", "")),
            control_action=str(data.get("control_action", "")),
            action_rank=int(data.get("action_rank", 0)),
            boundary_scope=str(data.get("boundary_scope", BOUNDARY_FEDERATION_ALL)),
            covered_campuses=tuple(data.get("covered_campuses", ("*",))),
            covered_aliases=tuple(data.get("covered_aliases", ())),
            permit_exception_allowed=bool(data.get("permit_exception_allowed", True)),
            lexicon_version=str(data.get("lexicon_version", "")),
            lexicon_digest=str(data.get("lexicon_digest", "")),
            policy_digest=str(data.get("policy_digest", "")),
            reason=str(data.get("reason", "")),
            status=str(data.get("status", DIRECTIVE_STATUS_ACTIVE)),
            created_at=str(data.get("created_at", "")),
            updated_at=str(data.get("updated_at", "")),
        )


@dataclass(frozen=True)
class BoundaryVerdict:
    """联防边界按受控对象与审批范围裁定的结果与全部证据。"""

    compliance_decision: str
    allowed: bool
    intercepted: bool
    boundary_applied: bool
    boundary_kind: str
    directive_id: str | None
    boundary_scope: str | None
    covered_campuses: tuple[str, ...]
    origin_campus: str | None
    object_key: str | None
    matched_approval_id: str | None
    matched_approval: SpecialApproval | None
    approval_evidence: ApprovalMatchEvidence | None
    evaluated_approval_ids: tuple[str, ...]
    reason_codes: tuple[str, ...]
    resolution_basis: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "compliance_decision": self.compliance_decision,
            "allowed": self.allowed,
            "intercepted": self.intercepted,
            "boundary_applied": self.boundary_applied,
            "boundary_kind": self.boundary_kind,
            "directive_id": self.directive_id,
            "boundary_scope": self.boundary_scope,
            "covered_campuses": list(self.covered_campuses),
            "origin_campus": self.origin_campus,
            "object_key": self.object_key,
            "matched_approval_id": self.matched_approval_id,
            "matched_approval": self.matched_approval.to_dict() if self.matched_approval else None,
            "approval_evidence": self.approval_evidence.to_dict() if self.approval_evidence else None,
            "evaluated_approval_ids": list(self.evaluated_approval_ids),
            "reason_codes": list(self.reason_codes),
            "resolution_basis": self.resolution_basis,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BoundaryVerdict":
        matched = data.get("matched_approval")
        evidence = data.get("approval_evidence")
        return cls(
            compliance_decision=str(data["compliance_decision"]),
            allowed=bool(data["allowed"]),
            intercepted=bool(data["intercepted"]),
            boundary_applied=bool(data.get("boundary_applied", False)),
            boundary_kind=str(data.get("boundary_kind", "NONE")),
            directive_id=data.get("directive_id"),
            boundary_scope=data.get("boundary_scope"),
            covered_campuses=tuple(data.get("covered_campuses", ())),
            origin_campus=data.get("origin_campus"),
            object_key=data.get("object_key"),
            matched_approval_id=data.get("matched_approval_id"),
            matched_approval=SpecialApproval.from_dict(matched) if matched else None,
            approval_evidence=ApprovalMatchEvidence.from_dict(evidence) if evidence else None,
            evaluated_approval_ids=tuple(data.get("evaluated_approval_ids", ())),
            reason_codes=tuple(data.get("reason_codes", ())),
            resolution_basis=str(data.get("resolution_basis", "")),
        )


@dataclass(frozen=True)
class ComplianceReceipt:
    """单次院区查单/领料裁定签发的合规回执，绑定词典与对象摘要并带防篡改签名。"""

    receipt_id: str
    order_id: str
    work_order_id: str
    receipt_kind: str
    receipt_status: str
    campus_id: str
    requester: str
    project_id: str
    compliance_decision: str
    object_key: str | None
    canonical_cas: str | None
    lexicon_version: str
    lexicon_digest: str
    cluster_digest: str
    policy_digest: str
    approval_id: str | None
    directive_id: str | None
    reason_codes: tuple[str, ...]
    issued_at: str
    expires_at: str | None
    receipt_signature: str
    invalidation_reason: str = ""
    invalidated_at: str | None = None

    def signature_payload(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "order_id": self.order_id,
            "work_order_id": self.work_order_id,
            "receipt_kind": self.receipt_kind,
            "campus_id": self.campus_id,
            "requester": self.requester,
            "project_id": self.project_id,
            "compliance_decision": self.compliance_decision,
            "object_key": self.object_key,
            "canonical_cas": self.canonical_cas,
            "lexicon_version": self.lexicon_version,
            "lexicon_digest": self.lexicon_digest,
            "cluster_digest": self.cluster_digest,
            "policy_digest": self.policy_digest,
            "approval_id": self.approval_id,
            "directive_id": self.directive_id,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }

    def to_dict(self) -> dict[str, Any]:
        data = self.signature_payload()
        data.update(
            {
                "receipt_status": self.receipt_status,
                "reason_codes": list(self.reason_codes),
                "receipt_signature": self.receipt_signature,
                "invalidation_reason": self.invalidation_reason,
                "invalidated_at": self.invalidated_at,
            }
        )
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ComplianceReceipt":
        return cls(
            receipt_id=str(data["receipt_id"]),
            order_id=str(data["order_id"]),
            work_order_id=str(data.get("work_order_id") or data["order_id"]),
            receipt_kind=str(data.get("receipt_kind", RECEIPT_KIND_RELEASE)),
            receipt_status=str(data.get("receipt_status", RECEIPT_STATUS_ISSUED)),
            campus_id=str(data.get("campus_id", "")),
            requester=str(data.get("requester", "")),
            project_id=str(data.get("project_id", "")),
            compliance_decision=str(data.get("compliance_decision", COMPLIANCE_ALLOW)),
            object_key=data.get("object_key"),
            canonical_cas=data.get("canonical_cas"),
            lexicon_version=str(data.get("lexicon_version", "")),
            lexicon_digest=str(data.get("lexicon_digest", "")),
            cluster_digest=str(data.get("cluster_digest", "")),
            policy_digest=str(data.get("policy_digest", "")),
            approval_id=data.get("approval_id"),
            directive_id=data.get("directive_id"),
            reason_codes=tuple(data.get("reason_codes", ())),
            issued_at=str(data.get("issued_at", "")),
            expires_at=data.get("expires_at"),
            receipt_signature=str(data.get("receipt_signature", "")),
            invalidation_reason=str(data.get("invalidation_reason", "")),
            invalidated_at=data.get("invalidated_at"),
        )


@dataclass(frozen=True)
class ComplianceOrderResult:
    """一个单号对应的唯一合规工单裁定结果（并发/重试均返回同一工单与回执）。"""

    order_id: str
    work_order_id: str
    work_order_created: bool
    idempotent_replay: bool
    replay_count: int
    created_at: str
    campus_id: str
    requester: str
    project_id: str
    raw_query: str
    quantity_value: float | None
    quantity_unit: str
    allowed: bool
    intercepted: bool
    compliance_decision: str
    object_ref: ControlledObjectRef | None
    decision: dict[str, Any] | None
    boundary: BoundaryVerdict
    receipt: ComplianceReceipt
    digest_summary: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "order_id": self.order_id,
            "work_order_id": self.work_order_id,
            "work_order_created": self.work_order_created,
            "idempotent_replay": self.idempotent_replay,
            "replay_count": self.replay_count,
            "created_at": self.created_at,
            "campus_id": self.campus_id,
            "requester": self.requester,
            "project_id": self.project_id,
            "raw_query": self.raw_query,
            "quantity_value": self.quantity_value,
            "quantity_unit": self.quantity_unit,
            "allowed": self.allowed,
            "intercepted": self.intercepted,
            "is_blocked": self.intercepted,
            "compliance_decision": self.compliance_decision,
            "controlled_object": self.object_ref.to_dict() if self.object_ref else None,
            "block_decision": self.decision,
            "boundary": self.boundary.to_dict(),
            "receipt": self.receipt.to_dict(),
            "digest_summary": dict(self.digest_summary),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, replay_count: int = 0) -> "ComplianceOrderResult":
        obj = data.get("controlled_object")
        boundary = data.get("boundary") or {}
        receipt = data.get("receipt") or {}
        return cls(
            order_id=str(data["order_id"]),
            work_order_id=str(data.get("work_order_id") or data["order_id"]),
            work_order_created=bool(data.get("work_order_created", False)),
            idempotent_replay=True,
            replay_count=int(replay_count),
            created_at=str(data.get("created_at", "")),
            campus_id=str(data.get("campus_id", "")),
            requester=str(data.get("requester", "")),
            project_id=str(data.get("project_id", "")),
            raw_query=str(data.get("raw_query", "")),
            quantity_value=_as_optional_float(data.get("quantity_value")),
            quantity_unit=str(data.get("quantity_unit", "")),
            allowed=bool(data.get("allowed", False)),
            intercepted=bool(data.get("intercepted", False)),
            compliance_decision=str(data.get("compliance_decision", COMPLIANCE_ALLOW)),
            object_ref=ControlledObjectRef.from_dict(obj) if obj else None,
            decision=data.get("block_decision"),
            boundary=BoundaryVerdict.from_dict(boundary),
            receipt=ComplianceReceipt.from_dict(receipt),
            digest_summary={k: str(v) for k, v in (data.get("digest_summary") or {}).items()},
        )


@dataclass(frozen=True)
class ReceiptVerification:
    """对缓存/出示回执的当前有效性核验结果（签名、摘要、状态、审批窗口）。"""

    valid: bool
    receipt_id: str | None
    receipt_status: str
    signature_valid: bool
    digest_current: bool | None
    issued_lexicon_digest: str | None
    current_lexicon_digest: str | None
    approval_still_valid: bool | None
    reason_codes: tuple[str, ...]
    checked_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "receipt_id": self.receipt_id,
            "receipt_status": self.receipt_status,
            "signature_valid": self.signature_valid,
            "digest_current": self.digest_current,
            "issued_lexicon_digest": self.issued_lexicon_digest,
            "current_lexicon_digest": self.current_lexicon_digest,
            "approval_still_valid": self.approval_still_valid,
            "reason_codes": list(self.reason_codes),
            "checked_at": self.checked_at,
        }


@dataclass(frozen=True)
class ReceiptInvalidationReport:
    """规则更新后批量失效旧放行回执的执行报告。"""

    invalidated_count: int
    receipt_ids: tuple[str, ...]
    reason: str
    new_lexicon_version: str | None
    new_lexicon_digest: str | None
    invalidated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "invalidated_count": self.invalidated_count,
            "receipt_ids": list(self.receipt_ids),
            "reason": self.reason,
            "new_lexicon_version": self.new_lexicon_version,
            "new_lexicon_digest": self.new_lexicon_digest,
            "invalidated_at": self.invalidated_at,
        }


@dataclass(frozen=True)
class JointDefenseTriggerResult:
    """单院区触发联防的执行结果：指令（或已存在指令）+ 当时裁决与对象身份。"""

    directive: JointDefenseDirective | None
    created: bool
    object_ref: ControlledObjectRef | None
    decision: dict[str, Any] | None
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "directive": self.directive.to_dict() if self.directive else None,
            "created": self.created,
            "controlled_object": self.object_ref.to_dict() if self.object_ref else None,
            "block_decision": self.decision,
            "message": self.message,
        }


def _as_optional_float(value: Any) -> float | None:
    if value is None or value == "":
        return None
    return float(value)
