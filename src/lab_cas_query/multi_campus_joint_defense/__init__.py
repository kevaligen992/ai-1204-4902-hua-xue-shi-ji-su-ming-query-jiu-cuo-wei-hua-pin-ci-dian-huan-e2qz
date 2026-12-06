"""M8 多院区共用服务：可核实受控对象 + 审批范围裁定的联防边界、合规回执与幂等工单。

公开入口：

* :class:`MultiCampusJointDefenseService` —— 多院区联防合规门面；
* :class:`ComplianceOrderResult` / :class:`ComplianceReceipt` —— 单号工单与签名回执契约；
* :class:`SpecialApproval` —— 外院已批课题合规专批（审批范围）；
* :class:`JointDefenseDirective` —— 单院区触发的跨院区联防边界指令；
* :func:`adjudicate_boundary` —— 纯函数联防边界裁定。
"""

from .boundary_arbiter import (
    adjudicate_boundary,
    adjudicate_campus_boundary,
    build_controlled_object_ref,
    compute_approval_digest,
    compute_cluster_digest,
    evaluate_approval_scope,
    sign_receipt,
    verify_receipt_signature,
)
from .compliance_store import CampusComplianceStore
from .contracts import (
    APPROVAL_STATUS_APPROVED,
    APPROVAL_STATUS_REVOKED,
    BOUNDARY_CAMPUS_LIST,
    BOUNDARY_FEDERATION_ALL,
    COMPLIANCE_ALLOW,
    COMPLIANCE_ALLOW_SPECIAL_APPROVAL,
    COMPLIANCE_JOINT_BLOCKED,
    COMPLIANCE_LICENSE_REQUIRED,
    COMPLIANCE_OOD_REJECTED,
    DIRECTIVE_STATUS_ACTIVE,
    RECEIPT_KIND_HOLD,
    RECEIPT_KIND_INTERCEPTION,
    RECEIPT_KIND_RELEASE,
    RECEIPT_STATUS_INVALIDATED,
    RECEIPT_STATUS_ISSUED,
    ApprovalMatchEvidence,
    ApprovalScopeCheck,
    BoundaryVerdict,
    ComplianceOrderResult,
    ComplianceReceipt,
    ControlledObjectRef,
    JointDefenseDirective,
    JointDefenseTriggerResult,
    ReceiptInvalidationReport,
    ReceiptVerification,
    SpecialApproval,
)
from .service import MultiCampusJointDefenseService

# 语义别名：部分调用方可能以“院区合规网关/服务”命名。
CampusJointDefenseService = MultiCampusJointDefenseService
CampusComplianceService = MultiCampusJointDefenseService
MultiCampusComplianceService = MultiCampusJointDefenseService

__all__ = [
    "MultiCampusJointDefenseService",
    "CampusJointDefenseService",
    "CampusComplianceService",
    "MultiCampusComplianceService",
    "CampusComplianceStore",
    "adjudicate_boundary",
    "adjudicate_campus_boundary",
    "build_controlled_object_ref",
    "compute_approval_digest",
    "compute_cluster_digest",
    "evaluate_approval_scope",
    "sign_receipt",
    "verify_receipt_signature",
    "SpecialApproval",
    "JointDefenseDirective",
    "ControlledObjectRef",
    "BoundaryVerdict",
    "ApprovalMatchEvidence",
    "ApprovalScopeCheck",
    "ComplianceReceipt",
    "ComplianceOrderResult",
    "ReceiptVerification",
    "ReceiptInvalidationReport",
    "JointDefenseTriggerResult",
    "COMPLIANCE_ALLOW",
    "COMPLIANCE_ALLOW_SPECIAL_APPROVAL",
    "COMPLIANCE_LICENSE_REQUIRED",
    "COMPLIANCE_JOINT_BLOCKED",
    "COMPLIANCE_OOD_REJECTED",
    "RECEIPT_KIND_RELEASE",
    "RECEIPT_KIND_INTERCEPTION",
    "RECEIPT_KIND_HOLD",
    "RECEIPT_STATUS_ISSUED",
    "RECEIPT_STATUS_INVALIDATED",
    "APPROVAL_STATUS_APPROVED",
    "APPROVAL_STATUS_REVOKED",
    "DIRECTIVE_STATUS_ACTIVE",
    "BOUNDARY_FEDERATION_ALL",
    "BOUNDARY_CAMPUS_LIST",
]
