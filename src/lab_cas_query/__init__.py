"""化学试剂俗名查询纠错与危化品词典换版核心包。

模块谱系：

* M1 ``chem_span_parser`` / M2 ``cas_synonym_cluster`` / M3 ``hazard_dict_release``
* M4 ``purity_slot_binder`` / M5 ``restricted_term_blocker`` /
  M6 ``formula_query_builder`` / M7 ``chemical_rewrite_ledger``
* M8 ``multi_campus_joint_defense``：多院区共用服务的联防边界裁定、
  审批范围（合规专批）核验、签名回执与单号幂等工单。
"""

__version__ = "1.1.0"

from lab_cas_query.multi_campus_joint_defense import (  # noqa: E402
    ComplianceOrderResult,
    ComplianceReceipt,
    JointDefenseDirective,
    MultiCampusJointDefenseService,
    ReceiptVerification,
    SpecialApproval,
)

__all__ = [
    "__version__",
    "MultiCampusJointDefenseService",
    "ComplianceOrderResult",
    "ComplianceReceipt",
    "SpecialApproval",
    "JointDefenseDirective",
    "ReceiptVerification",
]
