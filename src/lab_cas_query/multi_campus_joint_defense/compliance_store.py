"""M8 多院区联防合规：专批、联防指令、合规工单与签名回执的 SQLite WAL 仓储。

幂等语义：
* ``campus_compliance_orders.order_id`` 为主键，同一单号的并发查单/重试
  只能命中同一行工单与同一行回执（``campus_compliance_receipts.order_id``
  上有唯一索引），从存储层杜绝重复建工单；
* 首次裁定快照 ``result_json`` 固化当时的词典/簇摘要，重试原样回放，
  不随规则更新重新计算摘要；
* 规则更新通过 ``invalidate_release_receipts`` 批量把旧放行回执置为
  INVALIDATED，回执行保留以便审计与验签对账。
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Sequence

from lab_cas_query.core.reagent_vault_db import ReagentVaultDB

from .contracts import (
    APPROVAL_STATUS_APPROVED,
    DIRECTIVE_STATUS_ACTIVE,
    RECEIPT_STATUS_ISSUED,
    ComplianceOrderResult,
    ComplianceReceipt,
    JointDefenseDirective,
    SpecialApproval,
)

CAMPUS_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS campus_special_approvals (
    approval_id TEXT PRIMARY KEY,
    campus_id TEXT NOT NULL,
    project_id TEXT NOT NULL DEFAULT '',
    project_name TEXT NOT NULL DEFAULT '',
    requester TEXT NOT NULL DEFAULT '',
    requester_name TEXT NOT NULL DEFAULT '',
    object_cas TEXT NOT NULL,
    object_key TEXT NOT NULL,
    cluster_digest TEXT NOT NULL DEFAULT '',
    controlled_category TEXT NOT NULL DEFAULT '',
    approved_action TEXT NOT NULL DEFAULT 'PURCHASE_REQUISITION',
    quantity_limit REAL,
    quantity_unit TEXT NOT NULL DEFAULT '',
    valid_from TEXT NOT NULL,
    valid_until TEXT NOT NULL,
    approver TEXT NOT NULL DEFAULT '',
    approval_digest TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'APPROVED',
    scope_aliases_json TEXT NOT NULL DEFAULT '[]',
    reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_campus_approval_object
    ON campus_special_approvals(object_cas, status);
CREATE INDEX IF NOT EXISTS idx_campus_approval_campus
    ON campus_special_approvals(campus_id, status);

CREATE TABLE IF NOT EXISTS joint_defense_directives (
    directive_id TEXT PRIMARY KEY,
    object_key TEXT NOT NULL,
    canonical_cas TEXT NOT NULL,
    canonical_name TEXT,
    cluster_digest TEXT NOT NULL DEFAULT '',
    origin_campus TEXT NOT NULL,
    trigger_order_id TEXT,
    trigger_ticket_id TEXT,
    trigger_query TEXT NOT NULL DEFAULT '',
    trigger_rule_id TEXT NOT NULL DEFAULT '',
    control_action TEXT NOT NULL,
    action_rank INTEGER NOT NULL DEFAULT 0,
    boundary_scope TEXT NOT NULL,
    covered_campuses_json TEXT NOT NULL DEFAULT '["*"]',
    covered_aliases_json TEXT NOT NULL DEFAULT '[]',
    permit_exception_allowed INTEGER NOT NULL DEFAULT 1,
    lexicon_version TEXT NOT NULL,
    lexicon_digest TEXT NOT NULL,
    policy_digest TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_jdd_object_status
    ON joint_defense_directives(object_key, status);
CREATE UNIQUE INDEX IF NOT EXISTS idx_jdd_active_object_unique
    ON joint_defense_directives(object_key) WHERE status = 'ACTIVE';
CREATE INDEX IF NOT EXISTS idx_jdd_origin_campus
    ON joint_defense_directives(origin_campus);

CREATE TABLE IF NOT EXISTS campus_compliance_orders (
    order_id TEXT PRIMARY KEY,
    work_order_id TEXT NOT NULL UNIQUE,
    campus_id TEXT NOT NULL,
    requester TEXT NOT NULL DEFAULT '',
    project_id TEXT NOT NULL DEFAULT '',
    raw_query TEXT NOT NULL,
    quantity_value REAL,
    quantity_unit TEXT NOT NULL DEFAULT '',
    pinned_lexicon_version TEXT NOT NULL,
    pinned_lexicon_digest TEXT NOT NULL,
    pinned_cluster_digest TEXT NOT NULL DEFAULT '',
    compliance_decision TEXT NOT NULL,
    allowed INTEGER NOT NULL,
    intercepted INTEGER NOT NULL,
    approval_id TEXT,
    directive_id TEXT,
    receipt_id TEXT NOT NULL,
    replay_count INTEGER NOT NULL DEFAULT 0,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_campus_order_campus
    ON campus_compliance_orders(campus_id, created_at);
CREATE INDEX IF NOT EXISTS idx_campus_order_digest
    ON campus_compliance_orders(pinned_lexicon_digest);

CREATE TABLE IF NOT EXISTS campus_compliance_receipts (
    receipt_id TEXT PRIMARY KEY,
    order_id TEXT NOT NULL UNIQUE,
    work_order_id TEXT NOT NULL,
    receipt_kind TEXT NOT NULL,
    receipt_status TEXT NOT NULL DEFAULT 'ISSUED',
    campus_id TEXT NOT NULL,
    requester TEXT NOT NULL DEFAULT '',
    project_id TEXT NOT NULL DEFAULT '',
    compliance_decision TEXT NOT NULL,
    object_key TEXT,
    canonical_cas TEXT,
    lexicon_version TEXT NOT NULL,
    lexicon_digest TEXT NOT NULL,
    cluster_digest TEXT NOT NULL DEFAULT '',
    policy_digest TEXT NOT NULL DEFAULT '',
    approval_id TEXT,
    directive_id TEXT,
    reason_codes_json TEXT NOT NULL DEFAULT '[]',
    receipt_signature TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT,
    invalidation_reason TEXT NOT NULL DEFAULT '',
    invalidated_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_campus_receipt_status
    ON campus_compliance_receipts(receipt_status);
CREATE INDEX IF NOT EXISTS idx_campus_receipt_digest
    ON campus_compliance_receipts(lexicon_digest);
CREATE INDEX IF NOT EXISTS idx_campus_receipt_approval
    ON campus_compliance_receipts(approval_id);
"""


class CampusComplianceStore:
    """M8 专批/联防指令/合规工单/回执的 SQLite WAL 仓储。"""

    def __init__(self, db: ReagentVaultDB) -> None:
        self.db = db
        with self.db.transaction() as conn:
            conn.executescript(CAMPUS_SCHEMA_SQL)

    # ---- 特殊审批 -------------------------------------------------------

    def upsert_approval(self, approval: SpecialApproval) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO campus_special_approvals (
                    approval_id, campus_id, project_id, project_name, requester,
                    requester_name, object_cas, object_key, cluster_digest,
                    controlled_category, approved_action, quantity_limit,
                    quantity_unit, valid_from, valid_until, approver,
                    approval_digest, status, scope_aliases_json, reason,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(approval_id) DO UPDATE SET
                    campus_id=excluded.campus_id,
                    project_id=excluded.project_id,
                    project_name=excluded.project_name,
                    requester=excluded.requester,
                    requester_name=excluded.requester_name,
                    object_cas=excluded.object_cas,
                    object_key=excluded.object_key,
                    cluster_digest=excluded.cluster_digest,
                    controlled_category=excluded.controlled_category,
                    approved_action=excluded.approved_action,
                    quantity_limit=excluded.quantity_limit,
                    quantity_unit=excluded.quantity_unit,
                    valid_from=excluded.valid_from,
                    valid_until=excluded.valid_until,
                    approver=excluded.approver,
                    approval_digest=excluded.approval_digest,
                    status=excluded.status,
                    scope_aliases_json=excluded.scope_aliases_json,
                    reason=excluded.reason,
                    updated_at=excluded.updated_at
                """,
                (
                    approval.approval_id,
                    approval.campus_id,
                    approval.project_id,
                    approval.project_name,
                    approval.requester,
                    approval.requester_name,
                    approval.object_cas,
                    approval.object_key,
                    approval.cluster_digest,
                    approval.controlled_category,
                    approval.approved_action,
                    approval.quantity_limit,
                    approval.quantity_unit,
                    approval.valid_from,
                    approval.valid_until,
                    approval.approver,
                    approval.approval_digest,
                    approval.status,
                    json.dumps(list(approval.scope_aliases), ensure_ascii=False, sort_keys=True),
                    approval.reason,
                    approval.created_at,
                    approval.updated_at,
                ),
            )

    def get_approval(self, approval_id: str) -> SpecialApproval | None:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM campus_special_approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            return self._row_to_approval(row) if row is not None else None

    def list_approvals(
        self,
        campus_id: str | None = None,
        object_cas: str | None = None,
        status: str | None = None,
    ) -> list[SpecialApproval]:
        sql = "SELECT * FROM campus_special_approvals WHERE 1=1"
        params: list[Any] = []
        if campus_id:
            sql += " AND campus_id = ?"
            params.append(campus_id)
        if object_cas:
            sql += " AND object_cas = ?"
            params.append(object_cas)
        if status:
            sql += " AND status = ?"
            params.append(status)
        sql += " ORDER BY created_at ASC, approval_id ASC"
        with self.db.connection() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_approval(row) for row in rows]

    def update_approval_status(self, approval_id: str, status: str, reason: str, updated_at: str) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE campus_special_approvals SET status = ?, reason = ?, updated_at = ? "
                "WHERE approval_id = ?",
                (status, reason, updated_at, approval_id),
            )

    @staticmethod
    def _row_to_approval(row: sqlite3.Row) -> SpecialApproval:
        return SpecialApproval(
            approval_id=str(row["approval_id"]),
            campus_id=str(row["campus_id"]),
            project_id=str(row["project_id"]),
            project_name=str(row["project_name"]),
            requester=str(row["requester"]),
            requester_name=str(row["requester_name"]),
            object_cas=str(row["object_cas"]),
            object_key=str(row["object_key"]),
            cluster_digest=str(row["cluster_digest"]),
            controlled_category=str(row["controlled_category"]),
            approved_action=str(row["approved_action"]),
            quantity_limit=(float(row["quantity_limit"]) if row["quantity_limit"] is not None else None),
            quantity_unit=str(row["quantity_unit"]),
            valid_from=str(row["valid_from"]),
            valid_until=str(row["valid_until"]),
            approver=str(row["approver"]),
            approval_digest=str(row["approval_digest"]),
            status=str(row["status"]),
            scope_aliases=tuple(json.loads(row["scope_aliases_json"] or "[]")),
            reason=str(row["reason"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    # ---- 联防指令 -------------------------------------------------------

    def save_directive(self, directive: JointDefenseDirective) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO joint_defense_directives (
                    directive_id, object_key, canonical_cas, canonical_name, cluster_digest,
                    origin_campus, trigger_order_id, trigger_ticket_id, trigger_query,
                    trigger_rule_id, control_action, action_rank, boundary_scope,
                    covered_campuses_json, covered_aliases_json, permit_exception_allowed,
                    lexicon_version, lexicon_digest, policy_digest, reason, status,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    directive.directive_id,
                    directive.object_key,
                    directive.canonical_cas,
                    directive.canonical_name,
                    directive.cluster_digest,
                    directive.origin_campus,
                    directive.trigger_order_id,
                    directive.trigger_ticket_id,
                    directive.trigger_query,
                    directive.trigger_rule_id,
                    directive.control_action,
                    directive.action_rank,
                    directive.boundary_scope,
                    json.dumps(list(directive.covered_campuses), ensure_ascii=False, sort_keys=True),
                    json.dumps(list(directive.covered_aliases), ensure_ascii=False, sort_keys=True),
                    1 if directive.permit_exception_allowed else 0,
                    directive.lexicon_version,
                    directive.lexicon_digest,
                    directive.policy_digest,
                    directive.reason,
                    directive.status,
                    directive.created_at,
                    directive.updated_at,
                ),
            )

    def get_active_directive(self, object_key: str) -> JointDefenseDirective | None:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM joint_defense_directives "
                "WHERE object_key = ? AND status = ? ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (object_key, DIRECTIVE_STATUS_ACTIVE),
            ).fetchone()
            return self._row_to_directive(row) if row is not None else None

    def list_directives(
        self,
        object_cas: str | None = None,
        campus_id: str | None = None,
        status: str | None = None,
    ) -> list[JointDefenseDirective]:
        sql = "SELECT * FROM joint_defense_directives WHERE 1=1"
        params: list[Any] = []
        if object_cas:
            sql += " AND canonical_cas = ?"
            params.append(object_cas)
        if campus_id:
            sql += " AND (origin_campus = ? OR covered_campuses_json LIKE ?)"
            params.extend([campus_id, f'%"{campus_id}"%'])
        if status:
            sql += " AND status = ?"
            params.append(status)
        sql += " ORDER BY created_at ASC, directive_id ASC"
        with self.db.connection() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_directive(row) for row in rows]

    @staticmethod
    def _row_to_directive(row: sqlite3.Row) -> JointDefenseDirective:
        return JointDefenseDirective(
            directive_id=str(row["directive_id"]),
            object_key=str(row["object_key"]),
            canonical_cas=str(row["canonical_cas"]),
            canonical_name=row["canonical_name"],
            cluster_digest=str(row["cluster_digest"]),
            origin_campus=str(row["origin_campus"]),
            trigger_order_id=row["trigger_order_id"],
            trigger_ticket_id=row["trigger_ticket_id"],
            trigger_query=str(row["trigger_query"]),
            trigger_rule_id=str(row["trigger_rule_id"]),
            control_action=str(row["control_action"]),
            action_rank=int(row["action_rank"]),
            boundary_scope=str(row["boundary_scope"]),
            covered_campuses=tuple(json.loads(row["covered_campuses_json"] or '["*"]')),
            covered_aliases=tuple(json.loads(row["covered_aliases_json"] or "[]")),
            permit_exception_allowed=bool(row["permit_exception_allowed"]),
            lexicon_version=str(row["lexicon_version"]),
            lexicon_digest=str(row["lexicon_digest"]),
            policy_digest=str(row["policy_digest"]),
            reason=str(row["reason"]),
            status=str(row["status"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    # ---- 合规工单与回执（幂等核心） ------------------------------------

    def insert_order_and_receipt(
        self,
        result: ComplianceOrderResult,
        receipt: ComplianceReceipt,
    ) -> None:
        """单事务原子写入工单与唯一回执；order_id 主键冲突由调用方捕获回放。"""
        result_json = json.dumps(result.to_dict(), ensure_ascii=False, sort_keys=True)
        receipt_json = json.dumps(receipt.to_dict(), ensure_ascii=False, sort_keys=True)
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO campus_compliance_orders (
                    order_id, work_order_id, campus_id, requester, project_id, raw_query,
                    quantity_value, quantity_unit, pinned_lexicon_version,
                    pinned_lexicon_digest, pinned_cluster_digest, compliance_decision,
                    allowed, intercepted, approval_id, directive_id, receipt_id,
                    replay_count, result_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
                """,
                (
                    result.order_id,
                    result.work_order_id,
                    result.campus_id,
                    result.requester,
                    result.project_id,
                    result.raw_query,
                    result.quantity_value,
                    result.quantity_unit,
                    result.object_ref.lexicon_version if result.object_ref else receipt.lexicon_version,
                    result.object_ref.lexicon_digest if result.object_ref else receipt.lexicon_digest,
                    result.object_ref.cluster_digest if result.object_ref else receipt.cluster_digest,
                    result.compliance_decision,
                    1 if result.allowed else 0,
                    1 if result.intercepted else 0,
                    result.boundary.matched_approval_id,
                    result.boundary.directive_id,
                    receipt.receipt_id,
                    result_json,
                    result.created_at,
                    result.created_at,
                ),
            )
            conn.execute(
                """
                INSERT INTO campus_compliance_receipts (
                    receipt_id, order_id, work_order_id, receipt_kind, receipt_status,
                    campus_id, requester, project_id, compliance_decision, object_key,
                    canonical_cas, lexicon_version, lexicon_digest, cluster_digest,
                    policy_digest, approval_id, directive_id, reason_codes_json,
                    receipt_signature, receipt_json, issued_at, expires_at,
                    invalidation_reason, invalidated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    receipt.receipt_id,
                    receipt.order_id,
                    receipt.work_order_id,
                    receipt.receipt_kind,
                    receipt.receipt_status,
                    receipt.campus_id,
                    receipt.requester,
                    receipt.project_id,
                    receipt.compliance_decision,
                    receipt.object_key,
                    receipt.canonical_cas,
                    receipt.lexicon_version,
                    receipt.lexicon_digest,
                    receipt.cluster_digest,
                    receipt.policy_digest,
                    receipt.approval_id,
                    receipt.directive_id,
                    json.dumps(list(receipt.reason_codes), ensure_ascii=False, sort_keys=True),
                    receipt.receipt_signature,
                    receipt_json,
                    receipt.issued_at,
                    receipt.expires_at,
                    receipt.invalidation_reason,
                    receipt.invalidated_at,
                ),
            )

    def get_order_row(self, order_id: str) -> sqlite3.Row | None:
        with self.db.connection() as conn:
            return conn.execute(
                "SELECT * FROM campus_compliance_orders WHERE order_id = ?",
                (order_id,),
            ).fetchone()

    def increment_replay_count(self, order_id: str) -> int:
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE campus_compliance_orders SET replay_count = replay_count + 1, "
                "updated_at = updated_at WHERE order_id = ?",
                (order_id,),
            )
            row = conn.execute(
                "SELECT replay_count FROM campus_compliance_orders WHERE order_id = ?",
                (order_id,),
            ).fetchone()
            return int(row["replay_count"]) if row else 0

    def get_receipt_by_order(self, order_id: str) -> ComplianceReceipt | None:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM campus_compliance_receipts WHERE order_id = ?",
                (order_id,),
            ).fetchone()
            return self._row_to_receipt(row) if row is not None else None

    def get_receipt(self, receipt_id: str) -> ComplianceReceipt | None:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM campus_compliance_receipts WHERE receipt_id = ?",
                (receipt_id,),
            ).fetchone()
            return self._row_to_receipt(row) if row is not None else None

    def list_orders(self, campus_id: str | None = None, limit: int = 200) -> list[ComplianceOrderResult]:
        sql = "SELECT result_json, replay_count FROM campus_compliance_orders"
        params: list[Any] = []
        if campus_id:
            sql += " WHERE campus_id = ?"
            params.append(campus_id)
        sql += " ORDER BY rowid ASC LIMIT ?"
        params.append(limit)
        with self.db.connection() as conn:
            rows = conn.execute(sql, params).fetchall()
            results = []
            for row in rows:
                data = json.loads(row["result_json"])
                results.append(ComplianceOrderResult.from_dict(data, replay_count=int(row["replay_count"])))
            return results

    def list_receipts(
        self,
        order_id: str | None = None,
        status: str | None = None,
        limit: int = 200,
    ) -> list[ComplianceReceipt]:
        sql = "SELECT * FROM campus_compliance_receipts WHERE 1=1"
        params: list[Any] = []
        if order_id:
            sql += " AND order_id = ?"
            params.append(order_id)
        if status:
            sql += " AND receipt_status = ?"
            params.append(status)
        sql += " ORDER BY rowid ASC LIMIT ?"
        params.append(limit)
        with self.db.connection() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_receipt(row) for row in rows]

    def count_orders(self) -> int:
        with self.db.connection() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM campus_compliance_orders").fetchone()
            return int(row["c"])

    def count_receipts(self) -> int:
        with self.db.connection() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM campus_compliance_receipts").fetchone()
            return int(row["c"])

    def invalidate_release_receipts(
        self,
        *,
        new_lexicon_digest: str | None,
        reason: str,
        invalidated_at: str,
    ) -> list[str]:
        """规则摘要更新后，把旧摘要签发的放行回执批量置为 INVALIDATED。

        仅处理 RELEASE 类且仍处于 ISSUED/VALID 的回执；拦截回执是合规证据，
        不做失效。返回被失效的 receipt_id 列表。
        """
        with self.db.transaction() as conn:
            if new_lexicon_digest:
                rows = conn.execute(
                    "SELECT receipt_id FROM campus_compliance_receipts "
                    "WHERE receipt_kind = ? AND receipt_status IN (?, ?) "
                    "AND lexicon_digest != ? ORDER BY rowid ASC",
                    ("RELEASE", RECEIPT_STATUS_ISSUED, "VALID", new_lexicon_digest),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT receipt_id FROM campus_compliance_receipts "
                    "WHERE receipt_kind = ? AND receipt_status IN (?, ?) ORDER BY rowid ASC",
                    ("RELEASE", RECEIPT_STATUS_ISSUED, "VALID"),
                ).fetchall()
            receipt_ids = [str(row["receipt_id"]) for row in rows]
            if receipt_ids:
                conn.executemany(
                    "UPDATE campus_compliance_receipts SET receipt_status = 'INVALIDATED', "
                    "invalidation_reason = ?, invalidated_at = ? WHERE receipt_id = ?",
                    [(reason, invalidated_at, rid) for rid in receipt_ids],
                )
        return receipt_ids

    def mark_receipt_status(self, receipt_id: str, status: str, reason: str, at: str) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE campus_compliance_receipts SET receipt_status = ?, "
                "invalidation_reason = ?, invalidated_at = ? WHERE receipt_id = ?",
                (status, reason, at, receipt_id),
            )

    @staticmethod
    def _row_to_receipt(row: sqlite3.Row) -> ComplianceReceipt:
        return ComplianceReceipt(
            receipt_id=str(row["receipt_id"]),
            order_id=str(row["order_id"]),
            work_order_id=str(row["work_order_id"]),
            receipt_kind=str(row["receipt_kind"]),
            receipt_status=str(row["receipt_status"]),
            campus_id=str(row["campus_id"]),
            requester=str(row["requester"]),
            project_id=str(row["project_id"]),
            compliance_decision=str(row["compliance_decision"]),
            object_key=row["object_key"],
            canonical_cas=row["canonical_cas"],
            lexicon_version=str(row["lexicon_version"]),
            lexicon_digest=str(row["lexicon_digest"]),
            cluster_digest=str(row["cluster_digest"]),
            policy_digest=str(row["policy_digest"]),
            approval_id=row["approval_id"],
            directive_id=row["directive_id"],
            reason_codes=tuple(json.loads(row["reason_codes_json"] or "[]")),
            receipt_signature=str(row["receipt_signature"]),
            issued_at=str(row["issued_at"]),
            expires_at=row["expires_at"],
            invalidation_reason=str(row["invalidation_reason"]),
            invalidated_at=row["invalidated_at"],
        )


def approval_payloads_from_file(path: str) -> Sequence[dict[str, Any]]:
    """从 JSON 文件读取专批列表（支持裸数组或 {"approvals": [...]} 包装）。"""
    import json as _json
    from pathlib import Path

    raw = _json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, dict) and isinstance(raw.get("approvals"), list):
        return raw["approvals"]
    if isinstance(raw, list):
        return raw
    raise ValueError(f"Unrecognized special approval file format: {path}")
