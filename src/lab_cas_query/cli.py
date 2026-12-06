"""化学试剂俗名查询纠错与危化品词典换版 CLI 入口。"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Sequence

from lab_cas_query.api import LabCasQueryApplication
from lab_cas_query.core.reagent_vault_db import ReagentVaultDB, load_policy_config


def _project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _sample_data_dir() -> Path:
    return _project_root() / "sample_data"


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def run_demo_scenario(db_path: str | None = None) -> dict[str, Any]:
    """运行常规试剂查询 + 词典 v1->v2 换版传播 + 缓存自动失效与审计链核验演示。"""
    sample_dir = _sample_data_dir()
    temp_ctx = tempfile.TemporaryDirectory() if db_path is None else None
    actual_db = db_path if db_path is not None else str(Path(temp_ctx.name) / "demo_vault.sqlite3")
    try:
        db = ReagentVaultDB(actual_db)
        app = LabCasQueryApplication(db=db, policy=load_policy_config(), bootstrap_sample_lexicon=False)

        v1_res = app.releases.publish_from_json_file(sample_dir / "hazard_dict_v1.json", activate=True)
        normal_queries = _load_json(sample_dir / "reagent_queries_normal.json")

        v1_outputs = []
        for item in normal_queries:
            v1_outputs.append(
                app.execute_full_rewrite(
                    raw_query=item["query_text"],
                    requester=item.get("requester", "demo-user"),
                    query_id=item["query_id"],
                    candidate_logits=item.get("candidate_logits"),
                )
            )

        # 验证同版本重复查询命中指纹缓存
        repeat_hit = app.execute_full_rewrite(
            raw_query=normal_queries[0]["query_text"],
            requester="demo-cache-probe",
            query_id="Q-DEMO-CACHE-HIT",
            candidate_logits=normal_queries[0].get("candidate_logits"),
        )

        # v1 下先查询 α-溴代苯丙酮（v1 为 REVIEW_HOLD）
        pre_switch = app.execute_full_rewrite(
            raw_query="α-溴代苯丙酮 98% 25g",
            requester="version-diff-probe",
            query_id="Q-VERSION-V1",
            candidate_logits=[3.2, 0.3, -1.1],
        )

        # 换版至 v2026.2，驱动缓存自动失效并升级为第一类易制毒禁搜拦截
        v2_res = app.releases.publish_from_json_file(
            sample_dir / "hazard_dict_v2.json",
            activate=True,
            switch_reason="scheduled_v2_cutover",
        )
        post_switch = app.execute_full_rewrite(
            raw_query="α-溴代苯丙酮 98% 25g",
            requester="version-diff-probe",
            query_id="Q-VERSION-V2",
            candidate_logits=[3.2, 0.3, -1.1],
        )

        summary = app.ledger.get_summary().to_dict()
        chain = app.ledger.verify_integrity_chain().to_dict()
        db.close()
        return {
            "mode": "demo",
            "releases": {
                "v1": v1_res.to_dict(),
                "v2": v2_res.to_dict(),
            },
            "normal_query_count": len(v1_outputs),
            "normal_rewrites": [
                {
                    "query_id": out["query_id"],
                    "raw_query": out["parsed"]["raw_query"],
                    "canonical_cas": out["resolution"]["canonical_cas"],
                    "verdict_action": out["decision"]["verdict_action"],
                    "normalized_expression": out["rewrite"]["normalized_expression"],
                }
                for out in v1_outputs
            ],
            "cache_hit_probe": repeat_hit["rewrite"]["cache_stats"],
            "version_propagation": {
                "before_v2": {
                    "lexicon_version": pre_switch["active_lexicon"]["version"],
                    "verdict_action": pre_switch["decision"]["verdict_action"],
                    "is_blocked": pre_switch["decision"]["is_blocked"],
                    "expression": pre_switch["rewrite"]["normalized_expression"],
                },
                "after_v2": {
                    "lexicon_version": post_switch["active_lexicon"]["version"],
                    "verdict_action": post_switch["decision"]["verdict_action"],
                    "is_blocked": post_switch["decision"]["is_blocked"],
                    "expression": post_switch["rewrite"]["normalized_expression"],
                    "invalidated_stale_entries": post_switch["rewrite"]["cache_stats"]["invalidated_stale_entries"],
                    "ticket_id": post_switch["block_ticket"]["ticket_id"] if post_switch["block_ticket"] else None,
                },
            },
            "audit_summary": summary,
            "chain_verification": chain,
        }
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


def run_degraded_scenario(db_path: str | None = None) -> dict[str, Any]:
    """运行全角/上下标/希腊字母/极端Logits/规则冲突/时间窗重叠/OOD退化边界验证场景。"""
    sample_dir = _sample_data_dir()
    temp_ctx = tempfile.TemporaryDirectory() if db_path is None else None
    actual_db = db_path if db_path is not None else str(Path(temp_ctx.name) / "degraded_vault.sqlite3")
    try:
        db = ReagentVaultDB(actual_db)
        app = LabCasQueryApplication(db=db, policy=load_policy_config(), bootstrap_sample_lexicon=False)

        v1_res = app.releases.publish_from_json_file(sample_dir / "hazard_dict_v1.json", activate=True)
        overlap_res = app.releases.publish_from_json_file(
            sample_dir / "hazard_dict_overlap_conflict.json",
            activate=False,
        )
        v2_res = app.releases.publish_from_json_file(sample_dir / "hazard_dict_v2.json", activate=True)

        degraded_queries = _load_json(sample_dir / "reagent_queries_degraded.json")
        results = []
        for item in degraded_queries:
            out = app.execute_full_rewrite(
                raw_query=item["query_text"],
                requester=item.get("requester", "degraded-probe"),
                query_id=item["query_id"],
                candidate_logits=item.get("candidate_logits"),
            )
            results.append(
                {
                    "query_id": out["query_id"],
                    "raw_query": item["query_text"],
                    "offset_verified": out["parsed"]["offset_verified"],
                    "canonical_cas": out["resolution"]["canonical_cas"],
                    "verdict_action": out["decision"]["verdict_action"],
                    "is_blocked": out["decision"]["is_blocked"],
                    "is_ood": out["decision"]["is_ood"],
                    "conflict_detected": out["decision"]["conflict_report"]["conflict_detected"],
                    "numerically_finite": out["purity_binding"]["fusion_metrics"]["is_numerically_finite"],
                    "bio_illegal_transitions": out["rewrite"]["bio_sequence"]["illegal_transition_count"],
                    "blocked_repetitions": out["rewrite"]["selected_beam"]["blocked_repetitions"],
                    "normalized_expression": out["rewrite"]["normalized_expression"],
                    "ticket_id": out["block_ticket"]["ticket_id"] if out["block_ticket"] else None,
                }
            )

        summary = app.ledger.get_summary().to_dict()
        chain = app.ledger.verify_integrity_chain().to_dict()
        db.close()
        return {
            "mode": "degraded",
            "v1_publish": v1_res.to_dict(),
            "overlap_conflict_rejection": overlap_res.to_dict(),
            "v2_publish": v2_res.to_dict(),
            "degraded_count": len(results),
            "degraded_results": results,
            "audit_summary": summary,
            "chain_verification": chain,
        }
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


def run_campus_scenario(db_path: str | None = None) -> dict[str, Any]:
    """运行多院区联防叙事：单院区新易制毒拦截 -> 旧同义名跨院传播 ->
    外院已批专批有界放行 -> 换版旧回执失效 -> 同单号/并发幂等不重复建工单。"""
    sample_dir = _sample_data_dir()
    time_anchor = "2026-12-06T08:00:00Z"
    temp_ctx = tempfile.TemporaryDirectory() if db_path is None else None
    actual_db = db_path if db_path is not None else str(Path(temp_ctx.name) / "campus_vault.sqlite3")
    db = ReagentVaultDB(actual_db)
    try:
        app = LabCasQueryApplication(db=db, policy=load_policy_config(), bootstrap_sample_lexicon=False)
        gateway = app.campus_defense

        v1_res = app.releases.publish_from_json_file(sample_dir / "hazard_dict_v1.json", activate=True)
        approvals = gateway.load_special_approvals(
            sample_dir / "campus_special_approvals.json", now=time_anchor
        )

        # 规则更新前：西院区凭已批专批用旧同义名“氯仿”获得 v1 摘要放行回执（缓存源）。
        old_west = gateway.adjudicate_order(
            order_id="ORD-DEMO-WEST-CHCL3-OLD",
            campus_id="CAMPUS-WEST",
            query="氯仿 500mL",
            requester="WEST-PI-LIN",
            project_id="PRJ-WEST-NEURO-2026-07",
            quantity_value=250,
            quantity_unit="mL",
            approval_id="SP-WEST-2026-CHCL3-01",
            candidate_logits=[3.0, 0.4, -1.0],
            now=time_anchor,
        )
        old_receipt = old_west.receipt.to_dict()

        # 词典换版 v2：三氯甲烷升级为第一/二类易制毒禁搜，回调失效旧放行回执。
        v2_res = app.releases.publish_from_json_file(
            sample_dir / "hazard_dict_v2.json",
            activate=True,
            switch_reason="campus_demo_v2_cutover",
        )
        old_verify = gateway.verify_receipt(receipt_id=old_receipt["receipt_id"], now=time_anchor)

        # 东院区用新词条“哥罗仿”触发新易制毒拦截，建立对象级联防边界。
        east = gateway.adjudicate_order(
            order_id="ORD-DEMO-EAST-CHCL3-NEW",
            campus_id="CAMPUS-EAST",
            query="哥罗仿 CHCl₃ 99.5%",
            requester="EAST-LAB-WANG",
            candidate_logits=[3.2, 0.3, -1.1],
            now=time_anchor,
        )

        # 北院区仍借旧同义名“氯仿”领料，且只有过期专批 -> 同一受控对象被联防拦截。
        north = gateway.adjudicate_order(
            order_id="ORD-DEMO-NORTH-CHCL3-OLDNAME",
            campus_id="CAMPUS-NORTH",
            query="氯仿",
            requester="NORTH-STU-ZHOU",
            candidate_logits=[3.1, 0.5, -0.8],
            now=time_anchor,
        )

        # 西院区已批课题专批范围核验通过 -> 有界合规放行并签发 v2 新回执。
        west_new = gateway.adjudicate_order(
            order_id="ORD-DEMO-WEST-CHCL3-NEW",
            campus_id="CAMPUS-WEST",
            query="氯仿",
            requester="WEST-PI-LIN",
            project_id="PRJ-WEST-NEURO-2026-07",
            quantity_value=250,
            quantity_unit="mL",
            approval_id="SP-WEST-2026-CHCL3-01",
            candidate_logits=[3.0, 0.4, -1.0],
            now=time_anchor,
        )
        new_verify = gateway.verify_receipt(receipt_id=west_new.receipt.receipt_id, now=time_anchor)

        # 同单号顺序重试：必须回放同一工单/回执并沿用 v2 词典摘要。
        west_retry = gateway.adjudicate_order(
            order_id="ORD-DEMO-WEST-CHCL3-NEW",
            campus_id="CAMPUS-WEST",
            query="氯仿",
            requester="WEST-PI-LIN",
            project_id="PRJ-WEST-NEURO-2026-07",
            quantity_value=250,
            quantity_unit="mL",
            approval_id="SP-WEST-2026-CHCL3-01",
            candidate_logits=[3.0, 0.4, -1.0],
            now=time_anchor,
        )

        # 并发查单/同单号重试：8 线程同一单号只能产生一个工单与一张回执。
        def _concurrent_check(_: int) -> str:
            return gateway.adjudicate_order(
                order_id="ORD-DEMO-CONC-ETHANOL",
                campus_id="CAMPUS-WEST",
                query="无水乙醇 AR 99.5% 500mL",
                requester="WEST-PI-LIN",
                candidate_logits=[3.2, 0.4, -1.0],
                now=time_anchor,
            ).receipt.receipt_id

        with ThreadPoolExecutor(max_workers=8) as pool:
            concurrent_receipt_ids = list(pool.map(_concurrent_check, range(8)))

        chain = app.ledger.verify_integrity_chain().to_dict()
        payload = {
            "mode": "campus-demo",
            "time_anchor": time_anchor,
            "releases": {"v1": v1_res.to_dict(), "v2": v2_res.to_dict()},
            "approvals_loaded": [a.to_dict() for a in approvals],
            "old_v1_release_receipt": old_receipt,
            "lexicon_switch_invalidation": app.last_receipt_invalidation,
            "old_receipt_verification_after_update": old_verify.to_dict(),
            "east_trigger": east.to_dict(),
            "north_old_synonym_block": north.to_dict(),
            "west_special_approval_release": west_new.to_dict(),
            "cross_campus_object_propagation": {
                "east_object_key": east.object_ref.object_key if east.object_ref else None,
                "north_object_key": north.object_ref.object_key if north.object_ref else None,
                "same_controlled_object": (
                    east.object_ref is not None
                    and north.object_ref is not None
                    and east.object_ref.object_key == north.object_ref.object_key
                    and east.object_ref.cluster_digest == north.object_ref.cluster_digest
                ),
                "directive_id": east.boundary.directive_id,
                "north_reason_codes": north.boundary.reason_codes,
            },
            "west_retry_probe": {
                "order_id": west_retry.order_id,
                "work_order_id": west_retry.work_order_id,
                "receipt_id": west_retry.receipt.receipt_id,
                "idempotent_replay": west_retry.idempotent_replay,
                "replay_count": west_retry.replay_count,
                "same_work_order": west_retry.work_order_id == west_new.work_order_id,
                "same_receipt": west_retry.receipt.receipt_id == west_new.receipt.receipt_id,
                "pinned_lexicon_digest": west_retry.digest_summary["lexicon_digest"],
                "matches_first_digest": west_retry.digest_summary["lexicon_digest"]
                == west_new.digest_summary["lexicon_digest"],
            },
            "concurrent_probe": {
                "order_id": "ORD-DEMO-CONC-ETHANOL",
                "calls": 8,
                "unique_receipt_ids": len(set(concurrent_receipt_ids)),
                "receipt_ids": sorted(set(concurrent_receipt_ids)),
                "total_orders": gateway.store.count_orders(),
                "total_receipts": gateway.store.count_receipts(),
            },
            "new_receipt_verification": new_verify.to_dict(),
            "overview": gateway.overview(),
            "chain_verification": chain,
        }
        db.close()
        return payload
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lab-cas-query",
        description="化学试剂俗名查询纠错、标准 CAS 归一化与危化品管控词典换版命令行工具",
    )
    parser.add_argument("--db", default=None, help="SQLite WAL 数据库路径（默认使用临时或内存库）")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("demo", help="执行标准查询与 v1->v2 词典换版传播演示")
    sub.add_parser("degraded", help="执行脏输入、极端 Logits、时间窗冲突与 OOD 拒识回归演示")
    sub.add_parser(
        "campus-demo",
        help="多院区联防：旧同义名跨院拦截、专批有界放行、旧回执失效与单号幂等演示",
    )

    p_rel = sub.add_parser("release", help="发布、切换、回切或列出危化品词典版本")
    p_rel.add_argument("--file", default=None, help="待发布的词典 JSON 文件路径")
    p_rel.add_argument("--activate", action="store_true", help="发布后立即激活该词典版本")
    p_rel.add_argument("--switch-to", default=None, help="切换至已发布的指定版本号")
    p_rel.add_argument("--rollback", action="store_true", help="原子回切至上一激活版本")
    p_rel.add_argument("--list", action="store_true", help="列出全部已发布词典版本")

    p_res = sub.add_parser("resolve", help="在当前激活词典下解析并改写单条化学试剂查询")
    p_res.add_argument("--query", required=True, help="原始化学检索词")
    p_res.add_argument("--requester", default="cli-user", help="发起检索的实验员或系统标识")
    p_res.add_argument("--query-id", default=None, help="可选查询流水号")
    p_res.add_argument("--logits", default=None, help="可选逗号分隔候选 Logits，例如 3.2,0.5,-1.0")

    p_aud = sub.add_parser("audit", help="核验审计哈希链、查询禁搜拦截单或原子导出 JSON 审计包")
    p_aud.add_argument("--version", default=None, help="按词典版本号过滤台账与拦截单")
    p_aud.add_argument("--export", default=None, help="可选原子导出 JSON 文件路径")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.command == "demo":
        payload = run_demo_scenario(db_path=args.db)
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    if args.command == "degraded":
        payload = run_degraded_scenario(db_path=args.db)
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    if args.command == "campus-demo":
        payload = run_campus_scenario(db_path=args.db)
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    db_target = args.db or ":memory:"
    db = ReagentVaultDB(db_target)
    bootstrap = args.command in {"resolve"} and (db_target == ":memory:" or not Path(db_target).exists())
    app = LabCasQueryApplication(db=db, policy=load_policy_config(), bootstrap_sample_lexicon=bootstrap)
    try:
        if args.command == "release":
            if args.file:
                outcome = app.releases.publish_from_json_file(args.file, activate=bool(args.activate))
                print(json.dumps(outcome.to_dict(), ensure_ascii=False, indent=2))
                return 0 if outcome.accepted else 2
            if args.switch_to:
                receipt = app.releases.activate_version(args.switch_to, reason="cli_switch")
                print(json.dumps(receipt.to_dict(), ensure_ascii=False, indent=2))
                return 0
            if args.rollback:
                receipt = app.releases.rollback_version(reason="cli_rollback")
                print(json.dumps(receipt.to_dict(), ensure_ascii=False, indent=2))
                return 0
            releases = app.releases.list_releases()
            print(
                json.dumps(
                    {
                        "count": len(releases),
                        "releases": [r.to_dict() for r in releases],
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0

        if args.command == "resolve":
            if not app.releases.list_releases():
                sample_dir = _sample_data_dir()
                app.releases.publish_from_json_file(sample_dir / "hazard_dict_v2.json", activate=True)
            parsed_logits = (
                [float(tok.strip()) for tok in args.logits.split(",") if tok.strip()]
                if args.logits
                else None
            )
            result = app.execute_full_rewrite(
                raw_query=args.query,
                requester=args.requester,
                query_id=args.query_id,
                candidate_logits=parsed_logits,
            )
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0

        if args.command == "audit":
            summary = app.ledger.get_summary().to_dict()
            chain = app.ledger.verify_integrity_chain().to_dict()
            tickets = [t.to_dict() for t in app.ledger.list_block_tickets(lexicon_version=args.version)]
            manifest = (
                app.ledger.export_audit_json(args.export, lexicon_version=args.version).to_dict()
                if args.export
                else None
            )
            print(
                json.dumps(
                    {
                        "summary": summary,
                        "chain_verification": chain,
                        "block_tickets": tickets,
                        "export_manifest": manifest,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0
    finally:
        db.close()

    return 1


if __name__ == "__main__":
    sys.exit(main())
