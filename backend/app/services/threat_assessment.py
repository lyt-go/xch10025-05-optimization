"""威胁评估领域服务：L3链中间节点(巡护→威胁评估→公众宣教)。评估结论必须基于巡护记录数据。
跨模块约束：评估对象→patrol_record(巡护路线关联)或→species_register。

高风险签发新口径：
- 按独立巡护事件去重，同一事件的补拍和原记录合计只算一起；
- 未审阅的巡护不计入两起门槛；
- 按影响范围拆分区段逐段核验，可先签证据齐的区段，另一区段补齐后再补签；
- 签发时把实际采用的巡护记录写入「签发依据」，供事后回查复核。
"""
from __future__ import annotations

import re
from datetime import date
from typing import Any

from app.services.base import BaseModuleService
from app.services.patrol_evidence import (
    event_covers_segment,
    group_independent_events,
    parse_segments,
    patrol_covers_segment,
    resolve_root,
)
from app.store import store


class ThreatAssessmentService(BaseModuleService):
    MODULE = "threat_assessment"
    ENTITY = "评估报告"
    LIST_FIELDS = ["评估对象", "威胁类别", "威胁程度", "影响范围", "缓解建议", "评估人", "评估日期", "备注说明"]
    REQUIRED_FIELDS = ["评估对象", "威胁类别", "威胁程度"]
    STATUS_ORDER = ["待评估", "评估中", "已签发", "需更新"]
    ACTION_RULES = {"开始评估": "评估中", "签发报告": "已签发", "申请更新": "需更新"}
    NEGATIVE_ACTIONS = ["申请更新"]

    BASIS_RULE = "独立巡护事件去重（补拍并入原记录，未审阅不计入）"

    def _run_action(self, entry_id: int, action: str):
        entry = self.get_entry(entry_id)
        if entry is None:
            return None, f"{self.ENTITY} {entry_id} 不存在"
        target = self.ACTION_RULES.get(action)
        if target is None:
            return None, f"动作「{action}」不属于{self.MODULE}可执行范围"

        threat_type = str(entry.get("威胁类别", ""))
        severity = str(entry.get("威胁程度", ""))

        if action == "开始评估":
            if not entry.get("评估日期"):
                return None, "请先填写评估日期"
            if severity == "未知":
                entry["备注说明"] = str(entry.get("备注说明", "")) + "（需巡护数据支撑以确定威胁程度）"

        if action == "签发报告":
            if not str(entry.get("缓解建议", "")).strip():
                return None, "请先填写缓解建议"
            return self._issue(entry, severity, threat_type)

        entry["status"] = target
        entry["pending"] = target not in ("已签发", "需更新")
        entry["abnormal"] = target == "需更新" or severity == "高"
        return entry, f"{self.ENTITY}已{action}"

    # ── 签发：按区段核验独立巡护事件，留下签发依据 ──

    def _issue(self, entry: dict[str, Any], severity: str, threat_type: str):
        patrol_rows = store.rows("patrol_record")
        rows_by_id = {int(p["id"]): p for p in patrol_rows}
        matching = [p for p in patrol_rows
                    if threat_type and threat_type in str(p.get("威胁类型", ""))]
        reviewed = [p for p in matching if p.get("status") == "已审阅"]
        if not reviewed:
            return None, f"威胁类别「{threat_type}」暂无已审阅的巡护记录支撑，请先完成巡护数据审阅"

        events = group_independent_events(reviewed, rows_by_id)
        required = 2 if severity == "高" else 1
        segments = parse_segments(entry.get("影响范围"))
        basis = entry.get("签发依据") or {"口径": self.BASIS_RULE, "segments": {}}
        basis.setdefault("segments", {})

        newly: list[tuple[str, list[int]]] = []
        pending_notes: list[str] = []
        today = date.today().isoformat()

        if severity == "高":
            # 高风险：逐区段核验，每段需两起独立巡护事件，证据齐的区段可先签。
            for segment in segments:
                if segment in basis["segments"]:
                    continue
                seg_events = [e for e in events if event_covers_segment(e, segment)]
                if len(seg_events) >= required:
                    adopted = sorted(seg_events, key=lambda e: int(e["representative"]["id"]))[:required]
                    evidence_ids = [int(e["representative"]["id"]) for e in adopted]
                    merged = sorted({int(m["id"]) for e in adopted for m in e["members"]
                                     if int(m["id"]) != int(e["representative"]["id"])})
                    basis["segments"][segment] = {
                        "证据": evidence_ids,
                        "合并补拍": merged,
                        "签发时间": today,
                    }
                    newly.append((segment, evidence_ids))
                else:
                    pending_notes.append(
                        self._pending_note(segment, seg_events, matching, required))
        else:
            # 非高风险沿用整体口径：有已审阅匹配巡护即可，一次签发全部区段。
            adopted = sorted(events, key=lambda e: int(e["representative"]["id"]))[:1]
            evidence_ids = [int(adopted[0]["representative"]["id"])] if adopted else []
            for segment in segments:
                if segment in basis["segments"]:
                    continue
                basis["segments"][segment] = {
                    "证据": evidence_ids,
                    "合并补拍": [],
                    "签发时间": today,
                }
                newly.append((segment, evidence_ids))

        if not newly and pending_notes:
            return None, "本次不能签发：" + "；".join(pending_notes)

        entry["签发依据"] = basis
        entry["status"] = "已签发"
        entry["pending"] = False
        entry["abnormal"] = severity == "高"

        parts: list[str] = []
        if newly:
            issued_txt = "、".join(
                f"「{seg}」（采用巡护{'、'.join(f'#{pid}' for pid in ids)}）" for seg, ids in newly)
            parts.append(f"已签发区段{issued_txt}")
            note = "；".join(
                f"{today}签发区段「{seg}」，依据巡护{'、'.join(f'#{pid}' for pid in ids)}"
                for seg, ids in newly)
            entry["备注说明"] = str(entry.get("备注说明", "")) + f"（{note}）"
        already = [s for s in segments if s in basis["segments"] and all(s != n for n, _ in newly)]
        if already:
            kept = "、".join(
                f"「{s}」（巡护{'、'.join(f'#{pid}' for pid in basis['segments'][s]['证据'])}）"
                for s in already)
            parts.append(f"此前已签发区段{kept}，签发依据保留不变")
        if pending_notes:
            parts.append("暂未签发：" + "；".join(pending_notes))
        if not parts:
            parts.append("所有区段均已签发，签发依据保留不变")
        return entry, "；".join(parts)

    @staticmethod
    def _pending_note(segment: str, seg_events: list[dict[str, Any]],
                      matching: list[dict[str, Any]], required: int) -> str:
        """说明该区段还缺哪起证据：现有几起、还差几起、哪条巡阅后补得上。"""
        have = len(seg_events)
        have_ids = "、".join(f"#{int(e['representative']['id'])}" for e in seg_events) or "无"
        candidates = [p for p in matching
                      if p.get("status") != "已审阅" and patrol_covers_segment(p, segment)]
        if candidates:
            cand_txt = "、".join(f"巡护#{int(p['id'])}（{p.get('status')}）" for p in candidates)
            hint = f"{cand_txt}尚未审阅，审阅通过后可补足"
        else:
            hint = "需补充新的独立巡护记录"
        return (f"区段「{segment}」现有{have}起有效巡护事件（{have_ids}），"
                f"还需{required - have}起独立巡护证据，{hint}")

    # ── 签发依据回查 ──

    def issuance_basis(self, entry_id: int) -> dict[str, Any] | None:
        """回查签发时实际采用的巡护证据；旧口径档案标明当时未登记。"""
        entry = self.get_entry(entry_id)
        if entry is None:
            return None
        patrol_rows = store.rows("patrol_record")
        rows_by_id = {int(p["id"]): p for p in patrol_rows}
        required = 2 if str(entry.get("威胁程度")) == "高" else 1
        basis = entry.get("签发依据")

        if basis:
            segments: dict[str, Any] = {}
            for segment, record in basis.get("segments", {}).items():
                evidence = []
                roots: set[int] = set()
                valid = True
                for pid in record.get("证据", []):
                    patrol = rows_by_id.get(int(pid))
                    if patrol is None:
                        evidence.append({"id": pid, "记录缺失": True, "当前有效": False})
                        valid = False
                        continue
                    root = resolve_root(rows_by_id, patrol)
                    reclassified = int(root["id"]) != int(patrol["id"])
                    evidence.append({
                        "id": int(patrol["id"]),
                        "巡护路线": patrol.get("巡护路线"),
                        "巡护人员": patrol.get("巡护人员"),
                        "巡护日期": patrol.get("巡护日期"),
                        "status": patrol.get("status"),
                        "已改列补拍": reclassified,
                        "并入原记录": int(root["id"]) if reclassified else None,
                        "当前有效": patrol.get("status") == "已审阅",
                    })
                    if patrol.get("status") != "已审阅" or root.get("status") != "已审阅":
                        valid = False
                    roots.add(int(root["id"]))
                if len(roots) < required:
                    valid = False
                segments[segment] = {
                    "签发时间": record.get("签发时间"),
                    "证据": evidence,
                    "合并补拍": record.get("合并补拍", []),
                    "独立事件数": len(roots),
                    "需要独立事件数": required,
                    "当前有效": valid,
                }
            issued = set(basis.get("segments", {}))
            return {
                "entry_id": entry_id,
                "评估对象": entry.get("评估对象"),
                "威胁类别": entry.get("威胁类别"),
                "威胁程度": entry.get("威胁程度"),
                "status": entry.get("status"),
                "口径": basis.get("口径", self.BASIS_RULE),
                "legacy": False,
                "segments": segments,
                "待签发区段": [s for s in parse_segments(entry.get("影响范围")) if s not in issued],
            }

        if entry.get("status") == "已签发":
            # 早于新口径的已签发档案：按备注中的原始引用回查，缺失来源时标明当时未登记。
            note = str(entry.get("备注说明", ""))
            ref_ids: list[int] = []
            for match in re.finditer(r"(?:patrol|巡护)#(\d+)", note):
                pid = int(match.group(1))
                if pid not in ref_ids:
                    ref_ids.append(pid)
            traces = []
            for pid in ref_ids:
                patrol = rows_by_id.get(pid)
                if patrol is None:
                    traces.append({"id": pid, "记录缺失": True})
                    continue
                traces.append({
                    "id": pid,
                    "巡护路线": patrol.get("巡护路线"),
                    "巡护人员": patrol.get("巡护人员"),
                    "巡护日期": patrol.get("巡护日期"),
                    "status": patrol.get("status"),
                    "已改列补拍": bool(patrol.get("补拍于")),
                })
            traceable = len(ref_ids) >= 2
            return {
                "entry_id": entry_id,
                "评估对象": entry.get("评估对象"),
                "威胁类别": entry.get("威胁类别"),
                "威胁程度": entry.get("威胁程度"),
                "status": entry.get("status"),
                "legacy": True,
                "依据状态": "按原记录回查" if traceable else "当时未登记",
                "追溯": traces,
                "message": ("该报告早于新口径签发，备注中记有两条以上来源，按原记录回查"
                            if traceable else
                            "该报告早于新口径签发，签发依据当时未登记，仅可按备注中的原始引用追溯"),
            }

        return {
            "entry_id": entry_id,
            "评估对象": entry.get("评估对象"),
            "status": entry.get("status"),
            "legacy": False,
            "依据状态": "尚未签发",
            "segments": {},
        }

    def _create_entry(self, values: dict[str, Any]) -> tuple[dict[str, Any] | None, list[str]]:
        missing = [f for f in self.REQUIRED_FIELDS if not str(values.get(f, "")).strip()]
        if missing:
            return None, missing
        rows = store.rows(self.MODULE)
        entry = {"id": max((int(row.get("id", 0)) for row in rows), default=0) + 1}
        entry.update({field: values.get(field) for field in self.LIST_FIELDS})
        entry["status"] = self.STATUS_ORDER[0]
        entry["pending"] = True
        entry["abnormal"] = False
        rows.append(entry)
        return entry, []
