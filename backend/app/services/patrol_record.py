"""巡护记录领域服务：L3链起点(巡护→威胁评估→公众宣教)。巡护发现的威胁类型触发威胁评估。
跨模块约束：巡护人员必须是已知人员。
补拍更正：巡护审核员可把一条记录确认为另一条记录的补拍，高风险评估计数时两记录合并为一起独立巡护事件。
"""
from __future__ import annotations

import re
from typing import Any

from app.services.base import BaseModuleService
from app.services.patrol_evidence import resolve_root
from app.store import store


class PatrolRecordService(BaseModuleService):
    MODULE = "patrol_record"
    ENTITY = "巡护日志"
    LIST_FIELDS = ["巡护路线", "巡护人员", "发现情况", "威胁类型", "处置措施", "巡护日期", "环境条件", "备注说明"]
    REQUIRED_FIELDS = ["巡护路线", "巡护人员", "发现情况"]
    STATUS_ORDER = ["待填写", "已填写", "已审阅", "需跟进"]
    ACTION_RULES = {"提交日志": "已填写", "审阅通过": "已审阅", "标记跟进": "需跟进"}
    NEGATIVE_ACTIONS = ["标记跟进"]
    # 不改变状态的更正动作：把本记录改列为另一条巡护记录的补拍。
    CORRECTION_ACTIONS = ["确认为补拍"]

    def _run_action(self, entry_id: int, action: str):
        entry = self.get_entry(entry_id)
        if entry is None:
            return None, f"{self.ENTITY} {entry_id} 不存在"

        if action == "确认为补拍":
            return self._mark_as_supplementary(entry, entry_id)

        target = self.ACTION_RULES.get(action)
        if target is None:
            return None, f"动作「{action}」不属于{self.MODULE}可执行范围"

        threat_type = str(entry.get("威胁类型", ""))

        if action == "提交日志":
            if not entry.get("巡护日期"):
                return None, "请先填写巡护日期"
            if not str(entry.get("处置措施", "")).strip():
                return None, "请填写处置措施后再提交日志"

        if action == "审阅通过":
            # 审阅时检查是否有对应的威胁评估
            if threat_type:
                threat_rows = store.rows("threat_assessment")
                region = str(entry.get("巡护路线", ""))
                related_threats = [t for t in threat_rows
                                   if threat_type in str(t.get("威胁类别", ""))
                                   or region.split("(")[0].strip() in str(t.get("影响范围", ""))]
                if not related_threats:
                    entry["备注说明"] = str(entry.get("备注说明", "")) + "（提醒：该威胁尚未生成评估报告）"

        if action == "标记跟进":
            if not str(entry.get("备注说明", "")).strip():
                return None, "标记跟进时请填写跟进事项到备注字段"

        entry["status"] = target
        entry["pending"] = target not in ("已审阅", "需跟进")
        entry["abnormal"] = target == "需跟进"
        return entry, f"{self.ENTITY}已{action}"

    def _mark_as_supplementary(self, entry: dict[str, Any], entry_id: int):
        """把本记录确认为另一条巡护记录的补拍，并留下可复核的更正痕迹。"""
        remark = self.action_remark()
        original_id = self._parse_original_id(remark, entry_id)
        if original_id is None:
            return None, "请在现场说明（remark）中注明原巡护记录编号，例如「原记录#1」"
        if original_id == entry_id:
            return None, "补拍不能指向本记录自身，请核对原巡护记录编号"

        rows = store.rows(self.MODULE)
        rows_by_id = {int(row["id"]): row for row in rows}
        original = rows_by_id.get(original_id)
        if original is None:
            return None, f"原巡护记录#{original_id}不存在，无法确认为补拍"
        root = resolve_root(rows_by_id, original)
        if int(root["id"]) == entry_id:
            return None, f"巡护#{original_id}已改列为本记录的补拍，不能互相指认"

        entry["补拍于"] = int(root["id"])
        entry["补拍说明"] = remark
        note = f"（已改列为巡护#{root['id']}的补拍，高风险评估计数时与原记录合并为一起独立巡护事件）"
        if note not in str(entry.get("备注说明", "")):
            entry["备注说明"] = str(entry.get("备注说明", "")) + note

        extra = ""
        if int(root["id"]) != original_id:
            extra = f"（原记录#{original_id}本身已是补拍，已归入其原记录#{root['id']}）"
        return entry, f"{self.ENTITY}已确认为巡护#{root['id']}的补拍{extra}，同一巡护事件的补拍和原记录合计只算一起"

    @staticmethod
    def _parse_original_id(remark: str, entry_id: int) -> int | None:
        """从现场说明中解析原巡护记录编号：优先取「原记录#N」等明示写法，
        否则取说明中唯一不等于本记录的编号；无法确定时返回 None。"""
        if not remark:
            return None
        marker = re.search(r"(?:原记录|补拍于|并入)\s*#?\s*(\d+)", remark)
        if marker:
            return int(marker.group(1))
        candidates = [int(n) for n in re.findall(r"(\d+)", remark) if int(n) != entry_id]
        unique = list(dict.fromkeys(candidates))
        if len(unique) == 1:
            return unique[0]
        return None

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
