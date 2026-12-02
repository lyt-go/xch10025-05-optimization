"""高风险巡护证据计数口径：按独立巡护事件去重，补拍并入原记录。

威胁评估签发与公众宣教发布共用这一套规则：
- 同一巡护事件的补拍和原记录合计只算一起（补拍记录带「补拍于」指向原记录）；
- 未审阅的巡护不计入签发门槛；
- 评估按「影响范围」拆成区段逐段核验，每段高风险需要两起独立巡护事件。
"""
from __future__ import annotations

import re
from typing import Any

from app.store import store

# 区段分隔符：枚举符号、范围连接符，以及「段和/段与/段及/段并」这类并列写法。
SEGMENT_SPLIT = re.compile(r"[、，,；;／/＋+→\-—–~～至\s]+|(?<=段)[和与及并]")

WHOLE_SCOPE = "全域"


def parse_segments(scope: Any) -> list[str]:
    """把评估的影响范围拆成区段列表；空范围按「全域」处理。"""
    text = str(scope or "").strip()
    if not text:
        return [WHOLE_SCOPE]
    segments: list[str] = []
    for part in SEGMENT_SPLIT.split(text):
        token = part.strip()
        if len(token) < 2:  # 丢弃单字碎片，避免误匹配
            continue
        if token not in segments:
            segments.append(token)
    return segments or [text]


def resolve_root(rows_by_id: dict[int, dict[str, Any]], patrol: dict[str, Any]) -> dict[str, Any]:
    """沿「补拍于」链找到巡护事件的原记录（带环保护）。"""
    seen = {int(patrol["id"])}
    current = patrol
    while current.get("补拍于"):
        parent_id = int(current["补拍于"])
        if parent_id in seen:
            break
        parent = rows_by_id.get(parent_id)
        if parent is None:
            break
        seen.add(parent_id)
        current = parent
    return current


def group_independent_events(
    patrols: list[dict[str, Any]], rows_by_id: dict[int, dict[str, Any]]
) -> list[dict[str, Any]]:
    """把巡护记录按独立巡护事件分组：补拍并入原记录，同一事件只算一起。

    返回的事件按原记录 id 去重；代表记录优先取原记录本身，
    原记录不在候选集（如威胁类型不匹配）时取组内首条记录。
    """
    groups: dict[int, dict[str, Any]] = {}
    order: list[int] = []
    for patrol in patrols:
        root = resolve_root(rows_by_id, patrol)
        root_id = int(root["id"])
        if root_id not in groups:
            groups[root_id] = {"root_id": root_id, "members": []}
            order.append(root_id)
        groups[root_id]["members"].append(patrol)
    events = []
    for root_id in order:
        members = groups[root_id]["members"]
        representative = next((m for m in members if int(m["id"]) == root_id), members[0])
        events.append({"root_id": root_id, "representative": representative, "members": members})
    return events


def patrol_covers_segment(patrol: dict[str, Any], segment: str) -> bool:
    """巡护路线是否覆盖指定区段（双向包含，兼容「青海湖东岸」⊂「青海湖东岸草原」）。"""
    if segment == WHOLE_SCOPE:
        return True
    route = to_route(patrol)
    return bool(route) and (segment in route or route in segment)


def to_route(patrol: dict[str, Any]) -> str:
    return str(patrol.get("巡护路线", "")).strip()


def event_covers_segment(event: dict[str, Any], segment: str) -> bool:
    """事件内任一成员（原记录或补拍）的路线覆盖该区段即算覆盖。"""
    if segment == WHOLE_SCOPE:
        return True
    return any(patrol_covers_segment(member, segment) for member in event["members"])


def assessment_segment_valid(
    assessment: dict[str, Any],
    segment: str,
    patrol_rows: list[dict[str, Any]] | None = None,
) -> bool:
    """签发时该区段采用的巡护证据当前是否仍然有效。

    新口径：签发依据中的每起证据回溯到原记录，原记录须仍为已审阅，
    且去重后的独立事件数不低于签发门槛（高风险两起）。
    旧口径档案（无签发依据）：已签发即视为可用，区段按影响范围匹配。
    """
    rows = patrol_rows if patrol_rows is not None else store.rows("patrol_record")
    rows_by_id = {int(p["id"]): p for p in rows}
    basis = assessment.get("签发依据")
    if not basis:
        return segment in parse_segments(assessment.get("影响范围"))
    record = basis.get("segments", {}).get(segment)
    if record is None:
        return False
    required = 2 if str(assessment.get("威胁程度")) == "高" else 1
    roots: set[int] = set()
    for pid in record.get("证据", []):
        patrol = rows_by_id.get(int(pid))
        if patrol is None:
            return False
        root = resolve_root(rows_by_id, patrol)
        if root.get("status") != "已审阅":
            return False
        roots.add(int(root["id"]))
    return len(roots) >= required


def assessment_usable(
    assessment: dict[str, Any], patrol_rows: list[dict[str, Any]] | None = None
) -> bool:
    """评估是否仍有有效签发依据（宣教发布的前置条件）。"""
    basis = assessment.get("签发依据")
    if not basis:
        return assessment.get("status") == "已签发"
    return any(
        assessment_segment_valid(assessment, segment, patrol_rows)
        for segment in basis.get("segments", {})
    )
