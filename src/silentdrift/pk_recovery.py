"""Formal Primary-Key Recovery & Evidential-Tier Adjudication Engine (v0.3.0).

Models int-to-DDMMYY date-cast key destruction (such as Sales_February_2019's
9,905 NULL + 2,081 mangled date Order_IDs) as a constrained monotonic sequence
decoding problem with strict 3-Tier Evidential Adjudication:
  - TIER_1_DETERMINISTIC : Zero-slack unique monotonic proof between surviving anchors.
  - TIER_2_PROBABILISTIC : Bounded positive slack with calibrated confidence score.
  - TIER_3_HARD_REFUSAL  : Open boundary span or anchor inversion (e.g. heap page swap);
                           refuses to fabricate a key and emits a conflict witness.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass
from typing import Any

from silentdrift.firewall import (
    TIER_1_DETERMINISTIC,
    TIER_2_PROBABILISTIC,
    TIER_3_HARD_REFUSAL,
)


@dataclass(frozen=True)
class AdjudicatedKey:
    row_index: int
    raw_value: str | None
    recovered_id: int | None
    tier: str
    confidence: float
    slack: int | None
    witness: str


@dataclass(frozen=True)
class RecoverySummary:
    total_rows: int
    anchor_rows: int
    tier1_deterministic: int
    tier2_probabilistic: int
    tier3_hard_refusal: int
    adjudications: list[AdjudicatedKey]


def invert_ddmmyy_date(val: str | datetime.date | None) -> int | None:
    """Bijectively invert a DDMMYY-coerced SQL date back to its 6-digit integer Order_ID."""
    if val is None:
        return None
    if isinstance(val, datetime.date):
        d = val
    else:
        s = str(val).strip()
        if not s:
            return None
        # Already an intact integer?
        if s.isascii() and s.isdigit():
            return int(s)
        try:
            d = datetime.date.fromisoformat(s[:10])
        except ValueError:
            return None
    return d.day * 10000 + d.month * 100 + (d.year % 100)


def is_valid_ddmmyy_int(order_id: int) -> bool:
    """Return True iff the 6-digit integer would parse as a valid DDMMYY SQL date."""
    if order_id < 0 or order_id > 999_999:
        return False
    s = f"{order_id:06d}"
    dd, mm, yy = int(s[0:2]), int(s[2:4]), int(s[4:6])
    year = 2000 + yy if yy <= 49 else 1900 + yy
    try:
        datetime.date(year, mm, dd)
        return True
    except ValueError:
        return False


def recover_primary_keys(
    rows: list[dict[str, Any]],
    id_col: str = "Order_ID",
    date_col: str = "Order_Date",
    address_col: str = "Purchase_Address",
    max_probabilistic_slack: int = 3,
) -> RecoverySummary:
    """Recover destroyed monotonic primary keys with formal 3-tier evidential adjudication."""
    n = len(rows)
    if n == 0:
        return RecoverySummary(0, 0, 0, 0, 0, [])

    # 1. Identify anchor pins from surviving DDMMYY dates (or intact ints)
    anchors: dict[int, int] = {}
    raw_vals: list[str | None] = []
    for i, r in enumerate(rows):
        rv = r.get(id_col)
        raw_str = None if rv is None or str(rv).strip() == "" else str(rv).strip()
        raw_vals.append(raw_str)
        inv = invert_ddmmyy_date(raw_str)
        if inv is not None:
            anchors[i] = inv

    # 2. Identify multi-item basket ties: adjacent rows sharing exact (date, address) have step = 0
    is_basket_tie = [False] * n
    for i in range(1, n):
        d_cur, a_cur = rows[i].get(date_col), rows[i].get(address_col)
        d_prev, a_prev = rows[i - 1].get(date_col), rows[i - 1].get(address_col)
        if d_cur and a_cur and d_cur == d_prev and a_cur == a_prev:
            is_basket_tie[i] = True

    sorted_anchor_idxs = sorted(anchors.keys())
    adjudications: list[AdjudicatedKey | None] = [None] * n

    # Mark exact anchors first (subject to inversion check across intervals)
    for idx in sorted_anchor_idxs:
        adjudications[idx] = AdjudicatedKey(
            row_index=idx,
            raw_value=raw_vals[idx],
            recovered_id=anchors[idx],
            tier=TIER_1_DETERMINISTIC,
            confidence=1.0,
            slack=0,
            witness="exact_ddmmyy_bijection_anchor",
        )

    # 3. Open boundary spans before first anchor and after last anchor -> TIER_3_HARD_REFUSAL
    if not sorted_anchor_idxs:
        for i in range(n):
            adjudications[i] = AdjudicatedKey(
                i, raw_vals[i], None, TIER_3_HARD_REFUSAL, 0.0, None, "no_surviving_anchors"
            )
    else:
        first_a, last_a = sorted_anchor_idxs[0], sorted_anchor_idxs[-1]
        for i in range(0, first_a):
            adjudications[i] = AdjudicatedKey(
                i, raw_vals[i], None, TIER_3_HARD_REFUSAL, 0.0, None, "open_leading_boundary_span"
            )
        for i in range(last_a + 1, n):
            adjudications[i] = AdjudicatedKey(
                i, raw_vals[i], None, TIER_3_HARD_REFUSAL, 0.0, None, "open_trailing_boundary_span"
            )

        # 4. Solve each anchor-bounded interval [L, R]
        invalidated_anchors: set[int] = set()
        max_valid_anchor_id: int | None = None
        for k in range(len(sorted_anchor_idxs) - 1):
            L = sorted_anchor_idxs[k]
            R = sorted_anchor_idxs[k + 1]
            a_L, a_R = anchors[L], anchors[R]
            delta_id = a_R - a_L
            # Nominal step count = number of non-basket transitions from L+1..R
            nominal_steps = sum(0 if is_basket_tie[j] else 1 for j in range(L + 1, R + 1))
            slack = delta_id - nominal_steps

            # Conflict: anchor inversion (page swap), negative delta, or invalidated left anchor -> HARD REFUSAL
            if (
                delta_id < 0
                or slack < 0
                or L in invalidated_anchors
                or (max_valid_anchor_id is not None and a_L < max_valid_anchor_id)
            ):
                conflict_msg = (
                    f"anchor_inversion_or_negative_slack(a_L={a_L},a_R={a_R},steps={nominal_steps},slack={slack})"
                )
                for j in range(L + 1, R):
                    adjudications[j] = AdjudicatedKey(
                        j, raw_vals[j], None, TIER_3_HARD_REFUSAL, 0.0, slack, conflict_msg
                    )
                if delta_id < 0:
                    invalidated_anchors.add(L)
                    invalidated_anchors.add(R)
                    if max_valid_anchor_id is None or a_L > max_valid_anchor_id:
                        max_valid_anchor_id = a_L
                    adjudications[L] = AdjudicatedKey(
                        L, raw_vals[L], None, TIER_3_HARD_REFUSAL, 0.0, slack, conflict_msg
                    )
                    adjudications[R] = AdjudicatedKey(
                        R, raw_vals[R], None, TIER_3_HARD_REFUSAL, 0.0, slack, conflict_msg
                    )
                    if k > 0:
                        prev_L = sorted_anchor_idxs[k - 1]
                        for j in range(prev_L + 1, L):
                            adjudications[j] = AdjudicatedKey(
                                j,
                                raw_vals[j],
                                None,
                                TIER_3_HARD_REFUSAL,
                                0.0,
                                slack,
                                f"invalidated_right_anchor:{conflict_msg}",
                            )
                elif L in invalidated_anchors or (max_valid_anchor_id is not None and a_L < max_valid_anchor_id):
                    if max_valid_anchor_id is not None and a_R < max_valid_anchor_id:
                        invalidated_anchors.add(R)
                        adjudications[R] = AdjudicatedKey(
                            R, raw_vals[R], None, TIER_3_HARD_REFUSAL, 0.0, slack, conflict_msg
                        )
                continue

            if max_valid_anchor_id is None or a_R > max_valid_anchor_id:
                max_valid_anchor_id = a_R

            if slack == 0:
                # Zero-slack unique monotonic proof -> verify DDMMYY exclusion constraint on NULL rows
                cur_id = a_L
                exclusion_conflict = False
                proposed: list[tuple[int, int]] = []
                for j in range(L + 1, R):
                    if not is_basket_tie[j]:
                        cur_id += 1
                    if raw_vals[j] is None and is_valid_ddmmyy_int(cur_id):
                        exclusion_conflict = True
                        break
                    proposed.append((j, cur_id))

                if exclusion_conflict:
                    for j in range(L + 1, R):
                        adjudications[j] = AdjudicatedKey(
                            j, raw_vals[j], None, TIER_3_HARD_REFUSAL, 0.0, 0, "ddmmyy_exclusion_contradiction"
                        )
                else:
                    for j, rec_id in proposed:
                        adjudications[j] = AdjudicatedKey(
                            j, raw_vals[j], rec_id, TIER_1_DETERMINISTIC, 1.0, 0, f"zero_slack_unique_proof[{L},{R}]"
                        )
            elif 0 < slack <= max_probabilistic_slack:
                # Bounded slack -> TIER_2_PROBABILISTIC with calibrated confidence
                span_len = max(R - L - 1, 1)
                conf = round(max(0.25, 1.0 - (slack / (span_len + slack + 1.0))), 4)
                cur_id = a_L
                for j in range(L + 1, R):
                    if not is_basket_tie[j]:
                        cur_id += 1
                    adjudications[j] = AdjudicatedKey(
                        j,
                        raw_vals[j],
                        cur_id,
                        TIER_2_PROBABILISTIC,
                        conf,
                        slack,
                        f"bounded_slack_probabilistic(slack={slack},span=[{L},{R}])",
                    )
            else:
                # Unbounded / excessive slack -> TIER_3_HARD_REFUSAL
                for j in range(L + 1, R):
                    adjudications[j] = AdjudicatedKey(
                        j,
                        raw_vals[j],
                        None,
                        TIER_3_HARD_REFUSAL,
                        0.0,
                        slack,
                        f"excessive_slack_refusal(slack={slack}>{max_probabilistic_slack})",
                    )

    final_list = [a for a in adjudications if a is not None]
    return RecoverySummary(
        total_rows=n,
        anchor_rows=len(sorted_anchor_idxs),
        tier1_deterministic=sum(1 for a in final_list if a.tier == TIER_1_DETERMINISTIC),
        tier2_probabilistic=sum(1 for a in final_list if a.tier == TIER_2_PROBABILISTIC),
        tier3_hard_refusal=sum(1 for a in final_list if a.tier == TIER_3_HARD_REFUSAL),
        adjudications=final_list,
    )
