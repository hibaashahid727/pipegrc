import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.pipeline import scan_file

LABELS = Path(__file__).resolve().parent / "labelled"
RULES = ["R1", "R2", "R3", "R4", "R5", "R6", "R7"]


def precision_recall(tp, fp, fn):
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    return precision, recall


def fmt(value):
    return "n/a" if value is None else f"{value:.0%}"


def main():
    expected = json.loads((LABELS / "expected.json").read_text(encoding="utf-8-sig"))
    counts = {rule: {"tp": 0, "fp": 0, "fn": 0} for rule in RULES}
    for name, items in expected.items():
        found = scan_file(LABELS / name)["findings"]
        want = {(item["rule"], item["location"]) for item in items}
        got = {(f["rule"], f["location"]) for f in found}
        for rule in RULES:
            want_rule = {p for p in want if p[0] == rule}
            got_rule = {p for p in got if p[0] == rule}
            counts[rule]["tp"] += len(want_rule & got_rule)
            counts[rule]["fp"] += len(got_rule - want_rule)
            counts[rule]["fn"] += len(want_rule - got_rule)
    print("Rule  TP  FP  FN  Precision  Recall")
    for rule in RULES:
        c = counts[rule]
        p, r = precision_recall(c["tp"], c["fp"], c["fn"])
        print(rule, c["tp"], c["fp"], c["fn"], fmt(p), fmt(r))


if __name__ == "__main__":
    main()
