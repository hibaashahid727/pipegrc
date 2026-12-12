from app.grc.scorer import load_mapping
from app.pipeline import IMPLEMENTED_RULES

FRAMEWORKS = {"NIST", "ISO", "PISF", "COBIT"}


def test_every_implemented_rule_is_mapped_to_all_four_frameworks():
    # Mapping coverage KPI: every rule must map to NIST, ISO, PISF, and COBIT.
    rules = load_mapping()["rules"]
    for rule_id in IMPLEMENTED_RULES:
        assert rule_id in rules, f"{rule_id} has no mapping"
        controls = rules[rule_id]["controls"]
        assert set(controls) == FRAMEWORKS, f"{rule_id} maps to {set(controls)}"
        for framework, ids in controls.items():
            assert ids, f"{rule_id} has no {framework} controls"


def test_every_cobit_control_has_a_process_name():
    mapping = load_mapping()
    names = mapping["cobit_process_names"]
    for rule_id, rule in mapping["rules"].items():
        for process_id in rule["controls"]["COBIT"]:
            assert names.get(process_id), f"{rule_id}: {process_id} has no name"