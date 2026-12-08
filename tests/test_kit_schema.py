from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from exposure_kit import model
from exposure_kit.schema import load_schema, validate

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "plan-minimal.json"


def minimal_plan() -> dict:
    return json.loads(FIXTURE.read_text())


class ExposurePlanSchemaTests(unittest.TestCase):
    def setUp(self):
        self.schema = load_schema()
        self.plan = minimal_plan()

    def test_minimal_plan_is_valid(self):
        self.assertEqual(validate(self.plan, self.schema), [])

    def test_unknown_verdict_rejected(self):
        self.plan["items"][0]["installs"][0]["verdict"] = "safe"
        errors = validate(self.plan, self.schema)
        self.assertEqual(len(errors), 1)
        self.assertIn("verdict", errors[0])

    def test_missing_kit_version_rejected(self):
        del self.plan["skill"]["kit_version"]
        errors = validate(self.plan, self.schema)
        self.assertEqual(len(errors), 1)
        self.assertIn("kit_version", errors[0])

    def test_v1_field_rejected(self):
        self.plan["items"][0]["php_installs"] = []
        errors = validate(self.plan, self.schema)
        self.assertTrue(any("php_installs" in e for e in errors), errors)

    def test_renamed_flag_rejected(self):
        flags = self.plan["items"][0]["flags"]
        flags["serves_web"] = flags.pop("serves_requests")
        errors = validate(self.plan, self.schema)
        self.assertTrue(any("serves_web" in e for e in errors), errors)
        self.assertTrue(any("serves_requests" in e for e in errors), errors)

    def test_schema_version_must_be_2_0(self):
        self.plan["schema_version"] = "1.0"
        errors = validate(self.plan, self.schema)
        self.assertEqual(len(errors), 1)
        self.assertIn("schema_version", errors[0])

    def test_unknown_confidence_rejected(self):
        self.plan["items"][0]["installs"][0]["confidence"] = "certain"
        errors = validate(self.plan, self.schema)
        self.assertTrue(any("confidence" in e for e in errors), errors)

    def test_next_step_is_optional_on_ranked_items(self):
        self.assertNotIn("next_step", self.plan["items"][0])
        self.assertIn("next_step", self.plan["verify_first"][0])
        del self.plan["verify_first"][0]["next_step"]
        self.assertEqual(validate(self.plan, self.schema), [])

    def test_nullable_fields_accept_null(self):
        entry = self.plan["verify_first"][0]
        self.assertIsNone(entry["rank"])
        self.assertIsNone(entry["action"])
        self.assertIsNone(entry["fix_target"])
        self.assertIsNone(entry["flags"]["unpatched_scan"])
        self.assertIsNone(self.plan["components"][0]["exploitation"]["kev"])

    def test_unknown_top_level_field_rejected(self):
        self.plan["extra"] = 1
        self.assertTrue(any("extra" in e for e in validate(self.plan, self.schema)))

    def test_missing_handoff_field_rejected(self):
        del self.plan["handoffs"][0]["asset_ids"]
        self.assertTrue(any("asset_ids" in e for e in validate(self.plan, self.schema)))

    def test_handoff_asset_ids_documented_as_plan_keys(self):
        # M2: the field holds items[].key values, not always Tenable asset IDs.
        description = (self.schema["$defs"]["handoff"]["properties"]["asset_ids"]
                       ["description"])
        self.assertIn("Plan keys", description)
        self.assertIn("items[].key", description)

    def test_schema_verdict_enum_matches_model(self):
        install = self.schema["$defs"]["install"]["properties"]
        self.assertEqual(set(install["verdict"]["enum"]), set(model.VERDICTS))
        self.assertEqual(
            len(install["verdict"]["enum"]), len(model.VERDICTS), "no duplicates"
        )
        by_verdict = self.schema["properties"]["coverage"]["properties"]["by_verdict"]
        self.assertEqual(set(by_verdict["properties"]), set(model.VERDICTS))
        self.assertEqual(set(by_verdict["required"]), set(model.VERDICTS))

    def test_schema_confidence_enum_matches_model(self):
        install = self.schema["$defs"]["install"]["properties"]
        self.assertEqual(set(install["confidence"]["enum"]), set(model.CONFIDENCE))


class ValidatorTests(unittest.TestCase):
    def test_validator_supports_const(self):
        schema = {"type": "object", "properties": {"v": {"const": "2.0"}}}
        self.assertEqual(validate({"v": "2.0"}, schema), [])
        errors = validate({"v": "1.0"}, schema)
        self.assertEqual(len(errors), 1)
        self.assertIn("$.v", errors[0])

    def test_const_does_not_equate_bool_and_int(self):
        self.assertEqual(len(validate(True, {"const": 1})), 1)
        self.assertEqual(validate(1, {"const": 1}), [])

    def test_type_union_and_null(self):
        schema = {"type": ["boolean", "null"]}
        self.assertEqual(validate(None, schema), [])
        self.assertEqual(validate(True, schema), [])
        self.assertEqual(len(validate("x", schema)), 1)

    def test_bool_is_not_integer(self):
        self.assertEqual(len(validate(True, {"type": "integer"})), 1)

    def test_additional_properties_schema(self):
        schema = {"type": "object", "additionalProperties": {"type": "integer"}}
        self.assertEqual(validate({"a": 1}, schema), [])
        self.assertEqual(len(validate({"a": "x"}, schema)), 1)

    def test_ref_resolves_defs(self):
        schema = {"$defs": {"s": {"type": "string"}}, "items": {"$ref": "#/$defs/s"}}
        self.assertEqual(validate(["a"], schema), [])
        self.assertEqual(len(validate([1], schema)), 1)

    def test_load_schema_reads_kit_schema_file(self):
        schema = load_schema()
        self.assertEqual(schema["properties"]["schema_version"]["const"], "2.0")


if __name__ == "__main__":
    unittest.main()
