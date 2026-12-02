import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
import secret_guard as sg  # noqa: E402

PW = "hunter" + "2pass"
TOKEN = "tok_" + "9f8a7b6c5d4e3f2a1b0c9d8e"


def redactor(known=None):
    return sg.Redactor(known or {}, set())


class KeyNameMaskingTest(unittest.TestCase):
    def test_masks_values_under_secret_looking_keys(self):
        obj = {"id": 7, "email": "a@b.co", "password": PW, "api_key": "abc123xyz",
               "client_secret": "s3cr3t", "password_hash": "$2b$12$abcdefghijklmnopqrstuv"}
        out = redactor().redact_structured(obj)
        self.assertEqual(out["id"], 7)
        self.assertEqual(out["email"], "a@b.co")
        self.assertEqual(out["password"], "«PASSWORD»")
        self.assertEqual(out["api_key"], "«API_KEY»")
        self.assertEqual(out["client_secret"], "«CLIENT_SECRET»")
        self.assertEqual(out["password_hash"], "«PASSWORD_HASH»")

    def test_walks_lists_and_nested_objects(self):
        obj = {"rows": [{"user": "x", "pwd": PW}, {"user": "y", "passphrase": PW}], "meta": {"auth_token": TOKEN}}
        out = redactor().redact_structured(obj)
        self.assertEqual(out["rows"][0]["pwd"], "«PWD»")
        self.assertEqual(out["rows"][1]["passphrase"], "«PASSPHRASE»")
        self.assertEqual(out["meta"]["auth_token"], "«AUTH_TOKEN»")
        self.assertEqual(out["rows"][0]["user"], "x")

    def test_does_not_mask_look_alikes(self):
        obj = {"max_tokens": 4096, "input_tokens": "1200", "token_count": 12, "key": "name",
               "primary_key": "id", "hash": "9fceb02d0ae598e95dc970b74767f19372d61af8",
               "password_required": True, "password": "", "api_key": None, "passwords_changed_at": "2026-01-01"}
        out = redactor().redact_structured(obj)
        self.assertEqual(out, obj)

    def test_name_value_pairs(self):
        obj = {"env": [{"name": "DATABASE_PASSWORD", "value": PW}, {"name": "LOG_LEVEL", "value": "debug"}]}
        out = redactor().redact_structured(obj)
        self.assertEqual(out["env"][0]["value"], "«DATABASE_PASSWORD»")
        self.assertEqual(out["env"][1]["value"], "debug")
        obj = {"key": "STRIPE_SECRET_KEY", "value": PW}
        self.assertEqual(redactor().redact_structured(obj)["value"], "«STRIPE_SECRET_KEY»")

    def test_json_inside_a_string_is_parsed(self):
        inner = json.dumps([{"login": "bob", "password": PW}])
        out = redactor().redact_structured([{"type": "text", "text": inner}])
        text = out[0]["text"]
        self.assertNotIn(PW, text)
        self.assertEqual(json.loads(text), [{"login": "bob", "password": "«PASSWORD»"}])
        self.assertEqual(out[0]["type"], "text")

    def test_pretty_json_string_stays_pretty(self):
        inner = json.dumps({"password": PW}, indent=2)
        text = redactor().redact_structured(inner)
        self.assertIn("\n", text)
        self.assertNotIn(PW, text)

    def test_known_values_and_formats_are_masked_in_any_string(self):
        r = redactor({"SERVICE_API_TOKEN": TOKEN})
        out = r.redact_structured({"note": f"use {TOKEN} now", "url": "postgres://u:" + PW + "@h/db"})
        self.assertEqual(out["note"], "use «SERVICE_API_TOKEN» now")
        self.assertIn("«URL_PASSWORD»", out["url"])

    def test_plain_text_key_value_only_when_asked(self):
        text = f"host: db\npassword: {PW}\nuser: app\n"
        r = redactor()
        self.assertEqual(r.redact_structured(text), text)
        out = r.redact_structured(text, kv_text=True)
        self.assertEqual(out, "host: db\npassword: «PASSWORD»\nuser: app\n")

    def test_kv_text_leaves_code_and_references_alone(self):
        text = "password: <%= ENV['DB_PASSWORD'] %>\npassword: ${DB_PASSWORD}\npassword = params[:password]\npassword: changeme\n"
        self.assertEqual(redactor().redact_structured(text, kv_text=True), text)

    def test_kv_text_handles_quotes_and_equals(self):
        text = f'PASSWORD="{PW}"\n  "passwd": "{PW}",\ndb_password={PW}\n'
        out = redactor().redact_structured(text, kv_text=True)
        self.assertNotIn(PW, out)
        self.assertEqual(out.count("«"), 3)

    def test_already_masked_is_stable(self):
        obj = {"password": "«PASSWORD»"}
        self.assertEqual(redactor().redact_structured(obj), obj)

    def test_unchanged_input_is_equal(self):
        obj = {"a": [1, 2, {"b": "plain"}], "c": "text"}
        self.assertEqual(redactor().redact_structured(obj), obj)

    def test_allowlist_values_are_kept(self):
        r = sg.Redactor({}, {"keepme123"})
        self.assertEqual(r.redact_structured({"password": "keepme123"}), {"password": "keepme123"})


if __name__ == "__main__":
    unittest.main()
