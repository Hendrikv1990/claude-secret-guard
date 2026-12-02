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


RAND32 = "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4Z"  # 32 mixed-case alphanumerics, all distinct


class GeneratedKeyTest(unittest.TestCase):
    """Keys shaped like the api-key skill makes them: <prefix>_<32 random alphanumerics>."""

    def test_masks_prefixed_random_keys(self):
        for key in [f"crm_api_{RAND32}", f"glcrm_make_{RAND32}", f"nhcapi_powerbi_live_{RAND32}", f"acme_{RAND32}"]:
            out = redactor().redact(f"use {key} here")
            self.assertEqual(out, "use «API_KEY» here", key)

    def test_masks_inside_json_and_urls(self):
        out = redactor().redact(f'{{"k": "crm_api_{RAND32}"}} and ?key=crm_api_{RAND32}&x=1')
        self.assertNotIn(RAND32, out)

    def test_leaves_lookalikes_alone(self):
        for text in [
            "user_session_" + "0123456789abcdef" * 2,        # hex, no upper case: a hash or id
            "cache_" + "abcdefghijklmnopqrstuvwxyz012345",     # no upper case
            "cache_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345",     # no lower case
            "cache_" + "AbCdEfGhIjKlMnOpQrStUvWxYzAbCdEf",     # no digit
            "my_function_name_here",
            "build_" + RAND32 + "X",                           # 33 chars: not this shape
            "build_" + RAND32[:31],                            # 31 chars
            "sha256_" + "a" * 32,
            "Crm_api_" + RAND32,                               # prefix must be lowercase
        ]:
            self.assertEqual(redactor().redact(text), text, text)

    def test_allowlist_wins(self):
        key = f"crm_api_{RAND32}"
        r = sg.Redactor({}, {key})
        self.assertEqual(r.redact(key), key)

    def test_mcp_and_structured_output_masks_it_too(self):
        out = redactor().redact_structured({"note": f"token crm_api_{RAND32}"})
        self.assertEqual(out["note"], "token «API_KEY»")


class GenericTokenTest(unittest.TestCase):
    """Any standalone token that looks like a random secret is masked, even with no known shape."""

    POSITIVE = [
        "Zq81" + "xPv02LmNa7Rt5Ywq",                                  # 20 chars
        "k3J9xQ2mP7vL5nR8tY1wZ4bC6dF0gH2jK9sA3eU7",                   # 40 chars, no separators
        "Qx7_Lm2-Pv9Rt4Yw8Zk1Nb5Ca3Dd6Fe",                           # with _ and -
        "R7tKq2Vw9XzL4mNp8BcD3fGh5JsA6uYe1oI0WxQ2zT4v",                # 44 chars
        "9X2kLm7QpR4tVw8ZnB3cD5fG6hJ1sA0yUe",                         # starts with a digit
    ]
    NEGATIVE = [
        "9fceb02d0ae598e95dc970b74767f19372d61af8",                    # git sha
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # sha256
        "123e4567-e89b-12d3-a456-426614174000",                        # uuid
        "getUserAccountSettingsHandler2",                              # camelCase identifier
        "fix-secret-guard-prompt-hook-1",                              # branch slug
        "test_structured_masking_for_mcp_v2",                          # snake_case name
        "release-2026-12-02-hotfix-build-4471",                        # release tag
        "SERVICE_API_TOKEN_STAGING_2",                                 # env var name
        "internationalization2",                                       # long word
        "ThisIsALongSentenceWithoutSpaces",                            # no digit
        "claude-secret-guard-mcp-masking-2026",                        # slug
        "11111111111111111111",                                        # digits only
    ]

    def test_masks_random_looking_tokens(self):
        for tok in self.POSITIVE:
            self.assertEqual(redactor().redact(f"value is {tok} ok"), "value is «SECRET» ok", tok)

    def test_leaves_ordinary_tokens_alone(self):
        for tok in self.NEGATIVE:
            text = f"see {tok} here"
            self.assertEqual(redactor().redact(text), text, tok)

    def test_paths_urls_and_file_names_are_not_tokens(self):
        for text in [
            "/Users/someone/Projects/" + self.POSITIVE[0] + "/file",
            "https://example.com/files/" + self.POSITIVE[0],
            "./" + self.POSITIVE[0],
            self.POSITIVE[0] + ".json",
            "obj." + self.POSITIVE[0],
            "sha512-" + self.POSITIVE[1] + "+abc/def==",
        ]:
            self.assertEqual(redactor().redact(text), text, text)

    def test_identifier_values_are_not_secrets(self):
        ident = self.POSITIVE[0]
        for text in [
            f'{{"eventId": "{ident}"}}', f'{{"id": "{ident}"}}', f"project_id={ident}", f"uuid: {ident}",
            f'<tr class="{ident}">', f'<div className="{ident}">', f"ref: {ident}", f'"etag": "{ident}"',
            f"commit {ident}"[:0] + f"revision: {ident}",
            "01K" + "ARZ3NDEKTSV4RRFFQ69G5FA",            # ULID (26 chars, Crockford base32)
        ]:
            self.assertEqual(redactor().redact(text), text, text)
        # ...but the same token under a secret-looking or neutral key is still masked
        for text in [f'{{"note": "{ident}"}}', f"value: {ident}", f"auth: {ident}"]:
            self.assertIn("«SECRET»", redactor().redact(text), text)

    def test_after_assignment_and_quotes(self):
        for text in [f"KEY={self.POSITIVE[0]}", f'"k": "{self.POSITIVE[1]}"', f"token: {self.POSITIVE[2]}"]:
            out = redactor().redact(text)
            self.assertIn("«", out, text)
            self.assertNotIn(self.POSITIVE[0], out)

    def test_existing_labels_are_stable(self):
        text = "x «SERVICE_API_TOKEN_STAGING_2» y"
        self.assertEqual(redactor().redact(text), text)

    def test_can_be_switched_off(self):
        r = redactor()
        r.generic = False
        text = f"value is {self.POSITIVE[0]}"
        self.assertEqual(r.redact(text), text)

    def test_allowlist_wins(self):
        r = sg.Redactor({}, {self.POSITIVE[0]})
        self.assertEqual(r.redact(self.POSITIVE[0]), self.POSITIVE[0])


class NeonResultsTest(unittest.TestCase):
    """What Neon-style database MCP tools hand back."""

    PW = "Zq81" + "xPv02LmNa7Rt5Ywq"

    def masked_text(self, obj, **kw):
        """Run a result the way the hook sees it: a JSON document inside a text content block."""
        blocks = [{"type": "text", "text": json.dumps(obj)}]
        return json.dumps(redactor().redact_structured(blocks, kv_text=True, **kw))

    def test_connection_uris_and_parameters(self):
        uri = f"postgresql://app:{self.PW}@ep-cool-123.eu-central-1.aws.neon.tech/neondb?sslmode=require"
        obj = {"project": {"id": "cool-123"}, "connection_uris": [{
            "connection_uri": uri,
            "connection_parameters": {"role": "app", "password": self.PW, "host": "ep-cool-123", "database": "neondb"}}]}
        out = self.masked_text(obj)
        self.assertNotIn(self.PW, out)
        for kept in ("ep-cool-123.eu-central-1.aws.neon.tech", "neondb", '"role\\": \\"app', "cool-123"):
            self.assertIn(kept, out.replace('\\"', '\\"'))

    def test_role_and_credential_secrets(self):
        for obj in [{"role": {"name": "app", "password": self.PW}},
                    {"client_id": "abc", "client_secret": self.PW},
                    {"secret": self.PW}, {"credential": {"id": "c1", "api_key": self.PW}}]:
            out = self.masked_text(obj)
            self.assertNotIn(self.PW, out, obj)

    def test_client_id_is_kept(self):
        out = self.masked_text({"client_id": "abc-client", "client_secret": self.PW})
        self.assertIn("abc-client", out)

    def test_presigned_url_signature_is_masked(self):
        sig = "9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a"
        url = ("https://bucket.s3.amazonaws.com/f.png?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=300"
               f"&X-Amz-Signature={sig}&X-Amz-SignedHeaders=host")
        out = redactor().redact(f"url {url} ok")
        self.assertNotIn(sig, out)
        self.assertIn("X-Amz-Expires=300", out)
        self.assertIn("X-Amz-SignedHeaders=host", out)
        self.assertIn("https://bucket.s3.amazonaws.com/f.png", out)

    def test_url_query_secret_params(self):
        for q in ["?api_key=abcdef123456", "?access_token=abcdef123456", "&token=abcdef123456", "?key=abcdef123456"]:
            out = redactor().redact("https://x.io/api" + q)
            self.assertNotIn("abcdef123456", out, q)
        for q in ["?sort_key=created_at", "?page=2&per_page=100", "?key=short", "?token={token}", "?key=$KEY_VALUE"]:
            self.assertEqual(redactor().redact("https://x.io/api" + q), "https://x.io/api" + q, q)

    def test_sql_text_with_password_literals(self):
        for sql in ["ALTER ROLE app WITH PASSWORD 'hunter2pass'", "CREATE USER bob PASSWORD 'hunter2pass'",
                    "CREATE ROLE x LOGIN ENCRYPTED PASSWORD 'hunter2pass'",
                    "UPDATE users SET password = crypt('hunter2pass', gen_salt('bf'))"]:
            out = redactor().redact(f"slow query: {sql};")
            self.assertNotIn("hunter2pass", out, sql)
        out = redactor().redact("ALTER ROLE app PASSWORD NULL; ALTER ROLE b PASSWORD 'changeme'")
        self.assertEqual(out, "ALTER ROLE app PASSWORD NULL; ALTER ROLE b PASSWORD 'changeme'")
        self.assertEqual(redactor().redact("ALTER ROLE a PASSWORD 'hunter2pass'"), "ALTER ROLE a PASSWORD '«SQL_PASSWORD»'")

    def test_password_hash_formats(self):
        hashes = [
            "SCRAM-SHA-256$4096:c2FsdHNhbHRzYWx0c2FsdA==$c3RvcmVka2V5c3RvcmVka2V5c3RvcmVka2V5MTI=:c2VydmVya2V5c2VydmVya2V5c2VydmVya2V5MTI=",
            "$2b$12$" + "abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"[:53],
            "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHRzb21lc2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g",
            "pbkdf2_sha256$600000$saltsalt$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g=",
        ]
        for h in hashes:
            out = redactor().redact(f"stored: {h} end")
            self.assertEqual(out, "stored: «PASSWORD_HASH» end", h)

    def test_positional_rows(self):
        obj = {"columns": ["id", "email", "password_digest", "api_token"],
               "rows": [[1, "a@b.co", "x" * 12, "tok-abc12345"], [2, "c@d.co", "y" * 12, "tok-def67890"]]}
        out = redactor().redact_structured(obj)
        self.assertEqual(out["rows"][0], [1, "a@b.co", "«PASSWORD_DIGEST»", "«API_TOKEN»"])
        self.assertEqual(out["rows"][1][1], "c@d.co")
        obj = {"fields": [{"name": "id"}, {"name": "secret"}], "rows": [[1, "s3cr3t-value"]]}
        self.assertEqual(redactor().redact_structured(obj)["rows"], [[1, "«SECRET»"]])

    def test_pagination_tokens_are_not_secrets(self):
        obj = {"nextPageToken": "CiAKGjBpNDd2Nmp2Zml2cXRwYjBpOXA", "next_page_token": "abc123def456", "syncToken": "x1y2z3w4v5",
               "page_token": "tok12345678", "continuation_token": "cont1234567", "cursor": "cur12345678", "next_token": "nt123456789"}
        self.assertEqual(redactor().redact_structured(obj), obj)
        out = redactor().redact_structured({"access_token": "abc123def456", "refresh_token": "abc123def456"})
        self.assertEqual(out, {"access_token": "«ACCESS_TOKEN»", "refresh_token": "«REFRESH_TOKEN»"})

    def test_ids_inside_parsed_json_are_kept(self):
        ident = "Zq81" + "xPv02LmNa7Rt5Ywq"
        blocks = [{"type": "text", "text": json.dumps({"items": [
            {"id": ident, "eventId": ident, "recurringEventId": ident, "etag": ident, "ids": [ident, ident]},
            {"note": ident}]})}]
        out = json.loads(redactor().redact_structured(blocks, kv_text=True)[0]["text"])
        first, second = out["items"]
        self.assertEqual(first, {"id": ident, "eventId": ident, "recurringEventId": ident, "etag": ident,
                                 "ids": [ident, ident]})
        self.assertEqual(second, {"note": "«SECRET»"})

    def test_log_lines(self):
        text = "2026-12-02 ERROR login failed password=hunter2pass user=bob\nAuthorization: Bearer Zq81xPv02LmNa7Rt5Ywq"
        out = redactor().redact_structured(text, kv_text=True)
        self.assertNotIn("hunter2pass", out)
        self.assertNotIn("Zq81xPv02LmNa7Rt5Ywq", out)
        self.assertIn("user=bob", out)


class PromptContextTest(unittest.TestCase):
    """In prompts, 'my api key is X' / 'password: X' is a secret even when X has no recognisable shape."""

    def masked(self, text):
        return redactor().redact_prompt(text) != text

    def test_flags_values_after_secret_words(self):
        for text in [
            "my password is hunter2pass",
            "password: hunter2pass",
            "the api key is 0123456789abcdef0123456789abcdef",
            "token=abc12345def",
            "use secret: s3cr3t-value!",
            "passphrase = correct-horse-9",
            "DB password is P@ssw0rd!x",
            "api_key: 0123456789abcdef",
        ]:
            self.assertTrue(self.masked(text), text)

    def test_leaves_normal_sentences_alone(self):
        for text in [
            "the password is required",
            "the token is expired",
            "api key is configured",
            "password: changeme",
            "what does the secret do",
            "token: string",
            "the password reset flow is broken",
            "password is in the .env file",
            "commit 9fceb02d0ae598e95dc970b74767f19372d61af8 broke it",
            "how do I rotate the api key?",
            "api key: $API_KEY",
            "password = params[:password]",
        ]:
            self.assertFalse(self.masked(text), text)

    def test_value_is_replaced_not_the_sentence(self):
        out = redactor().redact_prompt("my password is hunter2pass, thanks")
        self.assertEqual(out, "my password is «PASSWORD», thanks")


if __name__ == "__main__":
    unittest.main()
