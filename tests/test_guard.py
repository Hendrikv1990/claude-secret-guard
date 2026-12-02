import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
import guard  # noqa: E402

GUARD = os.path.join(HERE, "..", "hooks", "guard.py")
FAKE_TOKEN = "tok_" + "9f8a7b6c5d4e3f2a1b0c9d8e"


def run_hook(event, payload, env=None):
    full_env = dict(os.environ, **(env or {}))
    p = subprocess.run(
        [sys.executable, GUARD, event], input=json.dumps(payload),
        capture_output=True, text=True, env=full_env,
    )
    return p.returncode, (json.loads(p.stdout) if p.stdout.strip() else None), p.stderr


class BashRulesTest(unittest.TestCase):
    def blocked(self, cmd):
        return guard.bash_block_reason(cmd) is not None

    def test_blocks_dumping_secret_files(self):
        for cmd in ["cat .env", "head -5 apps/web/.env.production", "less config/master.key",
                    "cat .env | grep TOKEN", "cd x && cat ~/.ssh/id_rsa"]:
            self.assertTrue(self.blocked(cmd), cmd)

    def test_allows_example_files_and_sourcing(self):
        for cmd in ["cat .env.example", "set -a; source .env; set +a; bin/rails db:migrate",
                    "grep -c '' .env", "cat README.md"]:
            self.assertFalse(self.blocked(cmd), cmd)

    def test_blocks_full_environment_dumps(self):
        for cmd in ["env", "printenv", "env | sort", "export -p", "set"]:
            self.assertTrue(self.blocked(cmd), cmd)

    def test_allows_env_with_arguments(self):
        for cmd in ["env RAILS_ENV=test bundle exec rspec", "printenv HOME", "set -e"]:
            self.assertFalse(self.blocked(cmd), cmd)

    def test_heroku_config(self):
        self.assertTrue(self.blocked("heroku config -a myapp"))
        self.assertTrue(self.blocked("heroku config:get API_KEY -a myapp"))
        self.assertFalse(self.blocked("heroku config -a myapp --json | jq -r 'keys[]'"))
        self.assertFalse(self.blocked('K=$(heroku config:get API_KEY -a myapp) ./run.sh'))
        self.assertFalse(self.blocked("heroku config:set FOO=bar -a myapp"))

    def test_echoing_secret_variables(self):
        self.assertTrue(self.blocked('echo "$SERVICE_API_TOKEN"'))
        self.assertTrue(self.blocked("printf '%s' ${DB_PASSWORD}"))
        self.assertFalse(self.blocked('echo "${#SERVICE_API_TOKEN}"'))
        self.assertFalse(self.blocked('echo "$HOME $RAILS_ENV"'))

    def test_protects_the_off_switch_and_config(self):
        self.assertTrue(self.blocked("touch ~/.claude/secret-guard-off"))
        self.assertTrue(self.blocked("echo x >> ~/.config/secret-guard/allow"))

    def test_blocks_inline_passwords(self):
        for cmd in ["PGPASSWORD=hunter2pass psql -h db -U app", "export DB_PASSWORD=hunter2pass",
                    "MYSQL_PWD='hunter2pass' mysql -u root", "mysql -u root -phunter2pass app",
                    "mysqldump --password=hunter2pass app", "az login --password hunter2pass",
                    "sshpass -p hunter2pass ssh host", "curl -u admin:hunter2pass https://x.io",
                    "curl --user admin:hunter2pass https://x.io", "redis-cli -a hunter2pass ping",
                    "API_TOKEN=abcd1234efgh ./run.sh", "cd x && PGPASSWORD=hunter2pass psql"]:
            self.assertTrue(self.blocked(cmd), cmd)

    def test_allows_password_references_and_prompts(self):
        for cmd in ["PGPASSWORD=$DB_PASSWORD psql -h db", 'PGPASSWORD="$DB_PASSWORD" psql', "export DB_PASSWORD",
                    "mysql -u root -p app", "mysql --password app", "docker login --password-stdin",
                    "curl -u admin:$ADMIN_PW https://x.io",
                    'curl -u "admin:${ADMIN_PW}" https://x.io', "curl -u admin https://x.io",
                    "PGPASSWORD=$(cat pw.txt) psql", "DB_PASSWORD=changeme bin/setup", "API_TOKEN= ./run.sh",
                    "psql -W -U app", "echo done", "grep -r 'password' app/", "git commit -m 'reset password flow'",
                    "RAILS_ENV=test bin/rails db:migrate", "ls -p", "ls -la"]:
            self.assertFalse(self.blocked(cmd), cmd)

    def test_inline_password_reason_names_the_safe_way(self):
        reason = guard.bash_block_reason("PGPASSWORD=hunter2pass psql")
        self.assertIn("environment variable", reason)
        self.assertNotIn("hunter2pass", reason)


class SqlAndMcpRequestRulesTest(unittest.TestCase):
    """Requests Claude sends to database MCP tools: a secret in the SQL or in an argument would sit in the chat."""

    def test_sql_with_secret_literals_is_blocked(self):
        for sql in ["ALTER ROLE app WITH PASSWORD 'hunter2pass'", "CREATE USER bob PASSWORD 'hunter2pass'",
                    "CREATE ROLE x LOGIN ENCRYPTED PASSWORD 'hunter2pass'",
                    "UPDATE users SET password = crypt('hunter2pass', gen_salt('bf')) WHERE id = 1",
                    "SELECT rolname, rolpassword FROM pg_authid", "select * from pg_shadow",
                    "UPDATE integrations SET api_key = 'sk-abc12345xyz' WHERE id = 1"]:
            self.assertIsNotNone(guard.sql_block_reason(sql), sql)

    def test_ordinary_sql_passes(self):
        for sql in ["ALTER ROLE app PASSWORD NULL", "SELECT count(*) FROM users WHERE password IS NULL",
                    "ALTER TABLE users ADD COLUMN password_digest text", "SELECT id, email FROM users LIMIT 5",
                    "UPDATE users SET password_reset_token = NULL", "SELECT * FROM orders WHERE status = 'pending'",
                    "ALTER ROLE app PASSWORD 'changeme'", "UPDATE settings SET token = 'x'",
                    "CREATE INDEX idx_pw ON users (password_digest)", "SELECT 1"]:
            self.assertIsNone(guard.sql_block_reason(sql), sql)

    def test_reason_does_not_echo_the_secret(self):
        reason = guard.sql_block_reason("ALTER ROLE app WITH PASSWORD 'hunter2pass'")
        self.assertNotIn("hunter2pass", reason)
        self.assertIn("psql", reason)

    def test_mcp_arguments_with_literal_secrets_are_blocked(self):
        for args in [{"password": "hunter2pass"}, {"user": {"client_secret": "Zq81xPv02LmNa7Rt5Ywq"}},
                     {"smtp": [{"api_key": "sk-test-abcdef1234"}]}, {"privateKey": "abcd1234efgh"}]:
            self.assertIsNotNone(guard.mcp_block_reason("mcp__Neon__create_auth_user", args), args)

    def test_ordinary_mcp_arguments_pass(self):
        for args in [{"projectId": "cool-123", "email": "a@b.co"}, {"password": ""}, {"password": "<password>"},
                     {"secret_name": "my-secret"}, {"page_token": "abcdefgh12345"}, {"client_secret": "changeme"},
                     {"api_key_id": "abcdefgh12345"}, {"limit": 10, "token_count": 5}]:
            self.assertIsNone(guard.mcp_block_reason("mcp__Neon__list_projects", args), args)

    def test_sql_is_checked_in_sql_fields_and_sql_tools(self):
        bad = "ALTER ROLE app PASSWORD 'hunter2pass'"
        self.assertIsNotNone(guard.mcp_block_reason("mcp__Neon__run_sql", {"sql": bad, "projectId": "p"}))
        self.assertIsNotNone(guard.mcp_block_reason("mcp__Neon__run_sql_transaction", {"sqlStatements": ["select 1", bad]}))
        self.assertIsNotNone(guard.mcp_block_reason("mcp__x__anything", {"query": bad}))
        self.assertIsNone(guard.mcp_block_reason("mcp__x__anything", {"title": bad}))
        self.assertIsNone(guard.mcp_block_reason("mcp__Neon__run_sql", {"sql": "select 1"}))


class FileRulesTest(unittest.TestCase):
    def test_secret_files(self):
        for p in ["/a/.env", "/a/.env.local", "/a/config/master.key", "/a/key.pem",
                  "/home/u/.ssh/id_ed25519", "/home/u/.aws/credentials", "/a/config/secrets.yml",
                  "/a/prod.tfvars", "/a/prod.auto.tfvars", "/a/terraform.tfstate", "/a/credentials.json",
                  "/a/service-account.json", "/a/my-project-service-account-key.json", "/a/secrets.json",
                  "/a/secrets.toml", "/a/.htpasswd", "/a/release.keystore", "/a/app.jks"]:
            self.assertTrue(guard.is_secret_file(p), p)
        for p in ["/a/.env.example", "/a/app.rb", "/a/environment.rb", "/a/.envrc.sample",
                  "/a/docker-compose.yml", "/a/config/database.yml", "/a/package.json", "/a/variables.tf",
                  "/a/prod.tfvars.example", "/a/secrets_controller.rb"]:
            self.assertFalse(guard.is_secret_file(p), p)

    def test_config_files_get_password_masking(self):
        for p in ["/a/config/database.yml", "/a/docker-compose.yml", "/a/docker-compose.override.yaml",
                  "/a/app.ini", "/a/settings.toml", "/a/server.conf", "/a/app.properties", "/a/appsettings.json"]:
            self.assertTrue(guard.is_config_file(p), p)
        for p in ["/a/app.rb", "/a/index.js", "/a/README.md", "/a/model.py"]:
            self.assertFalse(guard.is_config_file(p), p)

    def test_protected_paths(self):
        self.assertTrue(guard.is_protected_path(os.path.expanduser("~/.claude/secret-guard-off")))
        self.assertTrue(guard.is_protected_path(os.path.expanduser("~/.config/secret-guard/allow")))
        self.assertFalse(guard.is_protected_path("/tmp/x"))


class HookProcessTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        os.mkdir(os.path.join(self.dir, ".git"))
        with open(os.path.join(self.dir, ".env"), "w") as f:
            f.write(f"SERVICE_API_TOKEN={FAKE_TOKEN}\n")
        self.env = {"HOME": self.dir, "SECRET_GUARD_CONFIG": os.path.join(self.dir, "cfg")}

    def tearDown(self):
        self.tmp.cleanup()

    def test_post_bash_replaces_output(self):
        payload = {"hook_event_name": "PostToolUse", "tool_name": "Bash", "cwd": self.dir,
                   "tool_input": {"command": "x"},
                   "tool_response": {"stdout": f"got {FAKE_TOKEN}\n", "stderr": "", "interrupted": False, "isImage": False}}
        code, out, _ = run_hook("post", payload, self.env)
        self.assertEqual(code, 0)
        new = out["hookSpecificOutput"]["updatedToolOutput"]
        self.assertEqual(new["stdout"], "got «SERVICE_API_TOKEN»\n")
        self.assertEqual(new["interrupted"], False)

    def test_post_bash_follows_cd_into_other_project(self):
        other = tempfile.mkdtemp(dir=self.dir)
        os.mkdir(os.path.join(other, ".git"))
        secret = "Zq81" + "xPv02LmNa7Rt5Ywq"
        with open(os.path.join(other, ".env"), "w") as f:
            f.write(f"OTHER_SECRET={secret}\n")
        payload = {"tool_name": "Bash", "cwd": self.dir, "tool_input": {"command": f"cd {other} && grep . .env"},
                   "tool_response": {"stdout": f"OTHER_SECRET={secret}\n", "stderr": "", "interrupted": False, "isImage": False}}
        _, out, _ = run_hook("post", payload, self.env)
        self.assertEqual(out["hookSpecificOutput"]["updatedToolOutput"]["stdout"], "OTHER_SECRET=«OTHER_SECRET»\n")

    def test_post_bash_silent_when_clean(self):
        payload = {"tool_name": "Bash", "cwd": self.dir, "tool_input": {"command": "x"},
                   "tool_response": {"stdout": "hello\n", "stderr": "", "interrupted": False, "isImage": False}}
        code, out, _ = run_hook("post", payload, self.env)
        self.assertEqual((code, out), (0, None))

    def test_pre_bash_denies_with_reason(self):
        payload = {"tool_name": "Bash", "cwd": self.dir, "tool_input": {"command": "cat .env"}}
        code, out, _ = run_hook("pre", payload, self.env)
        hso = out["hookSpecificOutput"]
        self.assertEqual(hso["permissionDecision"], "deny")
        self.assertIn("envnames", hso["permissionDecisionReason"])

    def test_pre_bash_wraps_background_commands(self):
        payload = {"tool_name": "Bash", "cwd": self.dir,
                   "tool_input": {"command": "bin/dev", "run_in_background": True, "description": "d"}}
        code, out, _ = run_hook("pre", payload, self.env)
        new = out["hookSpecificOutput"]["updatedInput"]
        self.assertIn("bin/dev", new["command"])
        self.assertIn("redact", new["command"])
        self.assertTrue(new["run_in_background"])
        self.assertEqual(new["description"], "d")

    def test_pre_bash_leaves_foreground_alone(self):
        payload = {"tool_name": "Bash", "cwd": self.dir, "tool_input": {"command": "ls"}}
        self.assertEqual(run_hook("pre", payload, self.env)[:2], (0, None))

    def test_pre_read_denies_env(self):
        payload = {"tool_name": "Read", "cwd": self.dir, "tool_input": {"file_path": os.path.join(self.dir, ".env")}}
        _, out, _ = run_hook("pre", payload, self.env)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_off_switch_disables_everything(self):
        os.makedirs(os.path.join(self.dir, ".claude"))
        open(os.path.join(self.dir, ".claude", "secret-guard-off"), "w").close()
        payload = {"tool_name": "Bash", "cwd": self.dir, "tool_input": {"command": "cat .env"}}
        self.assertEqual(run_hook("pre", payload, self.env)[:2], (0, None))

    def test_prompt_with_secret_is_blocked(self):
        payload = {"hook_event_name": "UserPromptSubmit", "cwd": self.dir,
                   "prompt": f"use this token {FAKE_TOKEN} please"}
        _, out, _ = run_hook("prompt", payload, self.env)
        self.assertEqual(out["decision"], "block")
        self.assertNotIn(FAKE_TOKEN, out["reason"])
        self.assertIn("SERVICE_API_TOKEN", out["reason"])

    def test_post_mcp_masks_password_columns(self):
        rows = json.dumps([{"id": 1, "email": "a@b.co", "password": "hunter2pass"}])
        payload = {"hook_event_name": "PostToolUse", "tool_name": "mcp__Neon__run_sql", "cwd": self.dir,
                   "tool_input": {"sql": "select * from users"},
                   "tool_response": [{"type": "text", "text": rows}]}
        code, out, _ = run_hook("post", payload, self.env)
        self.assertEqual(code, 0)
        hso = out["hookSpecificOutput"]
        new = hso.get("updatedToolOutput") or hso.get("updatedMCPToolOutput")
        text = new[0]["text"]
        self.assertNotIn("hunter2pass", text)
        self.assertEqual(json.loads(text)[0]["password"], "«PASSWORD»")
        self.assertEqual(json.loads(text)[0]["email"], "a@b.co")

    def test_post_mcp_masks_known_env_values(self):
        payload = {"tool_name": "mcp__x__y", "cwd": self.dir, "tool_input": {},
                   "tool_response": "config says " + FAKE_TOKEN}
        _, out, _ = run_hook("post", payload, self.env)
        hso = out["hookSpecificOutput"]
        self.assertEqual(hso.get("updatedToolOutput") or hso.get("updatedMCPToolOutput"), "config says «SERVICE_API_TOKEN»")

    def test_pre_mcp_denies_secret_in_sql_and_arguments(self):
        for tool, ti in [("mcp__Neon__run_sql", {"sql": "ALTER ROLE app PASSWORD 'hunter2pass'"}),
                         ("mcp__Neon__create_auth_user", {"email": "a@b.co", "password": "hunter2pass"})]:
            _, out, _ = run_hook("pre", {"tool_name": tool, "cwd": self.dir, "tool_input": ti}, self.env)
            hso = out["hookSpecificOutput"]
            self.assertEqual(hso["permissionDecision"], "deny", tool)
            self.assertNotIn("hunter2pass", hso["permissionDecisionReason"])

    def test_pre_mcp_allows_normal_calls_and_allowlisted_tools(self):
        ok = {"tool_name": "mcp__Neon__run_sql", "cwd": self.dir, "tool_input": {"sql": "select 1"}}
        self.assertEqual(run_hook("pre", ok, self.env)[:2], (0, None))
        os.makedirs(os.path.join(self.dir, "cfg"))
        with open(os.path.join(self.dir, "cfg", "mcp-allow"), "w") as f:
            f.write("# tools allowed to take secrets as arguments\nmcp__Neon__create_auth_*\n")
        p = {"tool_name": "mcp__Neon__create_auth_user", "cwd": self.dir,
             "tool_input": {"email": "a@b.co", "password": "hunter2pass"}}
        self.assertEqual(run_hook("pre", p, self.env)[:2], (0, None))

    def test_post_neon_style_results_through_the_hook(self):
        uri = "postgresql://app:Zq81xPv02LmNa7Rt5Ywq@ep-x.neon.tech/neondb"
        payload = {"tool_name": "mcp__Neon__get_connection_string", "cwd": self.dir, "tool_input": {},
                   "tool_response": [{"type": "text", "text": json.dumps({"uri": uri})}]}
        _, out, _ = run_hook("post", payload, self.env)
        hso = out["hookSpecificOutput"]
        new = hso.get("updatedToolOutput") or hso.get("updatedMCPToolOutput")
        self.assertNotIn("Zq81xPv02LmNa7Rt5Ywq", new[0]["text"])
        self.assertIn("ep-x.neon.tech", new[0]["text"])

    def test_post_mcp_silent_when_clean(self):
        payload = {"tool_name": "mcp__x__y", "cwd": self.dir, "tool_input": {},
                   "tool_response": [{"type": "text", "text": json.dumps({"id": 1, "name": "x"})}]}
        self.assertEqual(run_hook("post", payload, self.env)[:2], (0, None))

    def test_post_read_masks_passwords_in_config_files_only(self):
        yml = "production:\n  user: app\n  password: hunter2pass\n"
        cfg = os.path.join(self.dir, "config", "database.yml")
        payload = {"tool_name": "Read", "cwd": self.dir, "tool_input": {"file_path": cfg},
                   "tool_response": {"type": "text", "file": {"filePath": cfg, "content": yml, "numLines": 3}}}
        _, out, _ = run_hook("post", payload, self.env)
        new = out["hookSpecificOutput"]["updatedToolOutput"]
        self.assertEqual(new["file"]["content"], "production:\n  user: app\n  password: «PASSWORD»\n")
        self.assertEqual(new["file"]["numLines"], 3)
        code_file = os.path.join(self.dir, "app", "user.rb")
        payload = {"tool_name": "Read", "cwd": self.dir, "tool_input": {"file_path": code_file},
                   "tool_response": {"type": "text", "file": {"filePath": code_file, "content": "password: hunter2pass\n"}}}
        self.assertEqual(run_hook("post", payload, self.env)[:2], (0, None))

    def test_post_read_masks_known_values_in_any_file(self):
        f = os.path.join(self.dir, "notes.txt")
        payload = {"tool_name": "Read", "cwd": self.dir, "tool_input": {"file_path": f},
                   "tool_response": {"type": "text", "file": {"filePath": f, "content": "x " + FAKE_TOKEN}}}
        _, out, _ = run_hook("post", payload, self.env)
        self.assertEqual(out["hookSpecificOutput"]["updatedToolOutput"]["file"]["content"], "x «SERVICE_API_TOKEN»")

    def test_pre_bash_denies_inline_password(self):
        payload = {"tool_name": "Bash", "cwd": self.dir, "tool_input": {"command": "PGPASSWORD=hunter2pass psql -h db"}}
        _, out, _ = run_hook("pre", payload, self.env)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_prompt_with_generated_style_key_is_blocked(self):
        key = "crm_api_" + "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4Z"
        _, out, _ = run_hook("prompt", {"cwd": self.dir, "prompt": f"{key} this one"}, self.env)
        self.assertEqual(out["decision"], "block")
        self.assertNotIn(key, out["reason"])
        self.assertIn("API_KEY", out["reason"])

    def test_prompt_with_any_random_looking_key_is_blocked(self):
        for text in ["here: k3J9xQ2mP7vL5nR8tY1wZ4bC6dF0gH2jK9sA3eU7", "my password is hunter2pass please"]:
            _, out, _ = run_hook("prompt", {"cwd": self.dir, "prompt": text}, self.env)
            self.assertEqual(out["decision"], "block", text)
            self.assertNotIn("k3J9xQ2mP7vL5nR8tY1wZ4bC6dF0gH2jK9sA3eU7", out["reason"])
            self.assertNotIn("hunter2pass", out["reason"])

    def test_prompt_with_git_sha_and_words_passes(self):
        text = "why did 9fceb02d0ae598e95dc970b74767f19372d61af8 change the password reset flow on fix-secret-guard-prompt-hook-1?"
        self.assertEqual(run_hook("prompt", {"cwd": self.dir, "prompt": text}, self.env)[:2], (0, None))

    def test_post_bash_masks_random_looking_tokens(self):
        payload = {"tool_name": "Bash", "cwd": self.dir, "tool_input": {"command": "x"},
                   "tool_response": {"stdout": "k=k3J9xQ2mP7vL5nR8tY1wZ4bC6dF0gH2jK9sA3eU7\n", "stderr": "",
                                     "interrupted": False, "isImage": False}}
        _, out, _ = run_hook("post", payload, self.env)
        self.assertEqual(out["hookSpecificOutput"]["updatedToolOutput"]["stdout"], "k=«SECRET»\n")

    def test_post_read_of_source_files_is_not_touched_by_the_generic_rule(self):
        f = os.path.join(self.dir, "lib.js")
        payload = {"tool_name": "Read", "cwd": self.dir, "tool_input": {"file_path": f},
                   "tool_response": {"type": "text", "file": {"filePath": f,
                                     "content": "const id = 'k3J9xQ2mP7vL5nR8tY1wZ4bC6dF0gH2jK9sA3eU7'\n"}}}
        self.assertEqual(run_hook("post", payload, self.env)[:2], (0, None))

    def test_clean_prompt_passes(self):
        payload = {"cwd": self.dir, "prompt": "use $SERVICE_API_TOKEN from .env"}
        self.assertEqual(run_hook("prompt", payload, self.env)[:2], (0, None))


class BackgroundWrapperTest(unittest.TestCase):
    """The wrapped background command must still stream, mask and keep the exit code."""

    def run_wrapped(self, shell, cmd, cwd):
        wrapped = guard.wrap_background(cmd, [sys.executable, os.path.join(HERE, "..", "bin", "redact")])
        return subprocess.run([shell, "-c", wrapped], capture_output=True, text=True, cwd=cwd)

    def test_masks_and_keeps_exit_code(self):
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, ".git"))
            with open(os.path.join(d, ".env"), "w") as f:
                f.write(f"SERVICE_API_TOKEN={FAKE_TOKEN}\n")
            for shell in ("/bin/zsh", "/bin/bash"):
                p = self.run_wrapped(shell, f"echo out {FAKE_TOKEN}; echo err >&2; exit 3", d)
                self.assertEqual(p.returncode, 3, shell)
                self.assertIn("out «SERVICE_API_TOKEN»", p.stdout, shell)
                self.assertIn("err", p.stdout, shell)
                self.assertNotIn(FAKE_TOKEN, p.stdout + p.stderr, shell)

    def test_follows_cd_inside_wrapped_command(self):
        with tempfile.TemporaryDirectory() as outer:
            inner = os.path.join(outer, "proj")
            os.makedirs(os.path.join(inner, ".git"))
            with open(os.path.join(inner, ".env"), "w") as f:
                f.write(f"SERVICE_API_TOKEN={FAKE_TOKEN}\n")
            cmd = f"cd {inner} && echo got {FAKE_TOKEN}"
            wrapped = guard.wrap_background(cmd, [sys.executable, os.path.join(HERE, "..", "bin", "redact")],
                                            dirs=[outer, inner])
            p = subprocess.run(["/bin/zsh", "-c", wrapped], capture_output=True, text=True, cwd=outer)
            self.assertIn("got «SERVICE_API_TOKEN»", p.stdout)

    def test_heredoc_and_trailing_comment(self):
        with tempfile.TemporaryDirectory() as d:
            p = self.run_wrapped("/bin/zsh", "cat <<'EOF'\nhello\nEOF\n# trailing comment", d)
            self.assertEqual(p.stdout, "hello\n")


if __name__ == "__main__":
    unittest.main()
