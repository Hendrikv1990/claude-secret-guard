"""Rules for the Claude Code hooks: what to block, what to wrap, what to mask."""

import os
import re
import shlex

import secret_guard as sg

ENV_HINT = (
    "Refer to secrets by name instead. Use `envnames` to list variable names, "
    "`secret-fp NAME` to compare values by fingerprint, and `set -a; source .env; set +a` "
    "to load them into a command without printing them."
)
DISPLAY_COMMANDS = {
    "cat", "less", "more", "head", "tail", "bat", "nl", "strings", "xxd", "od", "hexdump",
    "tac", "view", "vim", "vi", "nano", "open", "code", "pbcopy",
}
SECRET_BASENAMES = {
    "master.key", "credentials.key", "secrets.yml", "secrets.yaml", ".netrc", ".pgpass",
    ".npmrc", ".pypirc", ".git-credentials", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
    "credentials.json", "secrets.json", "secrets.toml", ".htpasswd", "terraform.tfstate",
    "terraform.tfstate.backup",
}
SECRET_EXTENSIONS = (".pem", ".p12", ".pfx", ".key", ".tfvars", ".tfstate", ".keystore", ".jks")
SERVICE_ACCOUNT_RE = re.compile(r"service[-_]?account.*\.json$", re.I)
# Config files that often hold a password next to harmless settings: readable, with values masked.
CONFIG_EXTENSIONS = (".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".properties", ".xml")
WRITE_HINTS = re.compile(r"(>|\btouch\b|\brm\b|\bmv\b|\bcp\b|\btee\b|\bln\b|\bmkdir\b|\bsed\s+-i|\bchmod\b|\bpython|\bruby\b|\bnode\b|\bperl\b|\bdd\b)")
SEPARATORS = {";", "&&", "||", "|", "&", "\n", "|&", "(", ")"}


def is_secret_file(path):
    if not path:
        return False
    base = os.path.basename(path.rstrip("/"))
    if sg._is_env_file(base) or base in SECRET_BASENAMES:
        return True
    if base == "credentials" and os.path.basename(os.path.dirname(path)) == ".aws":
        return True
    if SERVICE_ACCOUNT_RE.search(base):
        return True
    return base.endswith(SECRET_EXTENSIONS) and not base.endswith(".pub")


def is_config_file(path):
    """Config files whose password values are masked when read (not blocked)."""
    base = os.path.basename((path or "").rstrip("/")).lower()
    return bool(base) and (base.endswith(CONFIG_EXTENSIONS) or base.startswith("docker-compose"))


def is_protected_path(path):
    path = os.path.abspath(os.path.expanduser(path or ""))
    return path == sg.OFF_SWITCH or path == sg.CONFIG_DIR or path.startswith(sg.CONFIG_DIR + os.sep)


PASSWORD_HINT = (
    "Don't put the password in the command line: it ends up in the chat and in shell history. "
    "Load it from an environment variable instead (`set -a; source .env; set +a`, then "
    "`PGPASSWORD=\"$DB_PASSWORD\" psql ...`), or use a config file such as ~/.pgpass or ~/.my.cnf. "
    "Store a new one with `! envset NAME --clipboard`."
)
ASSIGNMENT_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)
MYSQL_LIKE = ("mysql", "mariadb")
WRAPPERS = ("sudo", "command", "exec", "time", "nohup", "then", "do", "else", "{", "}")


def _split(cmd):
    """Tokenize a shell command into simple-command word lists, keeping `NAME=value` prefixes."""
    try:
        lexer = shlex.shlex(cmd.replace("\n", " ; "), posix=True, punctuation_chars=";&|()")
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        tokens = re.split(r"\s+", cmd)
    segments, current = [], []
    for tok in tokens:
        if tok in SEPARATORS or set(tok) <= set(";&|()"):
            if current:
                segments.append(current)
            current = []
        else:
            current.append(tok)
    if current:
        segments.append(current)
    return segments


def _segments(cmd):
    """Simple commands with env-var prefixes and wrappers like sudo removed. Best effort."""
    cleaned = []
    for seg in _split(cmd):
        while seg and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", seg[0]):
            seg = seg[1:]
        while seg and seg[0] in WRAPPERS:
            seg = seg[1:]
        if seg:
            cleaned.append(seg)
    return cleaned


def _literal_secret(value):
    """A value typed into the command, not a reference ($VAR, $(cmd)), placeholder or path."""
    v = (value or "").strip()
    if len(v) < 4 or "$" in v or "`" in v or v.lower() in sg.DUMMY_VALUES or sg.PATH_RE.match(v):
        return False
    if "://" in v:
        return sg._url_has_password(v)
    return True


def _assignment_reason(tok):
    m = ASSIGNMENT_RE.match(tok)
    if m and (sg.SECRET_NAME_RE.search(m.group(1)) and _literal_secret(m.group(2))):
        return f"`{m.group(1)}=…` puts a secret value in the command. {PASSWORD_HINT}"
    return None


def _inline_password_reason(seg):
    """Why a simple command (tokens, with NAME=value prefixes) types a password or secret inline."""
    i = 0
    while i < len(seg) and ASSIGNMENT_RE.match(seg[i]):
        reason = _assignment_reason(seg[i])
        if reason:
            return reason
        i += 1
    seg = seg[i:]
    while seg and seg[0] in WRAPPERS:
        seg = seg[1:]
    if not seg:
        return None
    base, args = os.path.basename(seg[0]), seg[1:]
    if base in ("export", "declare", "typeset", "local", "readonly"):
        for tok in args:
            reason = _assignment_reason(tok)
            if reason:
                return reason
        return None
    for n, tok in enumerate(args):
        nxt = args[n + 1] if n + 1 < len(args) else None
        value = None
        m = re.match(r"^--[A-Za-z-]*?(?:password|passwd|passphrase)=(.*)$", tok, re.I)
        if m:
            value = m.group(1)
        elif re.match(r"^--(?:password|passwd|passphrase)$", tok, re.I) and not base.startswith(MYSQL_LIKE):
            value = nxt if nxt and not nxt.startswith("-") else None
        elif base.startswith(MYSQL_LIKE) and re.match(r"^-p.+", tok):
            value = tok[2:]
        elif base == "sshpass" and tok == "-p":
            value = nxt
        elif base == "sshpass" and re.match(r"^-p.+", tok):
            value = tok[2:]
        elif base in ("redis-cli", "valkey-cli") and tok == "-a":
            value = nxt
        elif base == "curl" and tok in ("-u", "--user"):
            value = nxt.split(":", 1)[1] if nxt and ":" in nxt else None
        elif base == "curl" and re.match(r"^--user=.+:.+", tok):
            value = tok.split(":", 1)[1]
        if value is not None and _literal_secret(value):
            return f"`{base} {tok.split('=')[0]}` with a literal password. {PASSWORD_HINT}"
    return None


def bash_block_reason(cmd):
    """Return why a command must not run, or None."""
    if ("secret-guard-off" in cmd or ".config/secret-guard" in cmd) and WRITE_HINTS.search(cmd):
        return "Only the user can change secret-guard's off switch or settings."

    for raw in _split(cmd):
        reason = _inline_password_reason(raw)
        if reason:
            return reason

    for seg in _segments(cmd):
        name, args = seg[0], seg[1:]
        base = os.path.basename(name)
        if base in DISPLAY_COMMANDS and any(is_secret_file(a) for a in args if not a.startswith("-")):
            return f"`{base}` would print a secret file into the chat. {ENV_HINT}"
        if base in ("env", "printenv") and not args:
            return f"`{base}` prints every environment variable. Use `envnames --process` for names only."
        if base == "export" and (not args or args == ["-p"]):
            return "`export` without arguments prints every value. Use `envnames --process` for names only."
        if base in ("set", "declare", "typeset") and (not args or args in (["-p"], ["-x"], ["-px"])):
            return f"`{base}` without arguments prints shell variables. Use `envnames --process` for names only."
        if base in ("echo", "printf", "print"):
            for arg in args:
                for var in re.findall(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)", arg):
                    if sg.SECRET_NAME_RE.search(var):
                        return f"`{base} ${var}` would print a secret. Use `secret-fp {var}` or `echo ${{#{var}}}` for its length."

    for m in re.finditer(r"\bheroku\s+config(?=\s|$)", cmd):
        rest = re.split(r"[;&\n]", cmd[m.end():], maxsplit=1)[0]
        if not re.search(r"\|\s*jq\b.*\bkeys", rest):
            return "`heroku config` prints every value. Use `heroku config -a APP --json | jq -r 'keys[]'` for names."
    for m in re.finditer(r"\bheroku\s+config:get\b", cmd):
        before = cmd[: m.start()].rstrip()
        rest = re.split(r"[;&\n]", cmd[m.end():], maxsplit=1)[0]
        if not (before.endswith("$(") or before.endswith("`") or re.search(r"\|\s*secret-fp\b", rest)):
            return ("`heroku config:get` prints the value. Capture it instead: "
                    "`X=$(heroku config:get NAME -a APP) cmd`, or compare with `heroku config:get NAME -a APP | secret-fp -`.")
    return None


def wrap_background(cmd, redact_argv, dirs=()):
    argv = list(redact_argv)
    for d in dirs:
        argv += ["--cwd", d]
    redact = " ".join(shlex.quote(a) for a in argv)
    return f"set -o pipefail 2>/dev/null; {{\n{cmd}\n}} 2>&1 | {redact} --stream"


def found_labels(before, after):
    return sorted(set(re.findall(r"«([A-Z0-9_]+)»", after)) - set(re.findall(r"«([A-Z0-9_]+)»", before)))
