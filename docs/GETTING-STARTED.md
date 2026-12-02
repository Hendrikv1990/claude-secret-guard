# Getting started with secret-guard

No technical background needed. This takes about 5 minutes.

## What it does

When you use Claude Code, anything you type, and anything Claude reads, goes into the chat. That includes
passwords and API keys by accident. secret-guard watches for them and hides them before they reach Claude.

- If you paste a password or key into a message, the message is **stopped** and you are told why.
- If Claude reads something that contains a password (a file, a database, a command result), the secret is
  replaced with a label such as `«PASSWORD»`. Claude can still do its work. It just never sees the secret.
- If Claude tries to type a password into a command or a database statement, that is **refused**.

## What you need

- A Mac (Linux works too) with **Claude Code** already installed and working.
- Nothing else to buy or sign up for.

## Turn it on

**1. Open Terminal.** Press `Cmd + Space`, type `Terminal`, press Enter.

**2. Download it.** Copy these two lines into Terminal, then press Enter:

```
git clone https://github.com/Hendrikv1990/claude-secret-guard.git
cd claude-secret-guard
```

If your Mac asks to install "command line developer tools", click **Install**, wait for it to finish,
then run the two lines again.

**3. Switch it on.** Copy this line into Terminal and press Enter:

```
./install.sh
```

You should see:

```
secret-guard installed: hooks in /Users/you/.claude/settings.json, helpers in /Users/you/.local/bin
Open /hooks in Claude Code once (or restart it) to load the hooks.
```

**4. Restart Claude Code.** Close it completely and open it again. Claude Code only picks up the change
when it starts.

**5. Check that it works.** In Claude Code, type this exact message (it is a made-up password):

```
my password is hunter2pass
```

You should get this back instead of an answer from Claude:

```
secret-guard: your message contains PASSWORD. It was not sent. Refer to it by its variable name, ...
```

That means it is working. The message never reached Claude.

## Important: do not move or delete the folder

Claude Code runs secret-guard from the `claude-secret-guard` folder you downloaded in step 2. If you move
or delete that folder, protection stops. Leave it where it is.

## Using it day to day

- **You will see `«NAME»` markers** in Claude's output where a secret was hidden. That is normal.
- **Never paste a password or key into the chat.** Instead, put it in your project's `.env` file
  yourself and tell Claude its **name**, for example "use `DATABASE_PASSWORD`".
- **To store a secret without typing it:** copy the secret (Cmd + C), then in Claude Code **type** this by
  hand (do not copy and paste the command, that would replace the secret on your clipboard):

  ```
  ! envset DATABASE_PASSWORD --clipboard
  ```

  Only a short fingerprint is shown, never the secret itself.
- **If something harmless gets blocked** (for example a long code or ID that looks like a key), describe it
  in words instead of pasting it, for example "the ID of the Berlin event".

## Turn it off, back on, remove, or update

Type these in **Terminal**, not in Claude Code. Claude is not allowed to change them.

| I want to... | Type this |
|---|---|
| Pause protection | `touch ~/.claude/secret-guard-off` |
| Resume protection | `rm ~/.claude/secret-guard-off` |
| Remove it completely | `cd claude-secret-guard` then `./install.sh --uninstall` |
| Get the latest version | `cd claude-secret-guard` then `git pull` then `./install.sh`, then restart Claude Code |

(`cd claude-secret-guard` only works if Terminal is in the folder that contains it. If you are not sure,
use `cd ~/claude-secret-guard` if you downloaded it to your home folder.)

## What it can not do

- It is a safety net for accidents, not a lock. Someone determined can still get a secret through, for
  example by changing how it is written.
- It does not clean up chats from before you installed it. If a password or key was already pasted into a
  chat, treat it as exposed and replace it with a new one.
- Anything you run yourself with `!` in Claude Code is not filtered.
- It does not hide personal data such as names or email addresses.

## If something goes wrong

| Problem | What to do |
|---|---|
| `git: command not found` | Your Mac will offer to install developer tools. Click **Install**, then try again. |
| `python3 is required` | Run `xcode-select --install`, wait for it to finish, then run `./install.sh` again. |
| Step 5 shows no message, and Claude just answers | Close Claude Code fully and open it again. Then repeat step 5. |
| `command not found: envset` (or `redact`) | Run `echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc`, then close Terminal and open a new one. |
| Something you need keeps getting blocked | Rephrase it in words, or ask the person who set this up to add it to the allow list. |

More detail for technical readers is in the main [README](../README.md).
