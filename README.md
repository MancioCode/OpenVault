## Feedback, Suggestions & Contributions

**This project is still a work in progress and should be considered experimental.**

I'm sharing it openly because I believe that feedback, constructive criticism, and fresh ideas are essential to making a project better.
There may still be bugs, security issues, design flaws, or areas that need improvement. If you come across any problems, please don't hesitate to report them.
Suggestions, new ideas, feature requests, code improvements, and alternative approaches are all very welcome.
Whether it's a bug report, a security concern, a small improvement, or a completely new idea, every contribution is appreciated.
Feel free to open an issue or submit a pull request.

**Thank you for taking the time to explore this project and help make it better!**


## About Vault

Vault is a **fully local, offline-first, cross-platform and open-source password manager** designed to keep your credentials under your control.
Your passwords stay stored locally in your encrypted vault. No cloud synchronization, no remote servers, and no third-party services are required. Your sensitive data remains offline and under your control.

### Portable by Design

One of the recommended ways to use Vault is to store your encrypted vault and its associated files on a USB flash drive.
This allows you to carry your password vault with you and access your credentials from different devices, wherever you go, including compatible mobile devices.

### Your Data, Your Control

- **100% Local:** Your credentials are stored locally, not on external servers.
- **Offline:** No internet connection is required for normal operation.
- **Cross-platform:** Designed to work across different operating systems.
- **Open Source:** The source code is publicly available for inspection, feedback, and contributions.
- **Portable:** Keep your encrypted vault on a USB drive and take it with you.

**Your passwords belong to you. Your data stays under your control.**


# passmgr — local terminal-based password manager

Python ≥ 3.12 · Windows, Linux, macOS, Android (Termux) · dependencies: `cryptography`, `argon2-cffi`.

pip install -r requirements.txt          # Termux: pkg install python rust binutils libffi openssl, then pip
python main.py --keyfile K --vault V manage keyfile
python main.py --keyfile K --vault V manage init
python main.py --keyfile K --vault V account add
python main.py --help

The keyfile must be stored **separately** from the vault; losing the keyfile or master password makes the vault unrecoverable (there is no recovery code, by design).

## Alias (optional)
- Linux/macOS/Termux (`~/.bashrc` or `~/.zshrc`): `alias vault='python /folders/main.py --keyfile ~/k.key --vault ~/v.vault'`
- PowerShell (`$PROFILE`): `function vault { python C:\folders\main.py --keyfile C:\k.key --vault C:\v.vault @args }`
Then: `vault account copy gmail`, `vault account search --password-older-than 50`.

## Clipboard
Windows: native (with a request to exclude the value from clipboard history and cloud sync). macOS: `pbcopy`. Termux: `pkg install termux-api` (+ Termux:API app). Linux: `wl-clipboard` (Wayland) or `xclip`/`xsel` (X11).
`account copy` copies the field, **waits in the terminal** (20 s, `--timeout N`, `0` = never), then clears the clipboard only if it still contains that value, verifying the result. Ctrl+C = clear immediately. It does not use background processes (on Windows with venv, they created an empty console and failed to clear the clipboard). If you forcibly close the terminal before the timeout, the clipboard is not cleared; external clipboard managers may retain a copy.

## Architecture (strictly isolated layers)

main.py → bootstrap.py (the only point that knows the implementations)
cli/      command registry, generated parser/help, thin commands   → app, ports
app/      use cases (people, accounts, management)                  → domain, formats, ports
domain/   data model, rules, lookup, password generator              → common
formats/  text import/export                                         → domain
ports.py  interfaces (Protocol) between layers
vault/    VaultRepository (single write entry point), on-disk keyfile → crypto, storage, domain
crypto/   primitives, protocol, binary format, keyfile format        → common
storage/  atomic writes, locking, backup, secure delete               → common
platform/ OS-specific prompts and clipboard                           → common

`tests/test_architecture.py` fails if a layer imports the wrong one.

**Moving a command** = one line in `cli/layout.py` (e.g. `"account.copy": (None, "copy")` → `vault copy gmail`). **Adding a command** = a `CommandSpec` registered in `cli/commands/*.py` + a function in `app/`. **Changing Argon2** = `common/config.py`. **Changing clipboard/prompt/storage** = a new implementation of the port in `ports.py` and one line in `bootstrap.py`.

## Commands
`person` add · list · rename · delete (refuses if accounts exist, unless `--with-accounts` + confirmation by typing the name)
`account` add · edit · list · rename · delete · search · copy · get
`manage` keyfile · init · backup · import · export · verify · secure-delete · change-master · change-keyfile
`account search`: `--password-older-than [DAYS|DATE]` accepts a number of days or a date (`DD-MM-YYYY` or `YYYY-MM-DD`, in UTC; the specified day is excluded); defaults to 0 if no value is provided. If it is the only parameter, results are sorted by ascending age in days; otherwise, alphabetically (person, account). Accounts with passwords but no recorded date are listed separately.
Names: uppercase and lowercase letters matter; in queries (`get`, `copy`, `search`…), an exact match takes precedence; otherwise, case is ignored. If ambiguity remains, the person must be specified (`--person`).
Exit codes: 0 success · 1 error · 2 usage · 3 authentication · 4 not found · 5 conflict · 6 integrity · 7 I/O · 8 cancelled · 9 unsupported · 10 invalid data.

## Local security
At startup, `main.py` disables core dumps where possible: Linux and Termux (`RLIMIT_CORE=0` + `PR_SET_DUMPABLE=0`), macOS (`RLIMIT_CORE=0`), Windows (error reporting disabled and heap excluded from reports). This is best effort: an administrator can force system dumps, and swap/hibernation are not covered. A warning is printed if no protection can be applied.

## Tests
`pip install -r requirements-dev.txt && python -m pytest tests` (reduced Argon2 parameters in tests; 50 tests: incorrect passwords/keyfiles, altered/deleted/replaced records, invalid nonce, record rollback, malicious header, interrupted write, credential changes, import/export round-trip, CLI end-to-end, architecture).
Format and protocol: `docs/FORMAT_AND_PROTOCOL.md`. **Before using it with real passwords, have the protocol reviewed by an independent expert.**
