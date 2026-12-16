# pwned-password-checker

[![CI](https://github.com/iamumarmushtaq/pwned-password-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/pwned-password-checker/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/pwned-password-checker/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/pwned-password-checker) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Check passwords against Have I Been Pwned without sending them: k-anonymity online, or fully offline.**

Tells you whether a password (or a list of your own passwords or hashes) appears in Have I Been Pwned's Pwned Passwords data. Online it uses the free range API with k-anonymity: the password is hashed locally and only the first 5 hex characters of the hash are sent, with the `Add-Padding` header so even the response size gives nothing away; each range is fetched once and cached. For air-gapped machines it reads the official downloaded data instead, either a folder of per-prefix range files or the single sorted file, which it binary-searches so a 30+ GB download needs a few dozen reads per lookup. Passwords are read from a hidden prompt, stdin or a file, never from the command line, and are never printed: output shows the first character, dots and the length. It also handles NTLM (with a built-in MD4) so AD admins can audit NT hash exports, and can add local strength warnings.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 pwned_password_checker.py --file examples/team-passwords.txt --offline examples/offline-ranges --strength
```

More ways to use it:

```bash
python3 pwned_password_checker.py                                  # hidden prompt, online
printf '%s\n' "$PW" | python3 pwned_password_checker.py --stdin   # from a password manager or script
python3 pwned_password_checker.py --file my-old-passwords.txt --strength --json
python3 pwned_password_checker.py --sha1-file hashes.txt           # SHA-1 digests you already have
python3 pwned_password_checker.py --ntlm-file nt-hashes.txt        # NTLM hashes or pwdump lines from your own AD
python3 pwned_password_checker.py --file list.txt --offline /data/pwnedpasswords/   # air-gapped
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/pwned-password-checker` and run `pwned-password-checker`.

## Sample output

```console
$ python3 pwned_password_checker.py --file examples/team-passwords.txt --offline examples/offline-ranges --strength
examples/team-passwords.txt line 1  p••••••• (8 chars)       PWNED  seen 9,000,000 times in breaches
                                                             weak: shorter than 12 characters (8); one character type only; a very common password with small changes
examples/team-passwords.txt line 2  l•••••• (7 chars)        PWNED  seen 600,000 times in breaches
                                                             weak: shorter than 12 characters (7); one character type only; a very common password with small changes
examples/team-passwords.txt line 3  S•••••••••• (11 chars)   PWNED  seen 1,200 times in breaches
                                                             weak: shorter than 12 characters (11); season or month plus a year
examples/team-passwords.txt line 4  c••••••••••• (28 chars)  PWNED  seen 300 times in breaches
examples/team-passwords.txt line 5  t••••••••••• (16 chars)  ok     not found

4 of 5 password(s) found in breach data (offline, nothing sent; 5 range lookup(s))
3 password(s) have strength warnings
Change every PWNED password wherever it is used. Attackers try these lists first.
```

## How it works

- SHA-1 (or NTLM with `--ntlm` / `--ntlm-file`) is computed locally; only the 5-character prefix is sent to `https://api.pwnedpasswords.com/range/<prefix>`, with `Add-Padding: true` (turn off with `--no-padding`)
- Padding rows (count 0) are discarded; every range is cached for the run, so a list sharing prefixes costs one request each
- Retries with backoff on HTTP 429 and 5xx (honouring `Retry-After`) and on network errors (`--retries`, `--timeout`)
- `--offline PATH`: a folder of `<PREFIX>.txt` range files, or one sorted `HASH:COUNT` file searched by byte offset (no full read, no index needed)
- `--min-count N` treats passwords seen fewer than N times as acceptable
- `--strength` adds offline warnings: under 12 characters, one character type, common passwords with leetspeak or suffixes, repeats, keyboard runs, season/month plus year; `--fail-weak` makes them fail the run
- JSON output carries the masked form, line reference, hash prefix and count, never the password or its full hash

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | No password found in breach data (and no strength warnings with `--fail-weak`) |
| `1` | At least one password is pwned (or weak with `--fail-weak`) |
| `2` | Usage error, unreadable input, missing offline range, or the API could not be reached |

## Scope

Use it on your own passwords and your own organisation's hashes only. The offline sample data in `examples/` is a tiny hand-made subset with the real hash suffixes of the sample passwords but illustrative counts, so the demo runs without a network; real counts come from the API or the official download. HIBP's Pwned Passwords data is free and its range API needs no key.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
