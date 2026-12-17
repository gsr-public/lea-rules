# Contributing

Thank you for helping improve LEA Open Rules. Pull requests with new rules, bug fixes and mapping corrections are welcome.

## Adding or changing a rule

1. Put exactly one rule object in `rules/<platform>/<category>/<slug>.json`.
   - `platform` is `linux`, `macos`, `windows`, or `multi` when the rule has validation blocks for more than one system.
   - `category` must equal the rule's `category` field.
   - `slug` is the rule name in lower case with every run of non-alphanumeric characters replaced by `-` (`+` becomes `plus`).
   - Give a new rule a new `uid` (`python3 -c 'import uuid; print(uuid.uuid4())'`). Never change or reuse a uid: LEA deployments track the rule by it.
   - When you rename a rule, rename its file and add the old name to `former_names`. To withdraw a rule, delete its file and add `{"uid", "name", "reason"}` to `retired.json`.
2. Follow the conventions described in the README:
   - Collect raw state only: `cat` of files and `/proc` entries, `stat`, `reg query`, read-only status commands. Do not filter on the client with `grep`, `awk`, `sed` or `cut`, and do not use `sudo` in commands. The one exception is opt-in `sudo -n` through an `internal` parameter that is off by default (see `RHEL_UPDATES_SUDO` in No Pending Security Updates): only an exact `yes` turns it on, and the description gives the exact commands to allow in sudoers. The only accepted `grep` is the service-presence guard: `if cat /proc/*/comm 2>/dev/null | grep -q '^name$'; then cat <config>; else echo 'LEA_RULE_no_service'; fi`.
   - Put all logic in the `expect` block as Python-compatible regular expressions. Prefer `[ \t]` over `\s` inside a line, use word boundaries (`\bname\b`), and anchor keyword checks at the start of a line so commented-out settings do not match.
   - Add `re: {"stdout": "\\S"}` next to a `not_re` when an empty output must not pass.
   - Give each expect block a short `label` naming the issue it finds (e.g. `"label": "Telnet legacy service"`). LEA shows it next to every line the block found, in the console and in exports; a block without one is shown with the rule name.
   - Keep stderr (no `2>/dev/null` outside the service-presence guard) and add `unknown_re` to every expect block: `{"stderr": "Permission denied|Operation not permitted"}` on Linux and macOS, `{"stderr": "(?i)Access is denied|Access to the path .* is denied|Requested registry access is not allowed|UnauthorizedAccess|PermissionDenied"}` on Windows. An unreadable input is then reported as *Could not check*, not as a failure. Never match `Permission denied` in `not_re`: a `not_re` match is a proven violation and wins over `unknown_re`.
   - Use one validation block and matching expect block(s) per system. Use the exact `/etc/os-release` `NAME` values in `distribution` filters.
   - Add a remedy (under `_remedy`, so it ships disabled) only when it is safe on every host the rule targets, idempotent and non-interactive, and keep it quiet (send its own output to `/dev/null` or `Out-Null`, do not re-read the value): the agent runs the validation right after the remedy and the server checks both outputs together. A Linux remedy must make the check pass on that very run, starts with `case '%REMEDY_SUDO%' in yes) s='sudo -n';; *) s='';; esac; `, puts `$s` in front of every step that needs root (file writes as `printf ... | $s tee <file> >/dev/null`, never a `>` redirection), and the rule carries the parameter `{"name": "REMEDY_SUDO", "value": "no", "type": "internal"}`. The description says what the remedy changes and its side effects, explains `REMEDY_SUDO` (see an existing rule for the wording) and ends with `Required sudo rule (remedy only, with REMEDY_SUDO set to yes): ...` listing every `$s` command with its full path and exact arguments, escaped for sudoers (`\,`, `\:`, `\=`, `\*`, `\#`); say so when that entry amounts to root (it lets the agent write a file root runs or trusts) or when an argument varies per host (never suggest a wildcard).
   - Leave out `schedule` unless the time of day matters (for example a heavy scan that must run at night). If you add one, keep `cycle` too and follow [Rules that run at set times](README.md#rules-that-run-at-set-times); the schema checks its shape.
   - Leave out `cmd_info_attr` unless the rule exists to fill a host's owner, contact, criticality or a label from the host; it needs a `cmd_info_key` and the output's first line is the value (see the README field table).
3. Write a description that states what is checked, why it matters, and any limits. If elevated rights are required, add `priv:required` and end the description with the exact command to delegate (see existing rules for the wording).
4. Add tags: `cat:<category>`, one `env:` tag per system plus `env:host_level`, `risk:low|medium|high`, and framework tags you can justify. Rules that read sample or lab data instead of live configuration carry `evidence:sample`; rules whose output is synthetic carry `evidence:simulated`. Reports label their results accordingly. Use the tag prefixes listed in the README; add `std:CIS` whenever you add a `std:CIS_Controls_v8:` tag. Do not add CIS Benchmark section numbers.
5. In the pull request, include sample command output for a passing and a failing host, so reviewers can check the regular expressions.

The `Validate rules` workflow checks every file against `schema/rule.schema.json`, compiles every regular expression, and checks file names, folders, duplicate names, uids and former names. Please make sure it passes. `python3 tools/build_pack.py --version X` builds a pack from your checkout (add `--key` to sign it).

## Adding a framework

Tag the rules `std:<id>:<control>` and add `frameworks/<id>.json` with the report wording (see `schema/framework.schema.json` and the existing profiles). Use the official name, keep `description` to one sentence starting "Selected automated technical checks associated with", and keep `legal_context` factual: who must comply and what is at stake, without inventing fines, dates or article numbers. Never claim independent verification, certification, implementation, operating effectiveness or compliance: a passing check shows only that one host matched one expected technical state. The `Validate rules` workflow checks every profile against the schema.

## Mapping corrections

If you believe a framework mapping is wrong or missing, open an issue or pull request that cites the control text. Mappings are informative and are reviewed conservatively.

## License of contributions

By submitting a contribution you agree that it is licensed under the Apache License 2.0, as described in section 5 of the license.
