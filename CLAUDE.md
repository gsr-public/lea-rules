# CLAUDE.md - lea-open-rules

## Remediation key: `_remedy`, never `remedy`
- Every rule stores remediation commands under `cmd._remedy` (also when empty: `"_remedy": []`)
- Purpose: show the remediation commands while keeping remediation disabled by default; the LEA server only runs `cmd.remedy` (`server/routes_client.py`)
- New or edited rules must use `_remedy`; never add a `remedy` key
- `schema/rule.schema.json` requires `_remedy` in `cmd`; keep schema, README ("Remediation is disabled by default") and CONTRIBUTING in sync with this convention
- Enabling remediation = renaming `_remedy` to `remedy` at import time, done by the user, not in this repository

## Remedies and sudo: `REMEDY_SUDO`
- Every rule with a Linux remedy has the parameter `{"name": "REMEDY_SUDO", "value": "no", "type": "internal"}`; rules without a remedy do not
- Every Linux remedy command starts with `case '%REMEDY_SUDO%' in yes) s='sudo -n';; *) s='';; esac; ` and puts `$s` before each step that needs root, including reads of root-only paths; files are written with `| $s tee`, never `>`; never wrap the whole remedy in `$s sh -c`
- The agent runs as `lea` without sudo rights (`../LEA/client/deploy/deploy.sh`); `no` = run as the agent user (works with a root agent), `yes` = `sudo -n` per step
- The description explains REMEDY_SUDO and ends with `Required sudo rule (remedy only, with REMEDY_SUDO set to yes): ...` listing every `$s` command with full path and exact, sudoers-escaped arguments; it warns when the entry amounts to root (write access to a file root runs or trusts) and never suggests wildcards for varying arguments
- The remedy must print nothing and make the check pass on the validation run right after it (README "How evaluation works")

## Could not check: `unknown_re`, keep stderr
- Every expect block carries `unknown_re` (Linux/macOS `{"stderr": "Permission denied|Operation not permitted"}`, Windows the PowerShell access-denied pattern, see CONTRIBUTING); the LEA server records a match as *Could not check*, never a failure (`server/routes_client.py`)
- Commands keep stderr: no `2>/dev/null` except in the `cat /proc/*/comm 2>/dev/null | grep -q` service guard
- Never put an access marker (`Permission denied`, `LEA_RULE_no_access`) in `not_re`: a `not_re` match is a proven violation and wins over `unknown_re`

## Rule identity: `uid`
- Every rule has a `uid` (UUID v4). Never change or reuse it; LEA deployments track rules and their versions by uid
- New rule = new uid; renamed rule = same uid, old name appended to `former_names`; withdrawn rule = file deleted and an entry in `retired.json`
- The validate workflow rejects duplicate uids and former names that clash with other rules
- Framework profiles: `frameworks/<id>.json` (report wording, `schema/framework.schema.json`), `id` = file name = the `<id>` of `std:<id>` tags; new standard = tag rules + add a profile; keep legal text factual
- Packs: `tools/build_pack.py` (the LEA repo runs it via `./lea_release.sh rules` and signs with the GSR ed25519 rule-signing key)

## Optional `parameters`: values sites can change
- Shape: `[{"name": "NAME", "value": "default", "type": "internal"}]`; the value is always a string. Placeholders are `%NAME%`; give every parameter of a rule a default that keeps the rule's documented behavior
- `internal` (the default type): the LEA server replaces `%NAME%` by plain text substitution in the whole `cmd` object (validation, expect `re`/`not_re`/`unknown_re`, remedy) before sending commands and before evaluating results (`substitute_variables` in `server/LEAServer.py`, LEA repo `../LEA`). Nothing quotes or checks the value: put it inside single quotes in shell, and treat an unexpected value like the default (`case` with a default branch)
- Other types: `environment` (environment variable on the agent), `file` (temporary file), `platform` (per-host value from `field`, e.g. `client.uuid`); `"secret": true` hides the value and keeps rules away from hosts in probation. `%LEA_*%` names are reserved: built-ins (`%LEA_UUID%`) or declared parameters only
- Deployments own the values: a pack update keeps each site's values and adds new parameters with their defaults (`merged_parameters` in `server/rule_catalog.py`); changing a value keeps the rule's version. A parameter the pack renames or removes stays on existing instances with the site's value but is no longer used, and a renamed one starts from its default, so treat parameter names like uids
- Explain every parameter (name, values, default, effect) in the rule description: the LEA console shows only the name and value
- Never add parameters to existing rules without a request

## Optional `schedule`: run at set times
- A rule may carry `schedule` (`slots` of `{days: "daily" | [0..6, 0 = Monday], at: "HH:MM"}`, optional `fallback_tz`, `missed` run|skip, `max_age_hours`, `on_time_minutes`); shape in `schema/rule.schema.json`, explained in README "Rules that run at set times"
- Times are each host's local time; LEA decides at check-in (LEA releases after 2.2.1; earlier releases ignore the field and use `cycle`)
- `cycle` stays required on every rule; add `schedule` only when time of day matters, never to existing rules without a request
- A pack schedule is only the default for new rule instances; deployments own their schedule, and a changed schedule makes a new rule version

## Optional `cmd_info_attr`: set a host attribute from the output
- Only with a non-empty `cmd_info_key`; values `owner`, `contact`, `criticality`, `label:<name>` (label names: lowercase letters, digits, `.`, `_`, `-`); pattern in `schema/rule.schema.json`
- LEA (after 2.2.1) writes the first non-empty stdout line of an exit-0 check to that host attribute and locks it on the host while the rule is active
- Never add it to existing rules without a request
