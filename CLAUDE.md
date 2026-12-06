# CLAUDE.md - lea-open-rules

## Remediation key: `_remedy`, never `remedy`
- Every rule stores remediation commands under `cmd._remedy` (also when empty: `"_remedy": []`)
- Purpose: show the remediation commands while keeping remediation disabled by default; the LEA server only runs `cmd.remedy` (`server/routes_client.py`)
- New or edited rules must use `_remedy`; never add a `remedy` key
- `schema/rule.schema.json` requires `_remedy` in `cmd`; keep schema, README ("Remediation is disabled by default") and CONTRIBUTING in sync with this convention
- Enabling remediation = renaming `_remedy` to `remedy` at import time, done by the user, not in this repository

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

## Optional `schedule`: run at set times
- A rule may carry `schedule` (`slots` of `{days: "daily" | [0..6, 0 = Monday], at: "HH:MM"}`, optional `fallback_tz`, `missed` run|skip, `max_age_hours`, `on_time_minutes`); shape in `schema/rule.schema.json`, explained in README "Rules that run at set times"
- Times are each host's local time; LEA decides at check-in (LEA releases after 2.2.1; earlier releases ignore the field and use `cycle`)
- `cycle` stays required on every rule; add `schedule` only when time of day matters, never to existing rules without a request
- A pack schedule is only the default for new rule instances; deployments own their schedule, and a changed schedule makes a new rule version

## Optional `cmd_info_attr`: set a host attribute from the output
- Only with a non-empty `cmd_info_key`; values `owner`, `contact`, `criticality`, `label:<name>` (label names: lowercase letters, digits, `.`, `_`, `-`); pattern in `schema/rule.schema.json`
- LEA (after 2.2.1) writes the first non-empty stdout line of an exit-0 check to that host attribute and locks it on the host while the rule is active
- Never add it to existing rules without a request
