"""Shared builder for the application service rules ; run from the repository root: python3 tools/application_services/<engine>.py .."""
import json, pathlib, re, uuid
HERE = pathlib.Path(__file__).parent
UIDS = HERE / 'uids.json'
uids = json.loads(UIDS.read_text()) if UIDS.exists() else {}
T = {
 'priv': "CIS CIS_Controls_v8:5.4 CIS_Controls_v8:6.8 NIST_800-53:AC-6 ISO27001:A.8.2 SOC2:CC6.3 CMMC:AC.L2-3.1.5 PCI_DSS_4:7.2.2 NIS2:Art21.2(i) DORA:Art9 HIPAA:164.312(a)(1) NIST_CSF_2:PR.AA-05",
 'auth': "CIS CIS_Controls_v8:4.7 CIS_Controls_v8:5.2 NIST_800-53:IA-2 NIST_800-53:IA-5 ISO27001:A.8.5 SOC2:CC6.1 CMMC:IA.L2-3.5.2 PCI_DSS_4:8.3.1 NIS2:Art21.2(i) DORA:Art9 HIPAA:164.312(d) NIST_CSF_2:PR.AA-03",
 'pw': "CIS CIS_Controls_v8:5.2 NIST_800-53:IA-5 NIST_800-53:IA-5(1) ISO27001:A.5.17 SOC2:CC6.1 CMMC:IA.L2-3.5.7 PCI_DSS_4:8.3.6 NIS2:Art21.2(i) DORA:Art9 HIPAA:164.308(a)(5)(ii)(D) NIST_CSF_2:PR.AA-01",
 'hash': "CIS CIS_Controls_v8:5.2 NIST_800-53:IA-5(1) ISO27001:A.8.5 ISO27001:A.8.24 SOC2:CC6.1 CMMC:IA.L2-3.5.10 PCI_DSS_4:8.3.2 NIS2:Art21.2(h) DORA:Art9 HIPAA:164.312(d) NIST_CSF_2:PR.AA-01",
 'tls': "CIS CIS_Controls_v8:3.10 NIST_800-53:SC-8 NIST_800-53:SC-13 ISO27001:A.8.24 SOC2:CC6.7 CMMC:SC.L2-3.13.8 PCI_DSS_4:4.2.1 NIS2:Art21.2(h) DORA:Art9 HIPAA:164.312(e)(1) NIST_CSF_2:PR.DS-02",
 'rest': "CIS CIS_Controls_v8:3.11 NIST_800-53:SC-28 ISO27001:A.8.24 SOC2:CC6.1 CMMC:SC.L2-3.13.16 PCI_DSS_4:3.5.1 NIS2:Art21.2(h) DORA:Art9 HIPAA:164.312(a)(2)(iv) NIST_CSF_2:PR.DS-01",
 'audit': "CIS CIS_Controls_v8:8.2 NIST_800-53:AU-2 NIST_800-53:AU-12 ISO27001:A.8.15 SOC2:CC7.2 CMMC:AU.L2-3.3.1 PCI_DSS_4:10.2.1 NIS2:Art21.2(b) DORA:Art10 HIPAA:164.312(b) NIST_CSF_2:PR.PS-04",
 'patch': "CIS CIS_Controls_v8:2.2 NIST_800-53:SA-22 NIST_800-53:SI-2 ISO27001:A.8.8 SOC2:CC7.1 CMMC:SI.L2-3.14.1 PCI_DSS_4:6.3.3 NIS2:Art21.2(e) DORA:Art9 HIPAA:164.308(a)(1)(ii)(B) NIST_CSF_2:PR.PS-02",
 'hard': "CIS CIS_Controls_v8:4.1 CIS_Controls_v8:4.8 NIST_800-53:CM-6 NIST_800-53:CM-7 ISO27001:A.8.9 SOC2:CC6.1 CMMC:CM.L2-3.4.2 PCI_DSS_4:2.2.6 NIS2:Art21.2(e) DORA:Art9 HIPAA:164.308(a)(1)(ii)(B) NIST_CSF_2:PR.PS-01",
 'backup': "CIS CIS_Controls_v8:11.2 NIST_800-53:CP-9 ISO27001:A.8.13 SOC2:A1.2 NIS2:Art21.2(c) DORA:Art12 HIPAA:164.308(a)(7)(ii)(A) NIST_CSF_2:PR.DS-11",
 'acct': "CIS CIS_Controls_v8:5.1 CIS_Controls_v8:5.3 NIST_800-53:AC-2 ISO27001:A.5.18 SOC2:CC6.2 CMMC:AC.L2-3.1.1 PCI_DSS_4:8.2.6 NIS2:Art21.2(i) DORA:Art9 HIPAA:164.308(a)(4)(ii)(C) NIST_CSF_2:PR.AA-01",
 'mfa': "CIS CIS_Controls_v8:6.5 NIST_800-53:IA-2 ISO27001:A.8.5 SOC2:CC6.1 PCI_DSS_4:8.4.2 NIS2:Art21.2(j) DORA:Art9 HIPAA:164.312(d) NIST_CSF_2:PR.AA-03",
 'data': "CIS CIS_Controls_v8:3.2 NIST_800-53:CM-12 ISO27001:A.5.9 ISO27001:A.5.12 NIS2:Art21.2(i) HIPAA:164.308(a)(1)(ii)(A) NIST_CSF_2:ID.AM-07",
 'pqc': "NIST_800-53:SC-12 NIST_800-53:SC-13 ISO27001:A.8.24 SOC2:CC6.7 PCI_DSS_4:12.3.3 NIS2:Art21.2(h) DORA:Art9 NIST_CSF_2:PR.DS-02 NIST_PQC:FIPS-203 NIST_PQC:transition NCSC:PQC_readiness",
}
RISK = {'critical': 'high', 'high': 'high', 'medium': 'medium', 'low': 'low', 'informative': 'low'}
WIN_DENY = r"(?i)Access is denied|Access to the path .* is denied|Requested registry access is not allowed|UnauthorizedAccess|PermissionDenied|LEA_RULE_no_access"

def slug(n): return re.sub(r"[^a-z0-9]+", "-", n.replace("+", "plus").lower()).strip("-")

class Engine:
    def __init__(s, title, guard, setup, client, params, account_note='', end='', filt='', win=None, limits=''):
        s.title, s.guard, s.setup, s.client, s.params, s.end, s.filt, s.win, s.limits = title, guard, setup, client, params, end, filt, win, limits
        s.rules = []
    def sh(s, query):
        f = f" | {s.filt}" if s.filt else ''
        return (f"if cat /proc/*/comm 2>/dev/null | grep -qE '{s.guard}'; then\n{s.setup.strip()}\n"
                f"out=$({s.client.replace('@QUERY@', query.strip() + chr(10) + s.end)}\n)\n"
                f"printf '%s\\n' \"$out\"{f}\n"
                f"case \"$out\" in *LEA_RULE_query_ok*) ;; *) echo 'LEA_RULE_no_access: {s.title} login or query failed' >&2;; esac\n"
                "elif [ -r /proc/1/comm ]; then echo 'LEA_RULE_no_service'; "
                "else echo 'LEA_RULE_proc_hidden: /proc/1/comm: Permission denied (hidepid)' >&2; fi")
    def add(s, name, sev, tags, what, query, bad, label, need='', unknown='', internal=(), more_tags='', only='', intro=''):
        ok = r"(?m)^LEA_RULE_no_service\r?$|" + (f"^{need}[\\s\\S]*" if need else '') + r"^LEA_RULE_query_ok\r?$"
        params = [{"name": n, "value": v, "type": "environment", **({"secret": True} if sec else {})} for n, v, sec, _ in s.params]
        params += [{"name": n, "value": v, "type": "internal"} for n, v, _ in internal]
        extra = ''.join(f" Rule parameter {n} (type internal, default {v}): {d}." for n, v, d in internal)
        text = (what + extra + (intro or " Ships inactive: create the check account first (script and parameters in docs/application-services.md), then activate the rule. ") +
                f"Passes with LEA_RULE_no_service when {s.title} does not run on the host; reports Could not check when the client program is missing{" or the server gives another answer than accepted or refused" if "failed logins" in intro else ", the login is refused or a right is missing"}. "
                f"Limits: one {s.title} instance per host.{(' ' + s.limits) if s.limits else ''} "
                "Connection parameters (type environment; LEA environment variables of the same name on the host or group win over the rule's values): "
                + '; '.join(f"{n} = {d}{', secret' if sec else ''} (default {v or 'empty'})" for n, v, sec, d in s.params) + '.')
        val, exp = [], []
        if s.win: bad = re.sub(r'(?<!\\)(?<!\\r\?)\$', lambda m: r'\r?$', bad)  # Windows output ends lines with \r\n
        systems = [only] if only else ['Linux'] + (['Windows'] if s.win else [])
        for osn in systems:
            val.append({"command": s.sh(query) if osn == 'Linux' else s.win(query), "system": [osn], "distribution": []})
            unk = {"stderr": "Permission denied|Operation not permitted|LEA_RULE_no_access" if osn == 'Linux' else WIN_DENY}
            if unknown: unk["stdout"] = unknown
            exp.append({"system": [osn], "distribution": [], "re": {"stdout": ok}, **({"not_re": {"stdout": bad}} if bad else {}), "unknown_re": unk, "label": label})
        s.rules.append({"uid": uids.setdefault(name, str(uuid.uuid4())), "name": name, "description": text, "active": False, "category": "application_services",
            "severity": sev, "cycle": 86400, "cmd_info_key": None, "cmd": {"validation": val, "expect": exp, "_remedy": [], "system": []}, "parameters": params,
            "tags": ['std:' + t for t in (T[tags] + ' ' + more_tags).split()] + ["cat:application_services"] + [f"env:{o.lower()}" for o in systems] + ["env:host_level", f"risk:{RISK[sev]}"]})
    def write(s, root):
        for r in s.rules:
            on = [v['system'][0] for v in r['cmd']['validation']]
            d = pathlib.Path(root) / 'rules' / ('multi' if len(on) > 1 else on[0].lower()) / 'application_services'
            d.mkdir(parents=True, exist_ok=True)
            for st in ('re', 'not_re', 'unknown_re'):
                for e in r['cmd']['expect']:
                    for p in e.get(st, {}).values(): re.compile(p)
            (d / f"{slug(r['name'])}.json").write_text(json.dumps(r, indent=2, ensure_ascii=False) + "\n")
        UIDS.write_text(json.dumps(uids, indent=1))
        print(s.title, len(s.rules))

def need_client(var, default, title):
    return f'bin=${{{var}:-{default}}}\nif ! command -v "$bin" >/dev/null; then echo "LEA_RULE_no_access: {title} client $bin not found" >&2; exit 0; fi'
