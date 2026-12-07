#!/usr/bin/env python3
"""Shadowrocket 本次配置的离线审计器，Python 3.10+，仅使用标准库。

仅处理本次文件使用的语法。所有路由测试以连接已进入 Rule、当前使用配置模式、
无其他模块、一次仅有一个候选地址为前提。域名按 DNS 标签边界匹配。
UA 用例假设头不可见。GEOIP、ASN 仅接受用例给定的分类，未知返回 UNKNOWN。
脚本不会发起 DNS 查询、读取设备数据库或连接测试目标。--json 输出完整逐项记录。
"""
import argparse
import difflib
import hashlib
import ipaddress
import json
import re
import shlex
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit


OPTIMIZED_SHA = "03171ff98854d35caafaf4f36f133e06c13d122d7b0b10e9c1528c70750dbf6f"
DOMAINS = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}
CIDRS = {"IP-CIDR", "IP-CIDR6"}
ADDRESS_TYPES = CIDRS | {"GEOIP", "IP-ASN"}
SECTIONS = {"general", "rule", "host", "url rewrite"}
BOOL_KEYS = set("""
bypass-system ipv6 prefer-ipv6 dns-direct-system icmp-auto-reply always-reject-url-rewrite
private-ip-answer dns-direct-fallback-proxy use-local-host-item-for-proxy
""".split())
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z", re.I)
SHARED = set("""
akadns.net akamai.net akamaihd.net akamaized.net edgesuite.net edgekey.net
cloudfront.net amazonaws.com cloudflare.com cloudflare.net fastly.net
azureedge.net azurefd.net windows.net googleapis.com googleusercontent.com
myqcloud.com tencent-cloud.net alikunlun.com ccgslb.com ccgslb.net yunjiasu-cdn.net
chinanetcenter.com 8686c.com msecnd.net amazonaws.com.cn aliyuncs.com
alicdn.com tbcache.com
""".split())
DNS_URLS = {"https://1.1.1.1/dns-query#proxy", "https://dns.google/dns-query#proxy"}
LOCAL_NETWORKS = tuple(map(ipaddress.ip_network, """
10.0.0.0/8 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4
255.255.255.255/32 ::1/128 fc00::/7 fe80::/10 ff01::/16 ff02::/16
""".split()))
LEGACY_EXCLUSIONS = {"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.51.100.0/24", "203.0.113.0/24"}


def hostname(value):
    return len(value) <= 253 and all(LABEL.fullmatch(label) for label in value.split("."))


def suffix(host, base):
    return host == base or host.endswith("." + base)


def local_scope(network):
    return any(network.version == base.version and network.subnet_of(base) for base in LOCAL_NETWORKS)


def domain_match(kind, value, host):
    if kind == "DOMAIN":
        return value == host
    if kind == "DOMAIN-SUFFIX":
        return suffix(host, value)
    return value in host


@dataclass(frozen=True)
class Rule:
    line: int
    kind: str
    target: str
    policy: str
    no_resolve: bool = False
    network: object = None

    def render(self):
        fields = [self.kind, self.policy] if self.kind == "FINAL" else [self.kind, self.target, self.policy]
        if self.no_resolve:
            fields.append("no-resolve")
        return ",".join(fields)


@dataclass
class Profile:
    digest: str
    rules: list = field(default_factory=list)
    general: dict = field(default_factory=dict)
    hosts: dict = field(default_factory=dict)
    rewrites: list = field(default_factory=list)
    findings: list = field(default_factory=list)

    def note(self, level, kind, line, detail):
        self.findings.append(dict(level=level, kind=kind, line=line, detail=detail))


def parse_rule(text, line):
    parts = [item.strip() for item in text.split(",")]
    kind = parts[0].upper()
    if kind not in DOMAINS | ADDRESS_TYPES | {"FINAL", "USER-AGENT"}:
        raise ValueError("rule type outside this validator's supported subset: " + kind)
    if not all(parts):
        raise ValueError("empty rule field")
    no_resolve = len(parts) == 4 and parts[-1].lower() == "no-resolve" and kind in ADDRESS_TYPES
    size = 2 if kind == "FINAL" else (4 if no_resolve else 3)
    if len(parts) != size:
        raise ValueError("invalid rule arity or modifier")
    target = "" if kind == "FINAL" else parts[1]
    policy = parts[1 if kind == "FINAL" else 2].upper()
    if policy not in {"DIRECT", "PROXY", "REJECT"}:
        raise ValueError("unsupported policy")
    net = None
    if kind in DOMAINS:
        target = target.lower()
        if kind == "DOMAIN-KEYWORD":
            if not re.fullmatch(r"[a-z0-9._-]+", target):
                raise ValueError("unsupported domain keyword")
        elif not hostname(target):
            raise ValueError("invalid DNS labels")
    elif kind in CIDRS:
        if "/" not in target:
            raise ValueError("missing CIDR prefix")
        net = ipaddress.ip_network(target, strict=True)
        target = str(net)
        if kind == "IP-CIDR6" and net.version != 6:
            raise ValueError("IP-CIDR6 requires IPv6")
    elif kind == "IP-ASN":
        if not target.isdecimal() or not 1 <= int(target) <= 4294967295:
            raise ValueError("invalid ASN")
    elif kind == "GEOIP":
        target = target.upper()
        if not re.fullmatch("[A-Z]{2}", target):
            raise ValueError("invalid country code")
    return Rule(line, kind, target, policy, no_resolve, net)


def validate_setting(profile, line, key, value):
    if key in BOOL_KEYS:
        if value.lower() not in {"true", "false"}:
            raise ValueError("invalid boolean")
    elif key == "tun-excluded-routes":
        for item in value.split(","):
            net = ipaddress.ip_network(item.strip(), strict=True)
            if not local_scope(net):
                profile.note("warning" if str(net) in LEGACY_EXCLUSIONS else "error", "bypass", line,
                             "TUN exclusion outside reviewed LAN/multicast/broadcast ranges: " + str(net))
    elif key == "skip-proxy":
        for token in value.split(","):
            item = token.strip()
            if "/" in item:
                net = ipaddress.ip_network(item, strict=True)
                if not local_scope(net):
                    profile.note("error", "skip-proxy", line, "large/public system proxy bypass")
            elif not hostname(item.removeprefix("*.")):
                raise ValueError("unsupported skip-proxy entry")
            elif item not in {"localhost", "*.local", "captive.apple.com"}:
                profile.note("warning", "skip-proxy-host", line, "unreviewed bypass host")
    elif key in {"dns-server", "fallback-dns-server"}:
        for item in value.split(","):
            u = urlsplit(item.strip())
            if not (u.scheme == "https" and u.hostname and u.path and u.fragment.lower() == "proxy"):
                profile.note("error", "dns-profile", line, "expected a proxy-tagged HTTPS resolver")
            elif item.strip() not in DNS_URLS:
                profile.note("error", "dns-endpoint", line, "resolver outside the two reviewed HTTPS endpoints")
    elif key == "udp-policy-not-supported-behaviour":
        if value.upper() != "REJECT":
            profile.note("error", "udp-fallback", line, "unsupported UDP must be rejected")
    else:
        profile.note("error", "unsupported", line, "unreviewed General option " + key)


def read_profile(path):
    raw = path.read_bytes()
    profile = Profile(hashlib.sha256(raw).hexdigest())
    section = None
    seen = set()
    for line, row in enumerate(raw.decode("utf-8-sig").splitlines(), 1):
        text = row.strip()
        if not text or text.startswith(("#", ";", "//")):
            continue
        if re.fullmatch(r"\[[^\[\]]+\]", text):
            section = text[1:-1].strip().lower()
            if section not in SECTIONS or section in seen:
                profile.note("error", "section", line, "unsupported or repeated section " + section)
            seen.add(section)
            continue
        try:
            if section == "rule":
                rule = parse_rule(text, line)
                profile.rules.append(rule)
                if rule.kind == "IP-CIDR" and rule.network.version == 6:
                    profile.note("warning", "ipv6-form", line, "legacy mixed-family spelling; client-version dependent")
            elif section in {"general", "host"}:
                key, sep, value = text.partition("=")
                key, value = key.strip().lower(), value.strip()
                if not sep or not key or not value:
                    raise ValueError("expected key = value")
                mapping = profile.general if section == "general" else profile.hosts
                if key in mapping:
                    profile.note("error", "duplicate-key", line, key)
                mapping[key] = value
                if section == "general":
                    validate_setting(profile, line, key, value)
                else:
                    if not hostname(key):
                        raise ValueError("unsupported Host key")
                    ipaddress.ip_address(value)
                    if (key, value) != ("localhost", "127.0.0.1"):
                        profile.note("error", "host-map", line, "mapping outside reviewed localhost entry")
            elif section == "url rewrite":
                # Only the three-field redirect form in this file is recognized.
                fields = shlex.split(text, comments=False, posix=True)
                if len(fields) != 3 or fields[2] not in {"301", "302", "307", "308"}:
                    raise ValueError("unsupported redirect syntax")
                pattern, destination, status = fields
                if destination != "https://www.google.com$2":
                    profile.note("error", "rewrite-target", line, "redirect outside reviewed destination")
                redirect = re.compile(pattern)
                profile.rewrites.append([line, pattern, destination, status])
                profile.note("warning", "redirect", line, "review pattern, destination and client visibility")
                for url in ("http://gXcn/", "http://googleXcn/"):
                    if redirect.search(url):
                        profile.note("warning", "rewrite-overmatch", line, "matches synthetic URL " + url)
            elif section is None:
                raise ValueError("content outside section")
        except (ValueError, re.error) as exc:
            profile.note("error", "syntax", line, str(exc))
    for missing in sorted({"general", "rule"} - seen):
        profile.note("error", "section", 0, "missing section " + missing)
    return profile


def covers(a, b):
    """True only when b's entire observable match set is contained in a's."""
    if a.kind == "FINAL":
        return True
    if a.kind in DOMAINS and b.kind in DOMAINS:
        if b.kind == "DOMAIN":
            return domain_match(a.kind, a.target, b.target)
        if a.kind == "DOMAIN-KEYWORD":
            return a.target in b.target
        return a.kind == b.kind == "DOMAIN-SUFFIX" and suffix(b.target, a.target)
    if a.no_resolve and not b.no_resolve:
        return False
    if a.kind in CIDRS and b.kind in CIDRS:
        return a.network.version == b.network.version and b.network.subnet_of(a.network)
    return a.kind == b.kind and a.target == b.target


def analyze(profile):
    rules = profile.rules
    for i, cur in enumerate(rules):
        if cur.kind == "USER-AGENT":
            profile.note("info", "ua-visibility", cur.line, "request-header availability requires device logs")
        cross_keyword = []
        for prev in rules[:i]:
            if covers(prev, cur):
                if prev.render() == cur.render():
                    kind = "duplicate"
                elif prev.policy != cur.policy:
                    kind = "shadow-conflict"
                else:
                    kind = "shadow-same"
                profile.note("error" if kind != "shadow-same" else "warning", kind, cur.line,
                             f"L{prev.line} {prev.render()} covers {cur.render()}")
            elif prev.policy != cur.policy and cur.kind != "FINAL" and covers(cur, prev):
                profile.note("info", "ordered-exception", cur.line, f"earlier L{prev.line} {prev.render()}")
            elif (prev.policy == cur.policy and cur.kind == "DOMAIN-SUFFIX"
                  and prev.kind in {"DOMAIN", "DOMAIN-SUFFIX"} and covers(cur, prev)):
                profile.note("info", "same-policy-parent", prev.line,
                             f"later parent L{cur.line} {cur.render()} also has this policy")
            elif (prev.policy != cur.policy and {prev.kind,cur.kind} <= DOMAINS
                  and "DOMAIN-KEYWORD" in {prev.kind,cur.kind}
                  and "DOMAIN" not in {prev.kind,cur.kind}):
                cross_keyword.append(str(prev.line))
        if cross_keyword:
            profile.note("info", "possible-keyword-overlap", cur.line,
                         "may intersect earlier opposite policies at lines " + ", ".join(cross_keyword))
        if cur.kind == "DOMAIN-SUFFIX" and cur.policy == "DIRECT" and cur.target in SHARED:
            profile.note("error", "shared-direct", cur.line, cur.target)
    if [r.render() for r in rules[-2:]] != ["GEOIP,CN,DIRECT", "FINAL,PROXY"]:
        profile.note("error", "tail", 0, "expected GEOIP,CN,DIRECT followed by FINAL,PROXY")
    for key, value in {"bypass-system": "false", "ipv6": "true", "prefer-ipv6": "false",
                       "udp-policy-not-supported-behaviour": "reject",
                       "dns-direct-system": "true", "dns-direct-fallback-proxy": "false"}.items():
        if profile.general.get(key, "").lower() != value:
            profile.note("error", "setting", 0, "expected " + key + " = " + value)
    for key in ("dns-server", "fallback-dns-server"):
        if key not in profile.general:
            profile.note("error", "dns-profile", 0, "missing " + key)


@dataclass(frozen=True)
class Case:
    name: str
    dest: str
    policy: str
    kinds: tuple
    resolved: str = ""
    country: str = ""
    asn: int = 0


def simulate(rules, case):
    """Replay a hostname-only or IP-literal flow; optional resolved is a simulated DNS reply."""
    try:
        address = ipaddress.ip_address(case.dest)
        host = None
    except ValueError:
        host = case.dest.rstrip(".").lower()
        address = None
    for rule in rules:
        if rule.kind == "FINAL":
            return rule.policy, rule
        if rule.kind in DOMAINS:
            if host and domain_match(rule.kind, rule.target, host):
                return rule.policy, rule
            continue
        if rule.kind == "USER-AGENT":
            continue  # All fixtures explicitly assume no visible UA.
        if address is None:
            if rule.no_resolve:
                continue
            if not case.resolved:
                return "UNKNOWN", rule
            address = ipaddress.ip_address(case.resolved)
        if rule.kind in CIDRS:
            if address in rule.network:
                return rule.policy, rule
        elif rule.kind == "GEOIP":
            if not case.country:
                return "UNKNOWN", rule
            if rule.target == case.country:
                return rule.policy, rule
        elif rule.kind == "IP-ASN":
            if not case.asn:
                return "UNKNOWN", rule
            if rule.target == str(case.asn):
                return rule.policy, rule
    return "UNMATCHED", None


def results(profile, cases):
    rows = []
    for case in cases:
        result, rule = simulate(profile.rules, case)
        row = dict(name=case.name, dest=case.dest, expected=case.policy, result=result,
                   line=rule.line if rule else 0, rule=rule.render() if rule else "",
                   ok=bool(rule and result == case.policy and rule.kind in case.kinds))
        rows.append(row)
    return rows


def diff(before, after):
    left, right = ([r.render() for r in cfg.rules] for cfg in (before, after))
    return list(difflib.unified_diff(left, right, fromfile="original rules", tofile="optimized rules", lineterm=""))


def summary(cfg, tests):
    return dict(sha256=cfg.digest, rule_count=len(cfg.rules), types=dict(Counter(r.kind for r in cfg.rules)),
                findings=cfg.findings, findings_by_kind=dict(Counter(f["kind"] for f in cfg.findings)),
                passed=sum(t["ok"] for t in tests), total=len(tests), cases=tests)


def main():
    here = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", nargs="?", type=Path, default=here.parent / "Shadowrocket.conf")
    parser.add_argument("--expect-sha256", default=OPTIMIZED_SHA)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    try:
        cfg = read_profile(args.config)
        analyze(cfg)
        if cfg.rewrites:
            cfg.note("error", "rewrite", 0, "release must not contain active rewrites")
        cases = [Case(**{**c, "kinds": tuple(c["kinds"])}) for c in json.loads((here / "test_cases.json").read_text())]
        report = summary(cfg, results(cfg, cases))
        ok = cfg.digest == args.expect_sha256.lower() and not any(f["level"] == "error" for f in cfg.findings) and report["passed"] == report["total"]
        report["ok"] = ok
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(f"SHA256 {cfg.digest} | {report['rule_count']} rules | {report['passed']}/{report['total']} cases")
            print(report["findings_by_kind"])
            print("PASS" if ok else "FAIL", "(offline checks only)")
        return 0 if ok else 1
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())
