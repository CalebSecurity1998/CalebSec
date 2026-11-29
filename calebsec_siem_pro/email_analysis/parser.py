import ipaddress
import re
from email import policy
from email.parser import BytesHeaderParser
from email.utils import getaddresses, parsedate_to_datetime

MAX_BYTES = 2 * 1024 * 1024
MAX_HEADER = 128 * 1024


def analyze(raw, trusted=(), blocked=()):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError("Empty input or input exceeds 2 MiB")
    header = re.split(rb"\r?\n\r?\n", raw, maxsplit=1)[0]
    if len(header) > MAX_HEADER:
        raise ValueError("Header exceeds 128 KiB")
    msg = BytesHeaderParser(policy=policy.default).parsebytes(header + b"\n\n")
    if not msg.keys():
        raise ValueError("No email headers found")

    def values(name):
        return [str(v) for v in msg.get_all(name, [])]

    def domains(name):
        return sorted(
            {
                a.rsplit("@", 1)[1].lower().rstrip(".")
                for _, a in getaddresses(values(name))
                if "@" in a
            }
        )

    sender, reply, ret = domains("From"), domains("Reply-To"), domains("Return-Path")
    findings = []

    def flag(label, points):
        findings.append({"label": label, "points": points})

    if len(sender) != 1 or len(values("From")) != 1:
        flag("Missing or ambiguous From identity", 15)
    if sender and reply and sender != reply:
        flag("Reply-To domain differs from From (review context)", 10)
    if sender and ret and sender != ret:
        flag("Return-Path domain differs from From (may be legitimate)", 5)
    auth = []
    chosen = None
    # Trust is an operator assertion about provenance, not a cryptographic verification.
    for value in values("Authentication-Results"):
        service = value.split(";", 1)[0].strip().split()
        service = service[0].lower() if service else ""
        results = {}
        for method, status in re.findall(
            r"(?:^|;)\s*(spf|dkim|dmarc)\s*=\s*([a-z]+)", value, re.I
        ):
            results.setdefault(method.lower(), []).append(status.lower())
        auth.append({"service": service, "results": results, "raw": value})
        if chosen is None and service in trusted:
            chosen = results
    statuses = {
        k: "/".join(sorted(set((chosen or {}).get(k, [])))) or "unknown"
        for k in ("spf", "dkim", "dmarc")
    }
    if chosen is None:
        flag("No operator-trusted Authentication-Results; results are unverified", 0)
    else:
        if statuses["dmarc"] == "fail":
            flag("Reported DMARC failure", 25)
        for key in ("spf", "dkim"):
            if statuses[key] == "fail":
                flag("Reported " + key.upper() + " failure", 10)
    relays = []
    ips = set()
    previous = None
    for value in reversed(values("Received")):
        hop_ips = []
        for candidate in re.findall(
            r"\[([^\]]+)\]|(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])", value
        ):
            try:
                ip = str(
                    ipaddress.ip_address(
                        (candidate[0] or candidate[1]).removeprefix("IPv6:")
                    )
                )
            except ValueError:
                continue
            if ip not in hop_ips:
                hop_ips.append(ip)
            ips.add(ip)
        stamp = None
        delay = None
        try:
            dt = parsedate_to_datetime(value.rsplit(";", 1)[1].strip())
            if dt.tzinfo is not None:
                stamp = dt.isoformat()
                delay = (dt - previous).total_seconds() if previous else None
                previous = dt
        except (ValueError, TypeError, IndexError, OverflowError):
            pass
        relays.append(
            {"raw": value, "ips": hop_ips, "timestamp": stamp, "delay_seconds": delay}
        )
    if any(
        h["delay_seconds"] is not None and h["delay_seconds"] < -300 for h in relays
    ):
        flag("Relay timestamps out of sequence (possible clock skew)", 10)
    indicators = sorted(ips | set(sender + reply + ret))
    matches = sorted(set(indicators) & set(blocked))
    if matches:
        flag("Local blocklist match: " + ", ".join(matches), 30)
    score = min(100, sum(f["points"] for f in findings))
    severity = (
        "Critical"
        if score >= 80
        else "High"
        if score >= 60
        else "Medium"
        if score >= 40
        else "Low"
        if score >= 20
        else "Informational"
    )
    return {
        "subject": str(msg.get("Subject", "")),
        "from": values("From"),
        "reply_to": values("Reply-To"),
        "return_path": values("Return-Path"),
        "message_id": str(msg.get("Message-ID", "")),
        "date": str(msg.get("Date", "")),
        "authentication": auth,
        "statuses": statuses,
        "relays": relays,
        "indicators": indicators,
        "findings": findings,
        "score": score,
        "severity": severity,
        "trusted_auth": chosen is not None,
        "mitre": "T1566 (potential phishing; not confirmed)",
    }
