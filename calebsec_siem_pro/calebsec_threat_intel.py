"""Read-only threat intelligence enrichment for public IP addresses and domains."""
import ipaddress
import os
import re
import threading
import time
from urllib.parse import quote
import requests
import dns.resolver


def public_ip(value):
    ip = ipaddress.ip_address(value)
    if not ip.is_global or ip.is_multicast:
        raise ValueError('Only globally routable unicast IP addresses are supported')
    return ip


def domain(value):
    value = value.rstrip('.').encode('idna').decode('ascii').lower()
    if len(value) > 253 or '.' not in value or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part) for part in value.split('.')):
        raise ValueError('Invalid domain')
    if value.endswith(('.local', '.internal', '.localhost', '.test', '.invalid', '.example')):
        raise ValueError('Private or reserved domain')
    return value


class Provider:
    def __init__(self, interval=1.0):
        self.interval = interval
        self._last = 0.0
        self._lock = threading.Lock()

    def pace(self):
        with self._lock:
            time.sleep(max(0, self.interval - (time.monotonic() - self._last)))
            self._last = time.monotonic()

    def get(self, url, headers, params=None):
        self.pace()
        try:
            r = requests.get(url, headers=headers, params=params, timeout=(5, 15), allow_redirects=False)
            if r.status_code == 404:
                return None
            if r.status_code == 429:
                raise RuntimeError('Provider rate limit reached; retry later')
            if not 200 <= r.status_code < 300:
                raise RuntimeError(f'Provider HTTP error {r.status_code}')
            return r.json()
        except (requests.RequestException, ValueError):
            raise RuntimeError('Provider request or response failed') from None


def result(provider, indicator, kind, status, details=None):
    return dict(provider=provider, indicator=indicator, type=kind, status=status, details=details or {})


class VirusTotal(Provider):
    def __init__(self, key=None, interval=16):
        super().__init__(interval)
        self.key = key or os.getenv('VIRUSTOTAL_API_KEY')
        if not self.key:
            raise ValueError('VIRUSTOTAL_API_KEY is required')

    def lookup(self, value, kind='ip'):
        if kind == 'ip':
            value, endpoint = str(public_ip(value)), 'ip_addresses'
        elif kind == 'domain':
            value, endpoint = domain(value), 'domains'
        elif kind == 'hash':
            if not re.fullmatch(r'(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})', value):
                raise ValueError('Expected MD5, SHA1 or SHA256')
            value, endpoint = value.lower(), 'files'
        else:
            raise ValueError('Supported types: ip, domain, hash')
        data = self.get(f'https://www.virustotal.com/api/v3/{endpoint}/{quote(value, safe="")}', {'x-apikey': self.key, 'Accept': 'application/json'})
        if data is None:
            return result('virustotal', value, kind, 'not_found')
        a = data['data']['attributes']
        return result('virustotal', value, kind, 'found', {'last_analysis_stats': a.get('last_analysis_stats'), 'reputation': a.get('reputation'), 'last_analysis_date': a.get('last_analysis_date')})


class AbuseIPDB(Provider):
    def __init__(self, key=None, interval=1):
        super().__init__(interval)
        self.key = key or os.getenv('ABUSEIPDB_API_KEY')
        if not self.key:
            raise ValueError('ABUSEIPDB_API_KEY is required')

    def lookup(self, value, max_age_days=90):
        value = str(public_ip(value))
        if not isinstance(max_age_days, int) or not 1 <= max_age_days <= 365:
            raise ValueError('max_age_days must be 1–365')
        data = self.get('https://api.abuseipdb.com/api/v2/check', {'Key': self.key, 'Accept': 'application/json'}, {'ipAddress': value, 'maxAgeInDays': max_age_days})
        if data is None:
            return result('abuseipdb', value, 'ip', 'not_found')
        a = data['data']
        return result('abuseipdb', value, 'ip', 'found', {k: a.get(k) for k in ('abuseConfidenceScore', 'totalReports', 'lastReportedAt', 'isWhitelisted', 'usageType', 'countryCode')})


class Spamhaus(Provider):
    def __init__(self, dqs_key=None, interval=1, resolver=None):
        super().__init__(interval)
        self.key = dqs_key or os.getenv('SPAMHAUS_DQS_KEY')
        if self.key and not re.fullmatch(r'[a-zA-Z0-9]+', self.key):
            raise ValueError('Invalid DQS key format')
        self.resolver = resolver or dns.resolver.Resolver()

    def lookup(self, value, kind='ip'):
        if kind == 'ip':
            ip = public_ip(value)
            value = str(ip)
            prefix = ip.reverse_pointer.removesuffix('.in-addr.arpa').removesuffix('.ip6.arpa')
            zone = 'zen'
            known = {'127.0.0.2', '127.0.0.3', '127.0.0.4', '127.0.0.9', '127.0.0.10', '127.0.0.11'}
        elif kind == 'domain':
            value = domain(value)
            prefix, zone = value, 'dbl'
            known = {f'127.0.1.{n}' for n in (2, 4, 5, 6, 102, 103, 104, 105, 106)}
        else:
            raise ValueError('Supported types: ip, domain')
        suffix = f'{self.key}.{zone}.dq.spamhaus.net' if self.key else f'{zone}.spamhaus.org'
        self.pace()
        try:
            answers = {str(x) for x in self.resolver.resolve(f'{prefix}.{suffix}.', 'A', lifetime=5, search=False)}
        except dns.resolver.NXDOMAIN:
            return result('spamhaus', value, kind, 'not_listed', {'zone': zone})
        except (dns.resolver.NoAnswer, dns.exception.DNSException):
            return result('spamhaus', value, kind, 'error', {'reason': 'DNS lookup failed or returned no A record'})
        if not answers or not answers <= known:
            return result('spamhaus', value, kind, 'error', {'reason': 'Unexpected or provider-error DNS response', 'codes': sorted(answers)})
        return result('spamhaus', value, kind, 'listed', {'zone': zone, 'codes': sorted(answers)})


import os
import re
import time
import threading
from concurrent.futures import ThreadPoolExecutor
from collections import OrderedDict

_CACHE = OrderedDict()
_LOCK = threading.Lock()
_POOL = ThreadPoolExecutor(max_workers=1)
_PENDING = set()
_CLIENTS = {}


def configuration():
    return {'virustotal': bool(os.getenv('VIRUSTOTAL_API_KEY')), 'abuseipdb': bool(os.getenv('ABUSEIPDB_API_KEY')), 'spamhaus': bool(os.getenv('SPAMHAUS_DQS_KEY') or os.getenv('SPAMHAUS_PUBLIC_DNS', '').lower() == 'true')}


def normalize(value, kind):
    value = value.strip()
    if kind == 'ip': return str(public_ip(value))
    if kind == 'domain': return domain(value)
    if kind == 'hash' and re.fullmatch(r'(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})', value): return value.lower()
    raise ValueError('Invalid indicator or unsupported type')


def lookup(value, kind):
    value = normalize(value, kind)
    key = (kind, value)
    with _LOCK:
        entry = _CACHE.get(key)
        if entry and time.monotonic() - entry[0] < 900: return entry[1]
        if key in _PENDING: return [{'provider': 'system', 'status': 'pending', 'details': {}}]
        if len(_PENDING) >= 8: return [{'provider': 'system', 'status': 'busy', 'details': {}}]
        _PENDING.add(key)
    results = []
    try:
        for name, cls, kinds in [('virustotal', VirusTotal, ('ip','domain','hash')), ('abuseipdb', AbuseIPDB, ('ip',)), ('spamhaus', Spamhaus, ('ip','domain'))]:
            if kind not in kinds: continue
            if not configuration()[name]:
                results.append({'provider': name, 'status': 'not_configured', 'details': {}}); continue
            try:
                with _LOCK:
                    if name not in _CLIENTS: _CLIENTS[name] = cls()
                    client = _CLIENTS[name]
                results.append(client.lookup(value) if name == 'abuseipdb' else client.lookup(value, kind))
            except Exception:
                results.append({'provider': name, 'status': 'error', 'details': {'reason': 'Provider request failed; verify credentials, quota and connectivity'}})
        with _LOCK:
            _CACHE[key] = (time.monotonic(), results)
            _CACHE.move_to_end(key)
            while len(_CACHE) > 256: _CACHE.popitem(last=False)
        return results
    finally:
        with _LOCK: _PENDING.discard(key)


def recent():
    with _LOCK:
        return [(kind, value, results) for (kind,value), (ts,results) in reversed(_CACHE.items()) if time.monotonic()-ts < 900][:20]


def enqueue_alerts(alerts):
    if os.getenv('THREAT_INTEL_AUTO_ENRICH', '').lower() != 'true': return
    # At most one bounded batch; never submit private or simulated reserved addresses.
    if not _BATCH.acquire(blocking=False): return
    values = []
    for alert in alerts:
        try: value = normalize(str(alert.get('src_ip','')), 'ip')
        except ValueError: continue
        if value not in values: values.append(value)
        if len(values) >= 3: break
    def run():
        try:
            for value in values: lookup(value, 'ip')
        finally: _BATCH.release()
    try: _POOL.submit(run)
    except Exception: _BATCH.release()

_BATCH = threading.Lock()


from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse
from jinja2 import Environment, select_autoescape

_PAGE = Environment(autoescape=select_autoescape(default_for_string=True)).from_string('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CalebSec | Threat Intelligence</title><style>body{background:#101827;color:#e5e7eb;font:16px system-ui;margin:0}main{max-width:1000px;margin:auto;padding:28px}a{color:#7dd3fc}section{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:20px;margin:18px 0}input,select,button{font:inherit;padding:10px;margin:5px;border-radius:6px;max-width:100%}input{width: min(480px,90%)}pre{white-space:pre-wrap;overflow-wrap:anywhere}button{cursor:pointer}small{color:#bac6d6}</style></head><body><main><a href="/">← CalebSec Dashboard</a><h1>Threat Intelligence</h1><section><h2>Provider configuration</h2>{% for name, enabled in configuration.items() %}<p>{{ name }}: {{ \'Configured — connectivity not yet verified\' if enabled else \'Not configured\' }}</p>{% endfor %}<small>Actual lookup results below indicate whether a provider responded. No result is proof that an indicator is safe.</small></section><section><h2>IOC reputation lookup</h2><form method="post"><input type="hidden" name="token" value="{{ csrf_token }}"><select name="kind">{% for item in [\'ip\',\'domain\',\'hash\'] %}<option {% if kind == item %}selected{% endif %}>{{ item }}</option>{% endfor %}</select><input name="indicator" value="{{ indicator }}" required maxlength="253" placeholder="Public IP, domain or file hash"><button>Lookup</button></form><p>Queries send the indicator to external providers. Only submit authorized, non-sensitive indicators.</p>{% if error %}<p role="alert">{{ error }}</p>{% endif %}{% for result in results %}<h3>{{ result.provider }} — {{ result.status }}</h3><pre>{{ result.details | tojson(indent=2) }}</pre>{% endfor %}</section><section><h2>Recent enrichment (in-memory, 15 minutes)</h2>{% for kind, value, items in recent %}<details><summary>{{ kind }}: {{ value }}</summary><pre>{{ items | tojson(indent=2) }}</pre></details>{% else %}<p>No recent results.</p>{% endfor %}</section></main></body></html>\n')


def build_router(templates, require_admin, protected_action, csrf_token, validate_csrf):
    router = APIRouter()
    def page(request, indicator='', kind='ip', results=None, error=''):
        return HTMLResponse(_PAGE.render(**{'csrf_token':csrf_token(request),'configuration':configuration(),'indicator':indicator,'kind':kind,'results':results or [],'error':error,'recent':recent()}))
    @router.get('/threat-intelligence', response_class=HTMLResponse)
    def dashboard(request: Request, admin=Depends(require_admin)):
        return page(request)
    @router.post('/threat-intelligence', response_class=HTMLResponse)
    def query(request: Request, indicator: str=Form(..., max_length=253), kind: str=Form(...), token: str=Form(...), admin=Depends(protected_action)):
        validate_csrf(request, token)
        try: return page(request, indicator, kind, lookup(indicator,kind))
        except ValueError as e: return page(request, indicator, kind, error=str(e))
    return router
