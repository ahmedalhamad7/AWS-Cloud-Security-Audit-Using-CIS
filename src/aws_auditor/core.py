from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from botocore.exceptions import BotoCoreError, ClientError
from botocore.config import Config

@dataclass(frozen=True)
class Control:
    id: str
    cis: str
    service: str
    scope: str
    severity: str
    title: str
    remediation: str
    coverage: str = 'mapped'

@dataclass(frozen=True)
class Finding:
    control: Control
    region: str
    resource: str
    status: str
    evidence: str

    def as_dict(self):
        return asdict(self)

REGISTRY = {}

def check(id, cis, service, scope, severity, title, remediation, coverage='mapped'):
    def register(fn):
        REGISTRY[id] = (Control(id, cis, service, scope, severity, title, remediation, coverage), fn)
        return fn
    return register

class Context:
    def __init__(self, session, account, region):
        self.session, self.account, self.region = session, account, region
        self.clients = {}
        self.cache = {}

    def client(self, service, region=None):
        key = (service, region or self.region)
        if key not in self.clients:
            self.clients[key] = self.session.client(service, region_name=key[1], config=Config(retries={'mode':'standard','max_attempts':5}, connect_timeout=10, read_timeout=30))
        return self.clients[key]

    def rows(self, service, operation, field, **kwargs):
        key = (service, operation, field, repr(sorted(kwargs.items())))
        if key not in self.cache:
            client = self.client(service)
            if client.can_paginate(operation):
                rows = [item for page in client.get_paginator(operation).paginate(**kwargs) for item in page[field]]
            else:
                response = getattr(client, operation)(**kwargs)
                rows = response[field]
                if any(response.get(k) for k in ('NextToken','NextMarker','IsTruncated','ContinuationToken','NextContinuationToken','Marker')):
                    raise ValueError(f'Unconsumed pagination token for {operation}')
            self.cache[key] = rows
        return self.cache[key]


def error_code(exc):
    return exc.response.get('Error', {}).get('Code', 'ClientError') if isinstance(exc, ClientError) else type(exc).__name__


def result(resource, passed, evidence):
    return resource, 'PASS' if passed else 'FAIL', evidence


def per_resource(resource, fn):
    try:
        return fn()
    except (BotoCoreError, ClientError, KeyError, ValueError) as exc:
        return resource, 'ERROR', error_code(exc)


def run_control(control, fn, ctx):
    region = 'global' if control.scope == 'global' else ctx.region
    findings = []
    try:
        for resource, status, evidence in fn(ctx):
            if status == "PASS" and control.coverage == "partial":
                status = "MANUAL"
                evidence = "Observed condition passed; full requirement not assessed. " + evidence
            findings.append(Finding(control, region, str(resource), status, str(evidence)))
        if not findings:
            findings.append(Finding(control, region, ctx.account, 'NOT_APPLICABLE', 'No applicable resources returned'))
    except (BotoCoreError, ClientError, KeyError, ValueError) as exc:
        findings.append(Finding(control, region, ctx.account, 'ERROR', error_code(exc)))
    return findings


def now():
    return datetime.now(timezone.utc)
