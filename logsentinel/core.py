"""Streaming access-log parser and configurable detection engine."""
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Protocol
from urllib.parse import unquote
from ipaddress import ip_address
import yaml
import regex

MAX_LINE = 65536
ACCESS = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) HTTP/[\d.]+" (\d{3}) (\d+|-)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?$')

@dataclass(frozen=True)
class Event:
    timestamp: datetime
    ip: str
    method: str
    path: str
    query: str
    status: int
    bytes: int | None
    referrer: str | None
    user_agent: str | None
    raw: str

class Parser(Protocol):
    def parse(self, line: str) -> Event: ...

class AccessParser:
    def parse(self, line: str) -> Event:
        line = line.rstrip('\r\n')
        if len(line) > MAX_LINE:
            raise ValueError('Line too long')
        match = ACCESS.fullmatch(line)
        if not match:
            raise ValueError('Unsupported access log line')
        ip, stamp, method, target, status, size, ref, agent = match.groups()
        path, _, query = target.partition('?')
        return Event(datetime.strptime(stamp, '%d/%b/%Y:%H:%M:%S %z'),
                     str(ip_address(ip)), method, path, query, int(status),
                     None if size == '-' else int(size), ref, agent, line)

@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    severity: str
    description: str
    remediation: str
    field: str
    pattern: regex.Pattern

@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    severity: str
    description: str
    remediation: str
    ip: str
    timestamp: str
    evidence: str

class Engine:
    def __init__(self, config: Path):
        categories = yaml.safe_load((config / 'owasp.yaml').read_text(encoding='utf-8'))['categories']
        self.rules = []
        self.timeouts = 0
        for item in yaml.safe_load((config / 'rules.yaml').read_text(encoding='utf-8')):
            self.rules.append(Rule(item['id'], categories[item['category']], item['severity'],
                                   item['description'], item['remediation'], item['field'],
                                   regex.compile(item['pattern'], regex.IGNORECASE)))

    def detect(self, event: Event):
        for rule in self.rules:
            value = event.path if rule.field == 'path' else event.path + '?' + event.query
            # Inspect original and up to two decoding layers; never decode indefinitely.
            try:
                for _ in range(3):
                    if rule.pattern.search(value, timeout=0.02):
                        yield Finding(rule.id, rule.category, rule.severity, rule.description,
                                      rule.remediation, event.ip, event.timestamp.isoformat(), event.raw)
                        break
                    value = unquote(value)
            except TimeoutError:
                self.timeouts += 1
