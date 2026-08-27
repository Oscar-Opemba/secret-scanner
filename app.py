import argparse
import json
import re
from common import serve

PATTERNS = [
    ('AWS access key', re.compile(r'\bAKIA[0-9A-Z]{16}\b')),
    ('GitHub token', re.compile(r'\bgh[pousr]_[A-Za-z0-9_]{20,}\b')),
    ('Private key block', re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----')),
    ('JWT-like token', re.compile(r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}')),
    ('Generic secret assignment', re.compile(r'(?i)\b(api[_-]?key|secret|token|password)\s*[=:]\s*["\']?([^\s"\']{8,})')),
]

def redact(value):
    if len(value) <= 8: return '[REDACTED]'
    return value[:3] + '…' + value[-3:]

def analyze(values):
    text = values.get('text', '')
    if not text: return {'error': 'Paste local text to scan.'}
    findings = []
    for line_no, line in enumerate(text.splitlines(), 1):
        for name, pattern in PATTERNS:
            for match in pattern.finditer(line):
                value = match.group(2) if name == 'Generic secret assignment' else match.group(0)
                findings.append({'line': line_no, 'type': name, 'redacted_match': redact(value), 'action': 'Rotate/revoke the secret if it is real, then remove it from history.'})
    return {'findings': findings, 'count': len(findings), 'note': 'Matches are redacted and the input stays in local memory. This is a heuristic scanner, not a guarantee of no secrets.'}

def main():
    parser = argparse.ArgumentParser(description='Scan local text for likely secrets with redacted output.')
    parser.add_argument('path', nargs='?'); parser.add_argument('--web', action='store_true'); parser.add_argument('--port', type=int, default=8086)
    args = parser.parse_args()
    if args.web: serve('Local Secret Scanner', [('text','Text or log excerpt','textarea','Paste a small local snippet for scanning')], analyze, args.port)
    elif args.path:
        with open(args.path, encoding='utf-8', errors='replace') as handle: print(json.dumps(analyze({'text':handle.read()}), indent=2))
    else: parser.print_help()

if __name__ == '__main__': main()
