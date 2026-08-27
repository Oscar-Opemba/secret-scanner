__version__ = "0.3.0"
import argparse
import json
import re
from common import serve
from security_utils import read_local_file

PATTERNS=[('AWS access key',re.compile(r'\bAKIA[0-9A-Z]{16}\b')),('GitHub token',re.compile(r'\bgh[pousr]_[A-Za-z0-9_]{20,}\b')),('Private key block',re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----')),('JWT-like token',re.compile(r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}')),('Generic secret assignment',re.compile(r'(?i)\b(api[_-]?key|secret|token|password)\s*[=:]\s*["\']?([^\s"\']{8,})'))]
def redact(value): return '[REDACTED]' if len(value)<=8 else value[:3]+'…'+value[-3:]
def analyze(values):
    text=values.get('text','')
    if not text: return {'error':'paste local text to scan'}
    if len(text.encode('utf-8'))>1_000_000: return {'error':'input exceeds the 1 MB safety limit'}
    findings=[]
    for line_no,line in enumerate(text.splitlines(),1):
        for name,pattern in PATTERNS:
            for match in pattern.finditer(line):
                value=match.group(2) if name=='Generic secret assignment' else match.group(0)
                findings.append({'line':line_no,'type':name,'redacted_match':redact(value),'action':'Rotate/revoke the secret if real, then remove it from history.'})
                if len(findings)>=200: return {'findings':findings,'count':len(findings),'truncated':True,'note':'Finding output capped at 200; input stayed local and matches were redacted.'}
    return {'findings':findings,'count':len(findings),'truncated':False,'note':'Matches are redacted and input stays in local memory. Heuristics cannot guarantee no secrets.'}
def main():
    parser=argparse.ArgumentParser(description='Scan local text or a local file for likely secrets with redacted output.')
    parser.add_argument('path',nargs='?'); parser.add_argument('--web',action='store_true'); parser.add_argument('--port',type=int,default=8086)
    parser.add_argument('--version',action='version',version=__version__)
    args=parser.parse_args()
    if args.web: serve('Local Secret Scanner',[('text','Text or log excerpt','textarea','Paste a small local snippet for scanning')],analyze,args.port)
    elif args.path:
        try: print(json.dumps(analyze({'text':read_local_file(args.path).decode('utf-8','replace')}),indent=2))
        except ValueError as exc: print(json.dumps({'error':str(exc)},indent=2))
    else: parser.print_help()
if __name__=='__main__': main()
