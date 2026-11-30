import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from .core import AccessParser, Engine, MAX_LINE


def main():
    cli = argparse.ArgumentParser(description='LogSentinel access-log analyzer')
    cli.add_argument('file', type=Path)
    cli.add_argument('--config', type=Path, default=Path('config'))
    args = cli.parse_args()
    parser, engine = AccessParser(), Engine(args.config)
    parsed = malformed = findings = 0
    with args.file.open('rb') as source:
        while chunk := source.readline(MAX_LINE + 1):
            if len(chunk) > MAX_LINE:
                # Discard the remainder without allocating the entire oversized line.
                while chunk and not chunk.endswith(b'\n'):
                    chunk = source.readline(MAX_LINE + 1)
                malformed += 1
                continue
            try:
                event = parser.parse(chunk.decode('utf-8'))
            except ValueError:
                malformed += 1
                continue
            parsed += 1
            for finding in engine.detect(event):
                print(json.dumps(asdict(finding), ensure_ascii=True))
                findings += 1
    print(json.dumps(dict(parsed=parsed, malformed=malformed, findings=findings,
                          regex_timeouts=engine.timeouts)), file=sys.stderr)

if __name__ == '__main__':
    main()
