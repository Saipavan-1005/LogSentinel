import json
from pathlib import Path
import pytest
from logsentinel.core import AccessParser, Engine

ROOT = Path(__file__).resolve().parents[1]
LINES = (ROOT / 'samples/access.log').read_text().splitlines()
LABELS = json.loads((ROOT / 'samples/labels.json').read_text())

@pytest.mark.parametrize('line,label', list(zip(LINES, LABELS)))
def test_labeled_detection(line, label):
    event = AccessParser().parse(line)
    assert {f.rule_id for f in Engine(ROOT / 'config').detect(event)} == set(label['rules'])

def test_combined():
    event = AccessParser().parse(LINES[0] + ' "-" "Example Browser"')
    assert event.user_agent == 'Example Browser'
    assert event.referrer == '-'
    assert event.bytes == 123
    assert event.timestamp.utcoffset().total_seconds() == 0

def test_malformed():
    with pytest.raises(ValueError):
        AccessParser().parse('not a log')
