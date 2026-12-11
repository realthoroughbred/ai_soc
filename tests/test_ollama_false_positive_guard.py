import json
from datetime import datetime, timezone

import pytest

from ai_soc.models import Event
from ai_soc.ollama_client import validate_judgment


@pytest.mark.parametrize(
    "source,ip,category,synthetic,expected",
    [
        ("sample", "192.0.2.10", "ssh", True,
         "review_missing_benign_support"),
        ("file", "192.0.2.50", "monitoring", False,
         "review_missing_benign_support"),
        ("sample", "192.0.2.50", "monitoring", True,
         "completed"),
    ],
)
def test_false_positive_requires_demo_support(
    source, ip, category, synthetic, expected
):
    event = Event(
        event_id="test-event",
        timestamp=datetime.now(timezone.utc),
        source_ip=ip,
        rule_id="5715",
        rule_level=3,
        category=category,
        outcome="success",
        source=source,
        synthetic=synthetic,
    )

    judgment = {
        "classification": "false_positive",
        "confidence": 0.7,
        "severity": "low",
        "summary": "테스트 이벤트 분석",
        "evidence": ['event.outcome="success"'],
        "recommended_actions": [],
        "related_rule_ids": ["5715"],
    }

    result = validate_judgment(
        json.dumps(judgment, ensure_ascii=False),
        event,
        {},
        "test-model",
    )

    assert result.status == expected
    if expected != "completed":
        assert result.classification == "deferred"
