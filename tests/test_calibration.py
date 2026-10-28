"""Optional calibration against real WebACL dumps (get-web-acl JSON files).

Skipped unless WAF_CALIBRATION_DIR points at a directory with the files. The expected counts live in
the untracked workspace/calibration.toml:

    files = "*/*/acl-*.json"      # glob under WAF_CALIBRATION_DIR
    pass_units = 166
    [codes]
    HDR-004 = 53
"""

from __future__ import annotations

import collections
import json
import os
import tomllib
from pathlib import Path

import pytest

from waf_coverage.baseline import Baseline
from waf_coverage.config import Settings
from waf_coverage.webacl.checks import CheckContext
from waf_coverage.webacl.engine import check_webacl
from waf_coverage.webacl.parse import build_webacl
from waf_coverage.webacl.statements import Dependencies

DIRECTORY = os.environ.get("WAF_CALIBRATION_DIR")
EXPECTED = Path(__file__).resolve().parent.parent / "workspace" / "calibration.toml"


@pytest.mark.skipif(not DIRECTORY or not EXPECTED.exists(), reason="calibration data not available")
def test_calibration_counts():
    expected = tomllib.loads(EXPECTED.read_text(encoding="utf-8"))
    ctx = CheckContext(Baseline(), Settings(), lint=True)
    counts: collections.Counter[str] = collections.Counter()
    passes = 0
    files = sorted(Path(DIRECTORY).glob(expected.get("files", "*.json")))
    assert files
    for file in files:
        raw = json.loads(file.read_text(encoding="utf-8"))
        acl = raw.get("WebACL", raw)
        scope = "CLOUDFRONT" if ":global/" in acl["ARN"] else "REGIONAL"
        webacl = build_webacl(acl, deps=Dependencies(encoding="base64"), catalogue={}, context={"account_id": acl["ARN"].split(":")[4]}, scope=scope)
        _, findings = check_webacl(webacl, ctx)
        passes += sum(1 for u in webacl.units if u.passes)
        counts.update(f.code for f in findings)
    if "pass_units" in expected:
        assert passes == expected["pass_units"]
    for code, count in expected.get("codes", {}).items():
        assert counts[code] == count, code
