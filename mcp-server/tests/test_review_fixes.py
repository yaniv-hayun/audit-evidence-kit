"""One test per issue found in the code review, so none can come back."""

from datetime import date
from pathlib import Path

import pytest
from PIL import Image

import branding
import documents
import scanners
import server


def vuln(*fixes):
    return {"affected": [{"ranges": [{"events": [{"introduced": "0"}] + [{"fixed": f} for f in fixes]}]}]}


def test_fixed_version_ignores_older_release_branches():
    # Installed 2.0.0; advisory fixed in 1.2.5 (1.x branch) and 2.0.3 (2.x branch).
    assert scanners.first_fixed_version([vuln("1.2.5", "2.0.3")], "2.0.0") == ("2.0.3", True)


def test_fixed_version_admits_when_not_everything_is_fixable():
    fixed, complete = scanners.first_fixed_version([vuln("2.1.0"), vuln("abc123def")], "2.0.0")
    assert fixed == "2.1.0" and complete is False


def test_unknown_or_odd_cvss_never_crashes_and_defaults_to_medium():
    groups = [{"max_severity": ""}, {"max_severity": "CVSS:3.1/AV:N"}, {}]
    assert scanners.max_cvss(groups) is None
    assert scanners.cvss_to_severity(scanners.max_cvss(groups)) == "medium"
    assert scanners.max_cvss([{"max_severity": "7.5"}, {"max_severity": "4.0"}]) == 7.5


def test_identical_findings_in_one_file_get_distinct_ids():
    f = {"issue_type": "injection", "file": "a.py", "rule": "sqli", "evidence": "cursor.execute(query)"}
    out = scanners.add_ids([{**f, "line": 40}, {**f, "line": 10}])
    ids = {x["line"]: x["id"] for x in out}
    assert ids[10] != ids[40] and ids[40] == ids[10] + "-2"   # numbered in line order


def test_readiness_gaps_with_similar_evidence_get_distinct_ids(tmp_path):
    gap = {"title": "t", "severity": "high", "issue_type": "readiness-gap", "file": "organization", "line": None,
           "evidence": "", "why": "w", "fix": "f", "soc2": [], "iso27001": []}
    result = server.export_findings(str(tmp_path), [{**gap, "source": "questionnaire E2"},
                                                    {**gap, "source": "questionnaire E6"}], "none", None, "readiness-gaps")
    assert len({i["id"] for i in result["ids"]}) == 2


def test_gpl_beats_lgpl_and_spdx_or_expressions_are_understood():
    raw = {"results": [{"source": {"path": "/x/r.txt"}, "packages": [
        {"package": {"name": "mixed", "version": "1"}, "licenses": ["LGPL-2.1", "GPL-3.0-only"]},
        {"package": {"name": "dual", "version": "1"}, "licenses": ["MIT OR Apache-2.0"]},
        {"package": {"name": "dual-gpl", "version": "1"}, "licenses": ["GPL-2.0 OR MIT"]},
    ]}]}
    out = {f["evidence"].split("==")[0]: f for f in scanners.license_findings(raw, Path("/x"))}
    assert out["mixed"]["severity"] == "medium"         # GPL obligation not understated
    assert "dual" not in out                             # MIT OR Apache-2.0 is permissive
    assert "dual-gpl" not in out                         # you may choose MIT


def test_relative_results_dir_is_rejected():
    for call in (lambda: server.detect_branding("https://example.com", "audit-results"),
                 lambda: server.save_branding("audit-results"),
                 lambda: server.generate_document("audit-results", "policy", "x", "x", "# a", "c", "o", "a")):
        with pytest.raises(Exception, match="absolute"):
            call()


def test_list_endpoints_understands_flask2_shorthand_and_tuples(tmp_path):
    (tmp_path / "app.py").write_text(
        '@app.post("/admin/delete")\ndef a(): ...\n'
        '@bp.get("/users")\ndef b(): ...\n'
        '@app.route("/x", methods=("PUT",))\ndef c(): ...\n')
    eps = {e["route"]: e["methods"] for e in server.list_endpoints(str(tmp_path))}
    assert eps == {"/admin/delete": ["POST"], "/users": ["GET"], "/x": ["PUT"]}


def test_list_endpoints_works_under_a_folder_named_like_a_skip_dir(tmp_path):
    project = tmp_path / ".venv" / "myapp"          # absolute path contains ".venv"
    project.mkdir(parents=True)
    (project / "app.py").write_text('@app.route("/ok")\ndef ok(): ...\n')
    assert [e["route"] for e in server.list_endpoints(str(project))] == ["/ok"]


def test_saving_one_setting_keeps_the_others(tmp_path):
    logo = tmp_path / "l.png"
    Image.new("RGB", (200, 60), (20, 60, 140)).save(logo)
    branding.save(str(tmp_path), str(logo), "#1F4E79", "#F2A900", None, None)
    branding.save(str(tmp_path), None, None, None, None, "{company} · custom footer")
    saved = branding.load(str(tmp_path))
    assert saved["logo"] and saved["primary"] == "#1F4E79" and saved["secondary"] == "#F2A900"
    assert saved["footer"] == "{company} · custom footer"


def test_unknown_footer_placeholder_does_not_crash(tmp_path):
    branding.save(str(tmp_path), None, None, None, None, "{company} · {name}")
    path = documents.build(str(tmp_path), "policy", "p", "P", "# a", "Acme", "o", "a")
    assert Path(path).is_file()


def test_review_date_on_feb_29(tmp_path, monkeypatch):
    class Feb29(date):
        @classmethod
        def today(cls):
            return cls(2028, 2, 29)
    monkeypatch.setattr(documents, "date", Feb29)
    documents.build(str(tmp_path), "policy", "p", "P", "# a", "Acme", "o", "a")   # must not raise


def test_docx_suffix_is_not_doubled():
    assert documents.safe_filename("Access Policy.docx") == "access-policy"
