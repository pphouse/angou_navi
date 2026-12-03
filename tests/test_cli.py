import json
from pathlib import Path

from angou_navi.cli import main

SAMPLE = str(Path(__file__).parent.parent / "examples" / "sample-cbom.json")


def test_markdown_to_stdout(capsys):
    assert main(["scan", SAMPLE, "--as-of", "2026-12-04"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("# 暗号移行レポート")
    assert "移行の優先順位" in out and "根拠文書" in out and "法的な助言ではありません" in out


def test_html_and_json_files(tmp_path):
    h = tmp_path / "r.html"
    j = tmp_path / "r.json"
    assert main(["scan", SAMPLE, "-o", str(h), "--as-of", "2026-12-04"]) == 0
    assert main(["scan", SAMPLE, "-o", str(j), "--as-of", "2026-12-04"]) == 0
    assert "<!DOCTYPE html>" in h.read_text(encoding="utf-8")
    data = json.loads(j.read_text(encoding="utf-8"))
    assert data["summary"]["total"] == 23  # TLS 1.2 のプロトコルも1件として数える
    assert data["results"][0]["verdict"] == "prohibited"


def test_fail_on(capsys):
    assert main(["scan", SAMPLE, "--fail-on", "prohibited", "-f", "json"]) == 1
    capsys.readouterr()


def test_missing_file(capsys):
    assert main(["scan", "no-such-file.json"]) == 2


def test_not_cyclonedx(tmp_path, capsys):
    p = tmp_path / "x.json"
    p.write_text('{"hello": 1}')
    assert main(["scan", str(p)]) == 2
    assert "CycloneDX" in capsys.readouterr().err


def test_github_step_summary(tmp_path, monkeypatch, capsys):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    assert main(["scan", SAMPLE, "-f", "json", "-o", str(tmp_path / "o.json")]) == 0
    assert "# 暗号移行レポート" in summary.read_text(encoding="utf-8")


def test_rules_command(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "JP-NCO-QV-2035" in out and "https://" in out
