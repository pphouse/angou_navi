"""docs/RULES.md を rules.toml と sources.toml から作り直す。ルールを変えたら実行する。"""
from pathlib import Path

from angou_navi.engine import PROFILES, RuleBook
from angou_navi.model import SEVERITY_LABEL

rb = RuleBook.load()
L = ["# 判定ルール一覧", "", "このファイルは `python scripts/gen_rules_doc.py` で自動生成しています。直接編集しないでください。", ""]
L += ["## プロファイル", ""] + [f"- `{k}`: {v}" for k, v in PROFILES.items()] + [""]
L += ["## ルール", ""]
for r in rb.rules:
    src = rb.sources[r["source"]]
    if "phases" in r:
        sev = " → ".join(f"{SEVERITY_LABEL[p['severity']]}" + (f"(〜{p['until']})" if p.get("until") else "") for p in r["phases"])
    else:
        sev = SEVERITY_LABEL[r["severity"]]
    L += [f"### `{r['id']}`", "", f"**{r['title']}**", "",
          f"- 判定: {sev}" + (f"(期限: {r['deadline']})" if r.get("deadline") else ""),
          f"- プロファイル: {', '.join(r['profiles'])}",
          f"- 条件: `{r.get('when', {})}`",
          f"- 根拠: [{src.title}]({src.url})({src.publisher}、{src.date})— {r.get('section', '')}",
          "", r["message"], ""]
L += ["## 根拠文書", ""] + [f"- **{s.id}**: [{s.title}]({s.url})({s.publisher}、{s.date})" + (f" — {s.note}" if s.note else "") for s in rb.sources.values()] + [""]
Path(__file__).resolve().parent.parent.joinpath("docs", "RULES.md").write_text("\n".join(L), encoding="utf-8")
print("docs/RULES.md を更新しました")
