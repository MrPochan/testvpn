"""Offline HTML dashboard and exports that omit subscription data."""
import csv
import html
import json
import statistics
from datetime import datetime
from pathlib import Path

STATUS = {"ok": "Работает", "partial": "Частично работает", "failed": "Не работает",
          "skipped": "Не проверен"}


def average(values):
    measured = [value for value in values if value is not None]
    return statistics.mean(measured) if measured else None


def number(value, suffix="", digits=0):
    return "—" if value is None else f"{value:.{digits}f}{suffix}"


def good(row):
    return row["status"] in {"ok", "partial"}


def esc(value):
    return html.escape(str(value))


def summary(nodes):
    tested = [row for row in nodes if row["status"] != "skipped"]
    working = sum(good(row) for row in nodes)
    percent = 100 * working / len(tested) if tested else None
    status = ("skipped" if not tested else "failed" if not working else
              "ok" if all(row["status"] == "ok" for row in tested) else "partial")
    return tested, working, percent, status


def card(group):
    nodes = group["nodes"]
    tested, working, percent, status = summary(nodes)
    latency = average(row["latency"] for row in nodes)
    speed = average(row["speed"] for row in nodes)
    sites = "".join(
        f'<li><span>{site}</span><strong>{number(average(row["sites"].get(site, {}).get("ms") for row in nodes), " мс")}</strong></li>'
        for site in ("Google", "YouTube", "Instagram"))
    details = []
    for row in nodes:
        site_detail = " · ".join(
            f'{key}: {number(site["ms"], " мс") if site["ms"] is not None else site["error"]}'
            for key, site in row["sites"].items())
        details.append(
            f'<li><strong>{esc(row["name"])}</strong><span>{STATUS[row["status"]]} · '
            f'{number(row["latency"], " мс")} · {number(row["speed"], " Мбит/с", 1)}</span>'
            f'<small>{esc(" · ".join(filter(None, [site_detail, row["detail"], row.get("speed_error", "")])))}</small></li>')
    return f"""
<article data-status="{status}" data-latency="{latency if latency is not None else ''}"
 data-speed="{speed if speed is not None else ''}" data-percent="{percent if percent is not None else ''}">
<header><h2>{esc(group["name"])}</h2><strong>{number(percent, '%')}</strong></header>
<p class="status">{STATUS[status]}</p>
<progress max="100" value="{percent or 0}" aria-label="Работоспособность"></progress>
<p>Работают {working} из {len(tested)} проверенных · Пропущено {len(nodes) - len(tested)}</p>
<ul class="sites">{sites}</ul>
<div class="metrics"><div><small>Средняя задержка</small><strong>{number(latency, ' мс')}</strong></div>
<div><small>Загрузка</small><strong>{number(speed, ' Мбит/с', 1)}</strong></div></div>
<details><summary>Узлы конфигурации</summary><ul class="nodes">{''.join(details)}</ul></details>
</article>"""


def render(groups, mode, stamp):
    nodes = [row for group in groups for row in group["nodes"]]
    tested, working, percent, _ = summary(nodes)
    stats = (("Конфигурации", len(groups)), ("Узлы", len(nodes)), ("Рабочие", working),
             ("Средняя задержка", number(average(r["latency"] for r in nodes), " мс")),
             ("Средняя скорость", number(average(r["speed"] for r in nodes), " Мбит/с", 1)),
             ("Работоспособность", number(percent, "%")))
    stat_html = "".join(f"<div><span>{name}</span><strong>{value}</strong></div>" for name, value in stats)
    ranked = [(group["name"], row) for group in groups for row in group["nodes"] if good(row)]
    ranked.sort(key=lambda pair: (pair[1]["speed"] is None, -(pair[1]["speed"] or 0),
                                  pair[1]["latency"] if pair[1]["latency"] is not None else float("inf")))
    best = "".join(f"<li><strong>{esc(group)} / {esc(row['name'])}</strong><span>"
                   f"{number(row['latency'], ' мс')} · {number(row['speed'], ' Мбит/с', 1)}</span></li>"
                   for group, row in ranked[:5])
    modes = {"quick": "Быстрая проверка", "latency": "Только задержка", "extended": "Расширенная проверка"}
    return f"""<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>VPN Tester</title>
<style>
*{{box-sizing:border-box}}:root{{color-scheme:dark;--bg:#0b111c;--panel:#131e30;--muted:#a3b2cc;--line:#293952}}
body{{margin:0;background:radial-gradient(ellipse at top,#17294b,var(--bg) 43%);color:#eaf1ff;font:15px system-ui}}
main{{max-width:1280px;margin:auto;padding:clamp(16px,4vw,48px)}}h1{{font-size:clamp(44px,7vw,80px);margin:0;letter-spacing:-.06em}}
h2{{margin:0}}p,small,span{{color:var(--muted)}}.stats,.cards{{display:grid;gap:14px}}
.stats{{grid-template-columns:repeat(auto-fit,minmax(145px,1fr));margin:28px 0}}
.stats div,.best,article{{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:18px}}
.stats strong,.metrics strong{{display:block;font-size:23px;margin-top:8px;font-variant-numeric:tabular-nums}}
.cards{{grid-template-columns:repeat(auto-fit,minmax(min(100%,290px),1fr));align-items:start}}
article{{--accent:#94a3b8;border-top:3px solid var(--accent);min-height:320px}}
article[data-status=ok]{{--accent:#55e4af}}article[data-status=partial]{{--accent:#ffc873}}article[data-status=failed]{{--accent:#ff899b}}
article header{{display:flex;justify-content:space-between;align-items:start;gap:12px;min-height:30px}}
article h2{{font-size:19px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
article header strong,.status{{color:var(--accent)}}progress{{width:100%;height:8px;accent-color:var(--accent)}}
ul{{list-style:none;padding:0}}.sites li,.best li{{display:flex;justify-content:space-between;gap:10px;padding:4px 0}}
.metrics{{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin:12px 0 16px}}
summary{{cursor:pointer;color:#afcaff}}.nodes li{{border-top:1px solid var(--line);padding:10px 0;overflow-wrap:anywhere}}
.nodes span,.nodes small{{display:block;margin-top:4px}}.controls{{display:flex;flex-wrap:wrap;gap:12px;margin:20px 0}}
.controls label{{display:grid;flex:1;min-width:170px;gap:5px}}
select,input{{width:100%;border:1px solid var(--line);border-radius:9px;padding:10px;background:var(--panel);color:inherit}}
article[hidden]{{display:none}}footer{{color:var(--muted);margin:24px 0}}
</style></head><body><main>
<h1>VPN Tester</h1><p>{esc(stamp)} · {modes[mode]} · Пропущено {len(nodes) - len(tested)} из {len(nodes)}</p>
<section class="stats" aria-label="Сводка">{stat_html}</section>
<section class="best"><h2>Лучшие подключения</h2>{'<ul>' + best + '</ul>' if best else '<p>Нет успешных замеров</p>'}</section>
<div class="controls">
<label>Поиск<input id="search" type="search" placeholder="Название конфигурации"></label>
<label>Статус<select id="status"><option value="">Все</option><option value="ok">Работают</option>
<option value="partial">Частично</option><option value="failed">Не работают</option><option value="skipped">Не проверены</option></select></label>
<label>Сортировка<select id="sort"><option value="">Исходный порядок</option><option value="latency">Задержка</option>
<option value="speed">Скорость</option><option value="percent">Работоспособность</option></select></label></div>
<p id="empty" hidden>Нет конфигураций с выбранными параметрами.</p>
<section class="cards" id="cards">{''.join(map(card, groups))}</section>
<footer>Задержка измеряется до первого байта HTTPS-ответа. Процент рассчитывается среди проверенных узлов. Скорость включает время установки соединения.</footer>
</main><script>
const grid = document.getElementById('cards');
const cards = [...grid.children];
const search = document.getElementById('search');
const status = document.getElementById('status');
const sort = document.getElementById('sort');
function update() {{
  const term = search.value.trim().toLocaleLowerCase();
  const key = sort.value;
  const ordered = cards.slice();
  if (key) ordered.sort((a,b) => {{
    const x = a.dataset[key], y = b.dataset[key];
    if (!x || !y) return Number(!x) - Number(!y);
    return key === 'latency' ? Number(x) - Number(y) : Number(y) - Number(x);
  }});
  let visible = 0;
  for (const card of ordered) {{
    card.hidden = (status.value && card.dataset.status !== status.value) ||
      !card.querySelector('h2').textContent.toLocaleLowerCase().includes(term);
    if (!card.hidden) visible++;
    grid.append(card);
  }}
  document.getElementById('empty').hidden = visible > 0;
}}
for (const control of [search,status,sort]) control.addEventListener('input',update);
</script></body></html>"""


def save(groups, mode, output=None):
    now = datetime.now().astimezone()
    output = output or Path("reports") / f"vpn-{now:%Y%m%d-%H%M%S-%f}.html"
    if output.suffix.lower() != ".html":
        raise ValueError("--output должен иметь расширение .html")
    output.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    for group_index, group in enumerate(groups, 1):
        for node_index, node in enumerate(group["nodes"], 1):
            rows.append({"config": group_index, "node": node_index, "status": node["status"],
                         "latency_ms": node["latency"], "download_mbps": node["speed"],
                         **{site.lower() + "_ms": node["sites"].get(site, {}).get("ms")
                            for site in ("Google", "YouTube", "Instagram")}})
    csv_path, json_path = output.with_suffix(".csv"), output.with_suffix(".json")
    paths = (output, csv_path, json_path)
    if any(path.exists() for path in paths):
        raise ValueError("Отчёт с таким именем уже существует")
    created = []
    try:
        for path in paths:
            with path.open("x", encoding="utf-8", newline="") as file:
                created.append(path)
                if path == output:
                    file.write(render(groups, mode, now.isoformat(timespec="seconds")))
                elif path == json_path:
                    json.dump({"created_at": now.isoformat(), "mode": mode, "nodes": rows},
                              file, ensure_ascii=False, indent=2)
                else:
                    writer = csv.DictWriter(file, fieldnames=["config", "node", "status", "latency_ms",
                                                               "download_mbps", "google_ms", "youtube_ms",
                                                               "instagram_ms"])
                    writer.writeheader()
                    writer.writerows(rows)
    except BaseException:
        for path in created:
            path.unlink(missing_ok=True)
        raise
    return paths
