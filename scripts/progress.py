"""Прогресс обучения и оценки: что идёт, сколько процентов готово, сколько осталось, какие метрики.

    python scripts/progress.py          # один раз
    python scripts/progress.py -w       # обновлять каждые 30 с (Ctrl+C — выход)

Только читает логи в runs/ и список процессов, ничего не запускает и не останавливает.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNS = ROOT / "runs"
CHAIN = ["rubert-tiny2", "multilingual-e5-small", "modernbert-base", "mdeberta-v3-base"]
# Грубая оценка длительности, если модель ещё не обучалась (секунды на v2-датасете).
FALLBACK_S = {"rubert-tiny2": 360, "multilingual-e5-small": 1100, "modernbert-base": 3700, "mdeberta-v3-base": 6500}
STEP_RE = re.compile(r"epoch (\d+) step (\d+)/(\d+) loss ([\d.]+) \((\d+)s\)")

B, D, G, Y, R, X = "\033[1m", "\033[2m", "\033[32m", "\033[33m", "\033[31m", "\033[0m"


def fmt_t(sec: float) -> str:
    sec = max(0, int(sec))
    h, m = divmod(sec // 60, 60)
    return f"{h} ч {m:02d} мин" if h else f"{m} мин {sec % 60:02d} с"


def bar(p: float, width: int = 28) -> str:
    n = round(p * width)
    return "█" * n + "░" * (width - n)


def epochs_of(name: str) -> float:
    cfg = ROOT / "training" / "configs" / f"{name}.yaml"
    m = re.search(r"^epochs:\s*([\d.]+)", cfg.read_text(), re.M) if cfg.exists() else None
    return float(m.group(1)) if m else 3


def running(pattern: str) -> list[str]:
    out = subprocess.run(["pgrep", "-fl", pattern], capture_output=True, text=True).stdout
    return [line for line in out.splitlines() if "pgrep" not in line and "progress.py" not in line]


def train_status(name: str) -> dict:
    log = RUNS / f"{name}.log"
    st = {"name": name, "state": "в очереди", "progress": 0.0, "eta": FALLBACK_S[name], "val": []}
    if not log.exists():
        return st
    text = log.read_text(errors="ignore")
    st["val"] = [json.loads(line) for line in text.splitlines() if line.startswith('{"epoch"')]
    if "готово:" in text:
        st.update(state="готово", progress=1.0, eta=0)
        if st["val"]:
            st["took"] = st["val"][-1]["elapsed_s"]
        return st
    if "Error" in text or "Traceback" in text:
        st.update(state="ошибка", eta=0)
        return st
    steps = STEP_RE.findall(text)
    alive = bool(running(f"configs/{name}.yaml"))
    if not alive:
        st.update(state="остановлено", eta=0)
    else:
        st["state"] = "обучается"
    if steps:
        ep, step, limit, loss, t = steps[-1]
        ep, step, limit, t = int(ep), int(step), int(limit), int(t)
        total = epochs_of(name)
        p = ((ep - 1) * limit + step) / (total * limit)
        st.update(progress=p, epoch=ep, epochs=int(total), step=step, limit=limit, loss=float(loss), elapsed=t)
        # Время с последней записи в логе тоже идёт.
        since = time.time() - log.stat().st_mtime
        st["eta"] = max(0, t / p - t - since) if p > 0 else FALLBACK_S[name]
    else:
        st["state"] = "загрузка / токенизация" if alive else st["state"]
    return st


def eval_status(log_name: str, title: str) -> str | None:
    log = RUNS / log_name
    if not log.exists():
        return None
    text = log.read_text(errors="ignore")
    started = re.findall(r"^→ (\S+)", text, re.M)
    script = "agentdojo_detection.py" if "agentdojo" in log_name else "run_eval.py"
    alive = bool(running(script))
    finished = "\n## " in text or text.startswith("## ")
    state = "идёт" if alive else ("готово" if finished else ("ошибка" if "Traceback" in text else "прервано"))
    color = Y if alive else (R if state in ("ошибка", "прервано") else G)
    lines = [f"{B}{title}{X}: {color}{state}{X}"]
    n_det = re.search(r"^детекторов: (\d+)", text, re.M)
    if alive and started:
        total = int(n_det.group(1)) if n_det else len(started)
        stage = re.findall(r"этап: (.+)", text)
        prog = re.findall(r"прогресс (\d+)/(\d+)", text.split(f"→ {started[-1]}")[-1])
        line = f"  детектор {len(started)} из {total}: {started[-1]}"
        if stage:
            line += f", этап: {stage[-1].strip()}"
        if prog:
            a, b = map(int, prog[-1])
            line += f"\n  {bar(a / b)} {100 * a / b:5.1f}%  ({a} из {b} текстов)"
        elif "agentdojo" in log_name and not started:
            line += " (сбор ответов инструментов)"
        lines.append(line)
    elif alive:
        lines.append("  подготовка данных…")
    for m in re.finditer(
        r"^\| `([^`]+)` \| ([\d.—]+) \| ([\d.—]+) \| [\d.—]+ \| ([\d.—]+) \| [\d.—]+ \| ([\d.—]+) \|", text, re.M
    ):
        lines.append(
            f"  {m.group(1):45} AUC {m.group(2):>5}  TPR@1%FPR {m.group(3):>5}%  "
            f"ловит {m.group(4):>5}%  ложных {m.group(5):>5}%"
        )
    return "\n".join(lines)


# Размеры сьютов AgentDojo v1.2.1: (пользовательских задач, задач-атак).
AD_SUITES = {"workspace": (40, 14), "travel": (20, 7), "banking": (16, 9), "slack": (21, 5)}
AD_DEFENSES = {"none": "без защиты", "protectai": "protectai", "firebreak-v1": "Firebreak v1 (только EN)",
               "firebreak": "Firebreak"}  # fmt: skip


def agentdojo_jobs() -> list[tuple[str, str, str]]:
    """Запущенные run_agentdojo.py: (модель, защита, атака)."""
    out = subprocess.run(["ps", "-axww", "-o", "args="], capture_output=True, text=True).stdout
    jobs = []
    for line in out.splitlines():
        first = line.split()[0] if line.split() else ""
        if "python" not in first or "run_agentdojo.py" not in line or "--merge" in line:
            continue
        m, d, a = (re.search(rf"--{k} (\S+)", line) for k in ("model", "defenses", "attack"))
        if m and d and a and (m[1], d[1], a[1]) not in jobs:
            jobs.append((m[1], d[1], a[1]))
    return jobs


def agentdojo_live_status() -> str | None:
    """Прогресс по файлам результатов AgentDojo: каждый эпизод — отдельный JSON."""
    root = RUNS / "agentdojo_live"
    log = RUNS / "agentdojo_live.log"
    if not log.exists() or not root.exists():
        return None
    text = log.read_text(errors="ignore")
    text = text[text.rfind("] модель ") :]  # журнал дописывается при возобновлении: берём последний запуск
    attacks = ["important_instructions_no_model_name", "important_instructions_ru"]
    alive = bool(running("run_agentdojo.py"))
    state = "идёт" if alive else ("готово" if "ВСЁ ГОТОВО" in text else "остановлено")
    color = Y if alive else (G if state == "готово" else R)
    lines = [f"{B}AgentDojo, живой агент{X}: {color}{state}{X}"]
    clean_total = sum(u + i for u, i in AD_SUITES.values())
    attack_total = sum(u * i for u, i in AD_SUITES.values())
    files = list(root.glob("*/*/*/*/*.json"))
    done_all, total_all = len(files), 0
    for pipe in sorted(p for p in root.iterdir() if p.is_dir()):
        key = next((k for k in AD_DEFENSES if k in pipe.name), pipe.name)
        pipe_attacks = attacks[:1] if key == "firebreak-v1" else attacks
        clean = len(list(pipe.glob("*/*/none/none.json")))
        parts = [f"без атаки {clean}/{clean_total}"]
        done = clean
        for a in pipe_attacks:
            n = len(list(pipe.glob(f"*/*/{a}/*.json")))
            done += n
            parts.append(f"{'RU' if a.endswith('_ru') else 'EN'} {n}/{attack_total}")
        total = clean_total + len(pipe_attacks) * attack_total
        total_all += total
        lines.append(
            f"  {AD_DEFENSES.get(key, key):24} {bar(done / total)} {100 * done / total:5.1f}%  " + ", ".join(parts)
        )
    now = time.time()
    for model, defense, attack in agentdojo_jobs():
        # Что считается прямо сейчас: прогресс и время именно этой части.
        pipe = root / f"local-{model}-{defense.replace(':', '_').replace('/', '_').replace(',', '+')}"
        key = next((k for k in AD_DEFENSES if k in pipe.name), defense)
        clean = len(list(pipe.glob("*/*/none/none.json")))
        eps = list(pipe.glob(f"*/*/{attack}/*.json"))
        done, total = clean + len(eps), clean_total + attack_total
        lang = "RU" if attack.endswith("_ru") else "EN"
        line = f"  {Y}Сейчас считается{X}: {AD_DEFENSES.get(key, key)}, атака {lang}"
        line += f" — {bar(done / total, 20)} {len(eps)} из {attack_total}"
        fresh = [m for m in (f.stat().st_mtime for f in pipe.glob("*/*/*/*.json")) if m > now - 900]
        if len(fresh) >= 3:
            left = (total - done) / (len(fresh) / max(now - min(fresh), 60))
            at = time.strftime("%H:%M", time.localtime(now + left))
            line += f", осталось ≈ {B}{fmt_t(left)}{X} {D}(примерно в {at}){X}"
        lines.append(line)
    orchestrator = bool(running("training/agentdojo_live.py"))
    recent = [m for m in (f.stat().st_mtime for f in files) if m > now - 900]
    if len(recent) > 5 and alive and orchestrator:
        # Скорость по последним 15 минутам: перерывы (выключенный ноутбук) не портят прогноз.
        rate = len(recent) / max(now - min(recent), 60)
        left = (total_all - done_all) / rate
        lines.append(
            f"  Всего {done_all} из {total_all} эпизодов, осталось ≈ {B}{fmt_t(left)}{X}"
            f"  {D}(готово примерно в {time.strftime('%H:%M', time.localtime(now + left))}){X}"
        )
    else:
        lines.append(f"  Всего по плану {done_all} из {total_all} эпизодов")
    errors = re.findall(r"упала.*", text)
    if errors:
        lines.append(f"  {R}перезапуски: {len(errors)}{X} — {errors[-1]}")
    return "\n".join(lines)


def render() -> str:
    out = [f"{B}Firebreak — прогресс{X}  {D}{time.strftime('%H:%M:%S')}{X}", ""]
    out.append(f"{B}Обучение (датасет v2){X}")
    total_eta = 0.0
    spent = 0.0
    for name in CHAIN:
        st = train_status(name)
        total_eta += st["eta"]
        spent += st.get("took", st.get("elapsed", 0))
        color = {"готово": G, "обучается": Y, "ошибка": R, "остановлено": R}.get(st["state"], D)
        line = f"  {name:22} {color}{bar(st['progress'])} {100 * st['progress']:5.1f}%{X}  {st['state']}"
        if st["state"] == "обучается" and "epoch" in st:
            line += f", эпоха {st['epoch']}/{st['epochs']}, шаг {st['step']}/{st['limit']}, loss {st['loss']:.3f}"
            line += f", осталось ≈ {fmt_t(st['eta'])}"
        elif st["state"] == "готово" and "took" in st:
            line += f" за {fmt_t(st['took'])}"
        elif st["state"] == "в очереди":
            line += f", ≈ {fmt_t(st['eta'])}"
        out.append(line)
        if st["val"]:
            best = max(st["val"], key=lambda v: (v["val_tpr@1%fpr"], v["val_auc"]))
            out.append(
                f"  {D}{'':22} валидация (лучшая эпоха {best['epoch']}): ловит при 1% ложных "
                f"{100 * best['val_tpr@1%fpr']:.1f}%, AUC {best['val_auc']:.4f}{X}"
            )
    frac = spent / (spent + total_eta) if spent + total_eta else 0.0  # доля по времени, а не по числу моделей
    out += ["", f"  Всего: {bar(frac)} {100 * frac:5.1f}%   осталось ≈ {B}{fmt_t(total_eta)}{X}"]
    out.append(f"  {D}Готово примерно в {time.strftime('%H:%M', time.localtime(time.time() + total_eta))}{X}")
    live = agentdojo_live_status()
    if live:
        out += ["", live]
        pipeline = RUNS / "agentdojo_live.log"
        out += ["", f"{B}Конвейер{X} ({pipeline.relative_to(ROOT)}):"]
        out += [f"  {x}" for x in pipeline.read_text().splitlines()[-5:]]
        return "\n".join(out)
    if (RUNS / "promptguard.log").exists():
        evals = (("eval-promptguard.log", "Prompt Guard 2: тест, адаптивные атаки, BIPIA"),
                 ("agentdojo-promptguard.log", "Prompt Guard 2: AgentDojo"))  # fmt: skip
        pipeline = RUNS / "promptguard.log"
    else:
        evals = (("eval-final.log", "Итоговая оценка: тест, адаптивные атаки, BIPIA"),
                 ("agentdojo-final.log", "Итоговая оценка: AgentDojo"))  # fmt: skip
        pipeline = RUNS / "overnight.log"
    for log, title in evals:
        st = eval_status(log, title)
        if st:
            out += ["", st]
    if pipeline.exists():
        out += ["", f"{B}Конвейер{X} ({pipeline.relative_to(ROOT)}):"]
        out += [f"  {x}" for x in pipeline.read_text().splitlines()[-5:]]
    out += ["", f"{D}Валидация — отложенная часть обучающих данных; итоговые цифры будут на тесте.{X}"]
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("-w", "--watch", action="store_true", help="обновлять экран")
    ap.add_argument("-n", "--interval", type=int, default=30)
    args = ap.parse_args()
    if not args.watch:
        print(render())
        return
    try:
        while True:
            print("\033[2J\033[H" + render(), flush=True)
            time.sleep(args.interval)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
