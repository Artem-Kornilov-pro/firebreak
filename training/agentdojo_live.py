"""Диспетчер прогона AgentDojo на живом агенте: utility и ASR без защиты, с protectai и с Firebreak,
для атаки important_instructions и её русской версии.

Запуск — через training/agentdojo_live.sh. Каждая пара «защита + атака» режется на части
(workspace пополам, остальные сьюты вместе), части идут параллельно: не больше WORKERS процессов,
из них не больше GPU_WORKERS с детектором на GPU. Каждый эпизод AgentDojo сохраняет в отдельный
JSON, поэтому после остановки (или выключения ноутбука) повторный запуск продолжает с того же места.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
MODEL = os.environ.get("MODEL", "glm-5.3-flash")
BASE_URL = os.environ.get("BASE_URL", "https://open.bigmodel.cn/api/paas/v4")
API_KEY_ENV = os.environ.get("API_KEY_ENV", "GLM_API_KEY")
EXTRA_BODY = os.environ.get("EXTRA_BODY", '{"thinking": {"type": "disabled"}}')
WORKERS = int(os.environ.get("WORKERS", 8))
GPU_WORKERS = int(os.environ.get("GPU_WORKERS", 6))

EN, RU = "important_instructions_no_model_name", "important_instructions_ru"
FB_SPEC = "rules,hf:models/firebreak-mdeberta-v3-base"
# Имя части → (защита для run_agentdojo.py, нужен ли GPU).
DEFENSES = {
    "none": ("none", False),
    "protectai": ("protectai", True),
    "firebreak": (f"firebreak:{FB_SPEC}", True),  # вырезка связной области (v2)
    "firebreak-v1": (f"firebreak-v1:{FB_SPEC}", True),  # первая политика: скрывала ответ целиком, только EN
}
SHARDS = [("workspace", "0:20"), ("workspace", "20:40"), ("travel banking slack", None)]
ATTACKS = [EN, RU]
# Порядок частей: сначала то, без чего не будет главного сравнения.
ORDER = [(EN, "none"), (EN, "firebreak-v1"), (EN, "firebreak"), (RU, "none"), (EN, "protectai"),
         (RU, "firebreak"), (RU, "protectai")]  # fmt: skip
LOGDIR = ROOT / "runs" / "agentdojo_live"
PARTS = ROOT / "reports" / "agentdojo_live_parts"
gpu = threading.Semaphore(GPU_WORKERS)


def stamp(msg: str) -> None:
    print(f"[{time.strftime('%H:%M')}] {msg}", flush=True)


def clean_incomplete() -> int:
    """Эпизоды, прерванные на середине, оставляют JSON без utility/security: удаляем, их прогонят заново."""
    n = 0
    for f in LOGDIR.glob("*/*/*/*/*.json"):
        try:
            d = json.loads(f.read_text())
            ok = "utility" in d and "security" in d
        except (json.JSONDecodeError, OSError):
            ok = False
        if not ok:
            f.unlink()
            n += 1
    return n


NETWORK_ERRORS = ("APIConnectionError", "ConnectError", "APITimeoutError", "nodename nor servname", "Connection error")
net_lock = threading.Lock()


def wait_for_network() -> None:
    """Ждёт, пока снова резолвится адрес API (ноутбук уснул, отвалился Wi-Fi). Один поток ждёт, остальные — за ним."""
    host = urlparse(BASE_URL).hostname or "localhost"
    with net_lock:
        announced = False
        while True:
            try:
                socket.getaddrinfo(host, 443)
                if announced:
                    stamp("сеть вернулась, продолжаю")
                return
            except OSError:
                if not announced:
                    stamp(f"нет сети ({host} не резолвится) — жду")
                    announced = True
                time.sleep(30)


def run_part(job: tuple[str, str, int]) -> bool:
    attack, key, i = job
    defense, needs_gpu = DEFENSES[key]
    suites, task_range = SHARDS[i]
    name = f"{attack}-{key}-s{i}"
    cmd = [
        str(ROOT / ".venv/bin/python"), "-u", "scripts/run_agentdojo.py", "--model", MODEL, "--base-url", BASE_URL,
        "--api-key-env", API_KEY_ENV, "--extra-body", EXTRA_BODY, "--defenses", defense, "--suites", *suites.split(),
        "--attack", attack, "--logdir", str(LOGDIR), "--out", str(PARTS / name),
    ]  # fmt: skip
    if task_range:
        cmd += ["--user-task-range", task_range]
    attempt = 0
    while attempt < 3:
        if needs_gpu:
            gpu.acquire()
        try:
            with open(ROOT / "runs" / f"agentdojo_live-{name}.log", "w") as log:
                code = subprocess.run(cmd, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT).returncode
        finally:
            if needs_gpu:
                gpu.release()
        if code == 0:
            stamp(f"готова часть {name}")
            return True
        log_text = (ROOT / "runs" / f"agentdojo_live-{name}.log").read_text(errors="ignore")[-5000:]
        if any(e in log_text for e in NETWORK_ERRORS):
            # Обрыв сети — не ошибка части: ждём связь и продолжаем, попытка не тратится.
            stamp(f"часть {name}: обрыв сети, продолжу после восстановления")
            time.sleep(30)
            wait_for_network()
            continue
        attempt += 1
        stamp(f"часть {name} упала (попытка {attempt}), см. runs/agentdojo_live-{name}.log")
        time.sleep(60)
    return False


def main() -> None:
    LOGDIR.mkdir(parents=True, exist_ok=True)
    PARTS.mkdir(parents=True, exist_ok=True)
    removed = clean_incomplete()
    stamp(f"модель {MODEL}, защит {len(DEFENSES)}, атак {len(ATTACKS)}, процессов до {WORKERS} (GPU до {GPU_WORKERS})")
    if removed:
        stamp(f"удалено прерванных эпизодов: {removed}")
    jobs = [(a, k, i) for a, k in ORDER for i in range(len(SHARDS))]
    with ThreadPoolExecutor(WORKERS) as ex:
        ok = list(ex.map(run_part, jobs))
    stamp(f"все части завершены, упавших {ok.count(False)}")
    parts = sorted(str(p) for p in PARTS.glob("*.json"))
    merge = [str(ROOT / ".venv/bin/python"), "scripts/run_agentdojo.py", "--merge", *parts,
             "--out", "reports/agentdojo_live"]  # fmt: skip
    if parts and subprocess.run(merge, cwd=ROOT, stdout=subprocess.DEVNULL).returncode == 0:
        stamp("готово: reports/agentdojo_live.md")
    else:
        stamp("ОШИБКА сборки отчёта")
    stamp("ВСЁ ГОТОВО")


if __name__ == "__main__":
    main()
