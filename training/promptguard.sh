#!/usr/bin/env bash
# Скачивает Prompt Guard 2 (86M и 22M) и оценивает их на GPU на тех же наборах, что и итоговый прогон.
# Запуск отвязан от терминала: nohup training/promptguard.sh > runs/promptguard.log 2>&1 &
set -u
cd "$(dirname "$0")/.."
stamp() { echo "[$(date +%H:%M)] $*"; }
PY=.venv/bin/python
MODELS="promptguard2 promptguard2-22m"

stamp "скачивание Prompt Guard 2"
for repo in meta-llama/Llama-Prompt-Guard-2-86M meta-llama/Llama-Prompt-Guard-2-22M; do
  .venv/bin/hf download "$repo" > /dev/null 2>&1 && stamp "скачано $repo" || { stamp "ОШИБКА скачивания $repo"; exit 1; }
done

export HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 FIREBREAK_DEVICE=mps FIREBREAK_PROGRESS=1
stamp "оценка: тест, адаптивные атаки, BIPIA (GPU)"
$PY -u scripts/run_eval.py --name promptguard --bipia --detectors $MODELS > runs/eval-promptguard.log 2>&1 \
  && stamp "готово: reports/promptguard.md" || stamp "ОШИБКА оценки — см. runs/eval-promptguard.log"

stamp "оценка: AgentDojo (GPU)"
$PY -u scripts/agentdojo_detection.py --out reports/agentdojo_promptguard --detectors $MODELS \
  > runs/agentdojo-promptguard.log 2>&1 \
  && stamp "готово: reports/agentdojo_promptguard.md" || stamp "ОШИБКА AgentDojo — см. runs/agentdojo-promptguard.log"
stamp "ВСЁ ГОТОВО"
