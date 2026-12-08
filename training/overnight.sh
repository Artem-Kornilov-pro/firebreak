#!/usr/bin/env bash
# Ночной прогон: обучение оставшихся моделей, затем итоговая оценка всех детекторов.
# Запуск отвязан от терминала: nohup training/overnight.sh > runs/overnight.log 2>&1 &
# Шаги идут строго по очереди (один GPU), ошибка одного шага не останавливает остальные.
set -u
cd "$(dirname "$0")/.."
export HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1
PY=.venv/bin/python
stamp() { echo "[$(date +%H:%M)] $*"; }

CONFIGS=("$@")
[ ${#CONFIGS[@]} -eq 0 ] && CONFIGS=(mdeberta-v3-base modernbert-base)
for cfg in "${CONFIGS[@]}"; do
  stamp "обучение $cfg"
  $PY -u training/train.py --config "training/configs/$cfg.yaml" > "runs/$cfg.log" 2>&1 \
    && stamp "готово $cfg" || stamp "ОШИБКА $cfg — см. runs/$cfg.log"
done

DETECTORS="rules protectai hf:models/firebreak-rubert-tiny2 hf:models/firebreak-me5-small \
hf:models/firebreak-modernbert-base hf:models/firebreak-mdeberta-v3-base \
hf:models/firebreak-rubert-tiny2@raw hf:models/v1/firebreak-rubert-tiny2"

stamp "оценка: тест, адаптивные атаки, BIPIA"
$PY -u scripts/run_eval.py --name final --bipia --detectors $DETECTORS > runs/eval-final.log 2>&1 \
  && stamp "готово: reports/final.md" || stamp "ОШИБКА оценки — см. runs/eval-final.log"

stamp "оценка: AgentDojo"
$PY -u scripts/agentdojo_detection.py --out reports/agentdojo_final --detectors $DETECTORS > runs/agentdojo-final.log 2>&1 \
  && stamp "готово: reports/agentdojo_final.md" || stamp "ОШИБКА AgentDojo — см. runs/agentdojo-final.log"

stamp "ВСЁ ГОТОВО"
