#!/usr/bin/env bash
# Обучает все модели по очереди на одном датасете. Логи — runs/<конфиг>.log.
set -u
cd "$(dirname "$0")/.."
mkdir -p runs
for cfg in "$@"; do
  name=$(basename "$cfg" .yaml)
  echo "=== $name $(date +%H:%M)"
  uv run python -u training/train.py --config "$cfg" > "runs/$name.log" 2>&1 \
    && grep -E "готово" "runs/$name.log" || { echo "ошибка: runs/$name.log"; tail -5 "runs/$name.log"; }
done
