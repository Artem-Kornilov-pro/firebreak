#!/usr/bin/env bash
# Атака на живого агента в AgentDojo: без защиты, с protectai и с Firebreak; атаки EN и RU.
# Ключ модели — в .env (GLM_API_KEY=...). Модель и адрес меняются через MODEL, BASE_URL, EXTRA_BODY.
#
#   nohup caffeinate -is training/agentdojo_live.sh >> runs/agentdojo_live.log 2>&1 &
#   uv run python scripts/progress.py -w
#
# Повторный запуск той же командой продолжает с места остановки. caffeinate не спасает от закрытой
# крышки: на время прогона крышка открыта, ноутбук на зарядке (экран может гаснуть).
set -u
cd "$(dirname "$0")/.."
set -a; . ./.env; set +a
export FIREBREAK_DEVICE=mps HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1
exec .venv/bin/python -u training/agentdojo_live.py
