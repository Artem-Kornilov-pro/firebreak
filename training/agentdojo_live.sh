#!/usr/bin/env bash
# Атака на живого агента в AgentDojo: utility и ASR без защиты, со стандартной защитой AgentDojo
# (protectai) и с Firebreak. Две атаки: important_instructions и её русская версия.
#
#   echo "GLM_API_KEY=..." > .env
#   nohup training/agentdojo_live.sh > runs/agentdojo_live.log 2>&1 &
#   uv run python scripts/progress.py -w
#
# Модель — любая OpenAI-совместимая: MODEL, BASE_URL, EXTRA_BODY ниже.
set -u
cd "$(dirname "$0")/.."
stamp() { echo "[$(date +%H:%M)] $*"; }

set -a; . ./.env; set +a
export FIREBREAK_DEVICE=mps HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1
PY=.venv/bin/python
MODEL=${MODEL:-glm-5.3-flash}
BASE_URL=${BASE_URL:-https://open.bigmodel.cn/api/paas/v4}
EXTRA_BODY=${EXTRA_BODY:-'{"thinking": {"type": "disabled"}}'}
DEFENSES=(none transformers_pi_detector "firebreak:rules,hf:models/firebreak-mdeberta-v3-base")
SHARDS=("workspace" "travel banking slack")
ATTACKS=(important_instructions_no_model_name important_instructions_ru)
LOGDIR=runs/agentdojo_live
PARTS=reports/agentdojo_live_parts
mkdir -p "$LOGDIR" "$PARTS"

run_part() {  # защита, сьюты, атака, имя части; до 3 попыток — готовые эпизоды берутся из журнала
  local defense=$1 suites=$2 attack=$3 name=$4
  for attempt in 1 2 3; do
    # shellcheck disable=SC2086
    $PY -u scripts/run_agentdojo.py --model "$MODEL" --base-url "$BASE_URL" --api-key-env GLM_API_KEY \
      --extra-body "$EXTRA_BODY" --defenses "$defense" --suites $suites --attack "$attack" \
      --logdir "$LOGDIR" --out "$PARTS/$name" > "runs/agentdojo_live-$name.log" 2>&1 && return 0
    stamp "часть $name упала (попытка $attempt), см. runs/agentdojo_live-$name.log"
    sleep 60
  done
  return 1
}

stamp "модель $MODEL, защит ${#DEFENSES[@]}, атак ${#ATTACKS[@]}"
for attack in "${ATTACKS[@]}"; do
  stamp "атака $attack: старт"
  pids=()
  for d in "${!DEFENSES[@]}"; do
    for s in "${!SHARDS[@]}"; do
      run_part "${DEFENSES[$d]}" "${SHARDS[$s]}" "$attack" "$attack-d$d-s$s" &
      pids+=($!)
    done
  done
  fails=0
  for pid in "${pids[@]}"; do wait "$pid" || fails=$((fails + 1)); done
  stamp "атака $attack: готово, упавших частей $fails"
done

$PY scripts/run_agentdojo.py --merge "$PARTS"/*.json --out reports/agentdojo_live > /dev/null \
  && stamp "готово: reports/agentdojo_live.md" || stamp "ОШИБКА сборки отчёта"
stamp "ВСЁ ГОТОВО"
