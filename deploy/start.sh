#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

hosted_compose() {
  docker compose --env-file deploy/.env.hosted --project-name soc-analyst-hosted \
    -f compose.yaml -f deploy/compose.hosted.yaml --profile ai "$@"
}

hosted_compose up -d --build --wait

model=$(hosted_compose exec -T api printenv LOCAL_AI_MODEL)
if ! hosted_compose exec -T ollama ollama show "$model" >/dev/null 2>&1; then
  hosted_compose exec -T ollama ollama pull "$model"
fi

origin=$(hosted_compose exec -T api printenv APP_ORIGIN)
echo "SOC Analyst is configured at $origin"
