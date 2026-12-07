#!/bin/sh
set -eu

cd "$(dirname "$0")"
export LOCAL_AI_MODEL=qwen3:1.7b

docker compose --profile ai up -d --build --wait

if ! docker compose exec -T ollama ollama show "$LOCAL_AI_MODEL" >/dev/null 2>&1; then
  docker compose exec -T ollama ollama pull "$LOCAL_AI_MODEL"
fi

echo "SOC Analyst is ready at http://localhost:5173"
