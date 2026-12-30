#!/bin/sh
set -eu

LLMFS_DIR=/home/caerwyn/llmfs
MODEL="${LLMFS_MODEL:-$LLMFS_DIR/models/NVIDIA-Nemotron3-Nano-4B-Q4_K_M.gguf}"
PORT="${LLMFS_PORT:-6701}"
CTX="${LLMFS_CTX:-16384}"
THREADS="${LLMFS_THREADS:-4}"
REG_HOST="${LLMFS_REG_HOST:-192.168.0.201}"
REG_PORT="${LLMFS_REG_PORT:-6675}"
MODEL_NAME="${LLMFS_MODEL_NAME:-NVIDIA-Nemotron-3-Nano-4B-Q4_K_M}"
SYSNAME="$(hostname -s)"

MYIP="$(ip -4 route get "$REG_HOST" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}')"
MYIP="${MYIP:-192.168.0.31}"
SVC_ADDR="tcp!${MYIP}!${PORT}"

REG_PID=""
cleanup() {
    if [ -n "$REG_PID" ]; then
        kill "$REG_PID" 2>/dev/null || true
        wait "$REG_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

"$LLMFS_DIR/register-llmfs.py" \
    --registry-host "$REG_HOST" \
    --registry-port "$REG_PORT" \
    --local-port "$PORT" \
    --svc-addr "$SVC_ADDR" \
    --sysname "$SYSNAME" \
    --model "$MODEL_NAME" &
REG_PID=$!

"$LLMFS_DIR/o.out" \
    --port "$PORT" \
    --ctx-size "$CTX" \
    --threads "$THREADS" \
    --model-name "$MODEL_NAME" \
    "$MODEL" &
LLM_PID=$!

wait "$LLM_PID"
