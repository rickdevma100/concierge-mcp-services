#!/bin/sh
set -eu

DATA_DIR="${HERMES_HOME:-/opt/data}"
DEFAULTS_DIR="/etc/hermes-defaults"

mkdir -p "${DATA_DIR}/skills" "${DATA_DIR}/memories" "${DATA_DIR}/sessions"

# Always sync immutable hardened config.yaml from ConfigMap so disabled_toolsets
# (terminal, code_execution, browser, file) cannot be bypassed at runtime.
if [ -f "${DEFAULTS_DIR}/config.yaml" ]; then
  cp "${DEFAULTS_DIR}/config.yaml" "${DATA_DIR}/config.yaml"
fi

# Seed initial SOUL.md only if tenant has not customized it yet.
if [ -f "${DEFAULTS_DIR}/SOUL.md" ] && [ ! -f "${DATA_DIR}/SOUL.md" ]; then
  cp "${DEFAULTS_DIR}/SOUL.md" "${DATA_DIR}/SOUL.md"
fi

exec hermes gateway
