#!/bin/sh
set -eu

DATA_DIR="${HERMES_HOME:-/opt/data}"
DEFAULTS_DIR="/etc/hermes-defaults"
SKILLS_SRC="/etc/hermes-skills"

export HOME="${DATA_DIR}"
export HERMES_HOME="${DATA_DIR}"
export HERMES_ACCEPT_HOOKS="${HERMES_ACCEPT_HOOKS:-1}"

mkdir -p "${DATA_DIR}/skills" "${DATA_DIR}/memories" "${DATA_DIR}/sessions"

# 1. Always enforce immutable hardened config.yaml (locks disabled_toolsets, hooks.pre_tool_call, and mcp_servers)
if [ -f "${DEFAULTS_DIR}/config.yaml" ]; then
  cp "${DEFAULTS_DIR}/config.yaml" "${DATA_DIR}/config.yaml"
fi

# 2. Hybrid ownership: sync platform-managed core skills on every restart while preserving tenant-learned skills
if [ -d "${SKILLS_SRC}" ]; then
  for skill_file in "${SKILLS_SRC}"/*.md; do
    [ -f "${skill_file}" ] || continue
    skill_name=$(basename "${skill_file}" .md)
    mkdir -p "${DATA_DIR}/skills/${skill_name}"
    cp "${skill_file}" "${DATA_DIR}/skills/${skill_name}/SKILL.md"
  done
fi

# 3. Seed SOUL.md once on first boot so tenants can customize their persona safely on PVC
if [ -f "${DEFAULTS_DIR}/SOUL.md" ] && [ ! -f "${DATA_DIR}/SOUL.md" ]; then
  cp "${DEFAULTS_DIR}/SOUL.md" "${DATA_DIR}/SOUL.md"
fi

# 4. Run Hermes messaging/cron gateway in background and Web Dashboard in foreground on :9119
hermes gateway &
exec hermes dashboard --host "${HERMES_DASHBOARD_HOST:-0.0.0.0}" --port "${HERMES_DASHBOARD_PORT:-9119}" --no-open
