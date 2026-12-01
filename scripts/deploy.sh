#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

STACK_NAME="${STACK_NAME:-claw-tribunal-integrations}"
AWS_REGION="${AWS_REGION:-ap-south-1}"
STAGE_NAME="${STAGE_NAME:-prod}"
PORTAL_MODE="${PORTAL_MODE:-sandbox}"
ACTION="${1:-all}"

usage() {
  cat <<EOF
Usage: $(basename "$0") [build|local-verify|deploy|all]

Environment overrides:
  STACK_NAME   CloudFormation stack name (default: claw-tribunal-integrations)
  AWS_REGION   Target AWS region (default: ap-south-1)
  STAGE_NAME   API Gateway stage: dev|staging|prod (default: prod)
  PORTAL_MODE  Lambda PORTAL_MODE: sandbox|live (default: sandbox)
EOF
}

run_build() {
  echo "[deploy] Generating offline PDF fixture..."
  python3 fixtures/generate_fixtures.py
  echo "[deploy] Running sam build..."
  sam build --template-file template.yaml --use-container
}

run_local_verify() {
  echo "[deploy] Verifying Lambda locally via sam local invoke (PORTAL_MODE=sandbox)..."
  sam local invoke NcltIntegrationsFunction \
    --event events/search_event.json \
    --parameter-overrides "PortalMode=sandbox StageName=${STAGE_NAME}"
}

run_deploy() {
  echo "[deploy] Deploying stack '${STACK_NAME}' to region '${AWS_REGION}' (PORTAL_MODE=${PORTAL_MODE}, StageName=${STAGE_NAME})..."
  sam deploy \
    --stack-name "${STACK_NAME}" \
    --region "${AWS_REGION}" \
    --resolve-s3 \
    --capabilities CAPABILITY_IAM CAPABILITY_AUTO_EXPAND \
    --no-fail-on-empty-changeset \
    --parameter-overrides \
      "PortalMode=${PORTAL_MODE}" \
      "StageName=${STAGE_NAME}"
}

case "${ACTION}" in
  build)
    run_build
    ;;
  local-verify)
    run_local_verify
    ;;
  deploy)
    run_deploy
    ;;
  all)
    run_build
    run_local_verify
    run_deploy
    ;;
  -h|--help)
    usage
    ;;
  *)
    echo "Unknown action: ${ACTION}" >&2
    usage
    exit 1
    ;;
esac
