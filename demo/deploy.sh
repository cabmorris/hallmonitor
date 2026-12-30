#!/usr/bin/env bash
# Deploys the Hall Monitor demo to Google Cloud Run. Safe to run again.
#
#   PROJECT_ID=my-project ./demo/deploy.sh
#
# Optional: REGION, SERVICE, BASE_URL (set BASE_URL when using a custom domain).
set -euo pipefail

: "${PROJECT_ID:?Set PROJECT_ID to your Google Cloud project ID}"
REGION="${REGION:-us-central1}"
SERVICE="${SERVICE:-hallmonitor-demo}"
SECRET="${SERVICE}-seed"
RUN_SA="${SERVICE}-run"
BUILD_SA="${SERVICE}-build"
DOMAIN="${PROJECT_ID}.iam.gserviceaccount.com"
DEMO_DIR="$(cd "$(dirname "$0")" && pwd)"

gc() { gcloud --project "$PROJECT_ID" --quiet "$@"; }

# New service accounts take a few seconds to become usable.
retry() {
  local n
  for n in 1 2 3 4 5 6; do
    "$@" >/dev/null && return 0
    echo "  waiting for Google Cloud to catch up ($n of 6)"
    sleep 10
  done
  echo "Failed: $*" >&2
  return 1
}

echo "Enabling APIs"
gc services enable run.googleapis.com cloudbuild.googleapis.com \
  artifactregistry.googleapis.com secretmanager.googleapis.com iam.googleapis.com

PROJECT_NUMBER="$(gc projects describe "$PROJECT_ID" --format='value(projectNumber)')"
BASE_URL="${BASE_URL:-https://${SERVICE}-${PROJECT_NUMBER}.${REGION}.run.app}"

# Cloud Run gives a service a second address, on another domain. The live test
# uses it as the other site. It is not known until the service exists, so the
# first deploy goes without it.
COLLECTOR_URL="${COLLECTOR_URL:-$(gc run services describe "$SERVICE" --region="$REGION" \
  --format='value(status.url)' 2>/dev/null || true)}"
if [ "$COLLECTOR_URL" = "$BASE_URL" ]; then COLLECTOR_URL=""; fi

echo "Creating service accounts"
for sa in "$RUN_SA" "$BUILD_SA"; do
  gc iam service-accounts describe "${sa}@${DOMAIN}" >/dev/null 2>&1 ||
    gc iam service-accounts create "$sa" --display-name="$sa"
done
retry gc projects add-iam-policy-binding "$PROJECT_ID" --condition=None \
  --member="serviceAccount:${BUILD_SA}@${DOMAIN}" --role=roles/run.builder

echo "Creating the demo agent key"
if ! gc secrets describe "$SECRET" >/dev/null 2>&1; then
  gc secrets create "$SECRET" --replication-policy=automatic
fi
if [ -z "$(gc secrets versions list "$SECRET" --filter='state=ENABLED' --format='value(name)')" ]; then
  head -c 32 /dev/urandom | base64 | tr -d '\n' | gc secrets versions add "$SECRET" --data-file=-
fi
retry gc secrets add-iam-policy-binding "$SECRET" \
  --member="serviceAccount:${RUN_SA}@${DOMAIN}" --role=roles/secretmanager.secretAccessor

echo "Building and deploying"
gc run deploy "$SERVICE" \
  --source="$DEMO_DIR" \
  --region="$REGION" \
  --service-account="${RUN_SA}@${DOMAIN}" \
  --build-service-account="projects/${PROJECT_ID}/serviceAccounts/${BUILD_SA}@${DOMAIN}" \
  --allow-unauthenticated \
  --min-instances=0 --max-instances=1 --concurrency=80 \
  --cpu=1 --memory=512Mi --timeout=15 \
  --set-env-vars="BASE_URL=${BASE_URL},COLLECTOR_URL=${COLLECTOR_URL}" \
  --set-secrets="DEMO_AGENT_SEED=${SECRET}:latest"

echo "Checking the live site"
check() { # name, expected status, curl arguments
  local name="$1" want="$2" body
  shift 2
  body="$(curl -sS --fail --max-time 30 "$@")" || { echo "FAIL $name: request failed"; return 1; }
  if printf '%s' "$body" | grep -Eq "\"status\"[[:space:]]*:[[:space:]]*\"${want}\""; then
    echo "ok   $name: $want"
  else
    echo "FAIL $name: expected $want, got $body"
    return 1
  fi
}
failed=0
check "plain request" unsigned "$BASE_URL/identify" || failed=1
check "signed request" verified -X POST -d '' "$BASE_URL/demo/signed" || failed=1
check "tampered request" unverified -X POST -d '' "$BASE_URL/demo/tampered" || failed=1

echo "$BASE_URL"
exit "$failed"
