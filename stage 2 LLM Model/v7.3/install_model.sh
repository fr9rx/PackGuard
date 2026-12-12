#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODEL_DIR="${SCRIPT_DIR}/model_int8"
ARCHIVE="${SCRIPT_DIR}/packguard-stage2-v7.3-onnx.tar.gz"
URL="${PACKGUARD_V73_MODEL_URL:-https://github.com/asembarhoush-dotcom/PackGuard/releases/download/v2.0-model/packguard-stage2-v7.3-onnx.tar.gz}"
EXPECTED_SHA256="${PACKGUARD_V73_SHA256:-2c3d015352b51c76838119e93695d1a13fbb85b12a07223d76b89140ce4f6e30}"

mkdir -p "${MODEL_DIR}"
echo "[PackGuard Stage 2 v7.3] Downloading 3-Stage Funnel INT8 ONNX bundle + Dual Prototype Bank + ModernBERT tokenizer..."
curl -fL --retry 3 -o "${ARCHIVE}" "${URL}"

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA256="$(sha256sum "${ARCHIVE}" | awk '{print $1}')"
else
  ACTUAL_SHA256="$(shasum -a 256 "${ARCHIVE}" | awk '{print $1}')"
fi

if [ "${EXPECTED_SHA256}" != "PENDING_V7_3_RELEASE_SHA256" ] && [ "${ACTUAL_SHA256}" != "${EXPECTED_SHA256}" ]; then
  echo "ERROR: SHA-256 mismatch! expected=${EXPECTED_SHA256} actual=${ACTUAL_SHA256}" >&2
  rm -f "${ARCHIVE}"
  exit 1
fi

tar -xzf "${ARCHIVE}" -C "${MODEL_DIR}"
rm -f "${ARCHIVE}"

echo "[PackGuard Stage 2 v7.3] Installed to ${MODEL_DIR} (sha256=${ACTUAL_SHA256})."
ls -lh "${MODEL_DIR}"
