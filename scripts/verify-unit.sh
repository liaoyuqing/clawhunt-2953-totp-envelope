#!/usr/bin/env bash
set -euo pipefail

# Offline core-logic subset: no Docker, PostgreSQL or Redis is used.
# The fixed KEK below is a public test vector, never a production secret.
export APP_KMS_BACKEND="local-stub"
export APP_KMS_MASTER_KEY_B64="AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

echo "Running offline unit subset (no external services)..."
python -m pytest tests/unit -q