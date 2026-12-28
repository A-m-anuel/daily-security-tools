#!/usr/bin/env bash
set -euo pipefail
cd infra/staging
tofu init -input=false
tofu apply -auto-approve
