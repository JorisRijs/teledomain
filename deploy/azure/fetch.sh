#!/bin/sh
# Downloads the database: ./fetch.sh [destination]
# Needs jq, 'az login' and the local Terraform state, but not Terraform itself.
# Uses a one-hour read-only token instead of 'az storage', which some Azure CLI
# versions cannot run.
set -eu
dest=${1:-$(dirname "$0")/../../data/telescope.duckdb}
state=$(dirname "$0")/terraform.tfstate
id=$(jq -er .outputs.storage_account_id.value "$state")
url=$(jq -er .outputs.database_url.value "$state")
expiry=$(date -u -v+1H +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)
sas=$(az rest --method post --url "https://management.azure.com$id/listAccountSas?api-version=2023-05-01" \
  --body "{\"signedServices\":\"f\",\"signedResourceTypes\":\"o\",\"signedPermission\":\"r\",\"signedProtocol\":\"https\",\"signedExpiry\":\"$expiry\"}" \
  --query accountSasToken -o tsv)
mkdir -p "$(dirname "$dest")"
# The token goes through stdin to keep it out of the process list.
printf 'url = "%s?%s"\n' "$url" "$sas" | curl --fail --silent --show-error -K - -o "$dest.part"
mv "$dest.part" "$dest"
ls -lh "$dest"
