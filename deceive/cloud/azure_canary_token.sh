#!/usr/bin/env bash
# azure_canary_token.sh - a decoy storage token in an Azure lab subscription, alarmed on any use.
#
#   deceive/cloud/azure_canary_token.sh create     the decoy account, its logs, the token and the alert rule
#   deceive/cloud/azure_canary_token.sh use        present the token once, as whoever found it would
#   deceive/cloud/azure_canary_token.sh status     what the log holds for the token, and the alerts that fired
#   deceive/cloud/azure_canary_token.sh remove     delete the alert rule and the account (the token dies with it)
#
# The decoy is a storage account that holds one empty container and nothing else. The token is a shared
# access signature for that container: read and list, HTTPS only. Nothing legitimate ever presents it, so one
# request signed with it is an alert. The blob service's read, write and delete logs go to a Log Analytics
# workspace, and a scheduled query rule fires on any request to the account that authenticated with a
# signature, accepted or refused.
# The rule looks back 30 minutes every 5. A 5-minute window missed the first use in the lab: the record reached
# the workspace 4 minutes 41 seconds after the request, and by then the window that held its time had been read.
#
# The token is written to a file (mode 600) and never printed: plant that file's line where the lure belongs.
# It creates a working credential, so it runs only when CANARY_CONFIRM names the resource group it may use:
#   CANARY_CONFIRM=rasd-lab deceive/cloud/azure_canary_token.sh create
set -euo pipefail
RG=${RG:-rasd-lab}; WORKSPACE=${WORKSPACE:-rasd-kql-lab}; CONTAINER=${CONTAINER:-backups}
RULE=${RULE:-rasd-canary-token-used}; LURE=${LURE:-$HOME/rasd-canary-lure.txt}
if [[ "${CANARY_CONFIRM:-}" != "$RG" ]]; then
  echo "Refusing: this creates and uses a working credential. Set CANARY_CONFIRM=$RG to run it in that resource group." >&2
  exit 2
fi
sub=$(az account show --query id -o tsv)
NAME=${NAME:-rasdcanary$(printf '%s' "$sub$RG" | sha256sum | cut -c1-10)}
query="StorageBlobLogs | where AccountName == '$NAME' and AuthenticationType == 'SAS'"
workspace_id() { az monitor log-analytics workspace list --query "[?name=='$WORKSPACE'].id | [0]" -o tsv; }

case "${1:-}" in
  create)
    az config set extension.use_dynamic_install=yes_without_prompt 2>/dev/null
    for provider in Microsoft.Storage Microsoft.Insights Microsoft.AlertsManagement; do   # a new subscription has none
      [[ "$(az provider show -n "$provider" --query registrationState -o tsv)" == Registered ]] || az provider register -n "$provider" --wait
    done
    ws=$(workspace_id); [[ -n "$ws" ]] || { echo "no Log Analytics workspace named $WORKSPACE" >&2; exit 1; }
    loc=$(az group show -n "$RG" --query location -o tsv)
    az storage account create -g "$RG" -n "$NAME" -l "$loc" --sku Standard_LRS --kind StorageV2 --min-tls-version TLS1_2 \
      --allow-blob-public-access false --tags rasd=decoy -o none
    id=$(az storage account show -g "$RG" -n "$NAME" --query id -o tsv)
    key=$(az storage account keys list -g "$RG" -n "$NAME" --query "[0].value" -o tsv)
    az storage container create --account-name "$NAME" --account-key "$key" -n "$CONTAINER" -o none
    az monitor diagnostic-settings create --name rasd-canary --resource "$id/blobServices/default" --workspace "$ws" \
      --logs '[{"category":"StorageRead","enabled":true},{"category":"StorageWrite","enabled":true},{"category":"StorageDelete","enabled":true}]' -o none
    sas=$(az storage container generate-sas --account-name "$NAME" --account-key "$key" -n "$CONTAINER" --permissions rl \
      --expiry "$(date -u -d '+1 year' +%Y-%m-%dT%H:%MZ)" --https-only -o tsv)
    unset key
    ( umask 077; printf 'https://%s.blob.core.windows.net/%s?%s\n' "$NAME" "$CONTAINER" "$sas" > "$LURE" )
    az monitor scheduled-query create -g "$RG" -n "$RULE" --scopes "$ws" --location "$(az monitor log-analytics workspace show --ids "$ws" --query location -o tsv)" \
      --condition "count 'used' > 0" --condition-query used="$query" --evaluation-frequency 5m --window-size 30m --severity 1 \
      --description "RASD decoy: the canary storage token was presented. Nothing legitimate uses it." -o none
    echo "decoy account $NAME, container $CONTAINER, logs to $WORKSPACE, alert rule $RULE"
    echo "token written to $LURE (sha256 of the signature: $(printf '%s' "$sas" | sha256sum | cut -c1-16))" ;;
  use)
    url=$(cat "$LURE")
    echo "presented at $(date -u +%FT%TZ): HTTP $(curl -s -o /dev/null -w '%{http_code}' "${url}&restype=container&comp=list")" ;;
  status)
    wsguid=$(az monitor log-analytics workspace list --query "[?name=='$WORKSPACE'].customerId | [0]" -o tsv)
    az monitor log-analytics query -w "$wsguid" --analytics-query "$query | summarize requests=count(), first_seen=min(TimeGenerated), last_seen=max(TimeGenerated), first_ingested=min(ingestion_time()) by OperationName, StatusCode" -o table
    az rest --method get --url "https://management.azure.com/subscriptions/$sub/providers/Microsoft.AlertsManagement/alerts?api-version=2019-05-05-preview&alertRule=$RULE&timeRange=1d" \
      --query "value[].{rule:properties.essentials.alertRule, state:properties.essentials.monitorCondition, severity:properties.essentials.severity, fired:properties.essentials.startDateTime}" -o table ;;
  remove)
    az monitor scheduled-query delete -g "$RG" -n "$RULE" --yes -o none || true
    az storage account delete -g "$RG" -n "$NAME" --yes -o none
    rm -f "$LURE"; echo "removed $RULE and $NAME" ;;
  *) sed -n '2,8p' "$0"; exit 2 ;;
esac
