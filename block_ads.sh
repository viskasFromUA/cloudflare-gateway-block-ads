#!/bin/bash

API_TOKEN="$API_TOKEN"
ACCOUNT_ID="$ACCOUNT_ID"
PREFIX="Block ads"
MAX_LIST_SIZE=1000
MAX_LISTS=350
MAX_RETRIES=5

function error() {
    echo "Error: $1"
    rm -f adguard_domains.txt.* adguard_ips.txt.* payload.json ip_payload.json
    exit 1
}

function silent_error() {
    echo "Silent error: $1"
    rm -f adguard_domains.txt.* adguard_ips.txt.* payload.json ip_payload.json
    exit 0
}

echo "Downloading AdGuard list for domains..."
curl -sSL --retry "$MAX_RETRIES" "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt" | \
    tr -d '\r' | \
    grep -vE '^[[:space:]]*[!#@]' | \
    sed 's/\$.*//g' | \
    sed -E 's/^\|+//g' | \
    sed -E 's/\|+$//g' | \
    sed 's/\^$//g' | \
    sed 's/\^//g' | \
    grep -vE '[/:]' | \
    grep -v '\*' | \
    grep '\.' | \
    sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | \
    grep -v '^$' | \
    grep -vE '^[.-]' | \
    grep -vE '[.-]$' | \
    grep -vE '\.\.' | \
    grep -vE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | \
    sort -u | head -n 100000 > adguard_domains.txt || silent_error "Failed to download the domains list"

echo "Clean domains remaining: $(wc -l < adguard_domains.txt)"

[[ -s adguard_domains.txt ]] || error "The domains list is empty after processing"

total_lines=$(wc -l < adguard_domains.txt)
total_lists=$((total_lines / MAX_LIST_SIZE))
[[ $((total_lines % MAX_LIST_SIZE)) -ne 0 ]] && total_lists=$((total_lists + 1))

echo "Fetching current lists from Cloudflare..."
current_lists=$(curl -sSL -X GET "https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_ID}/gateway/lists" \
    -H "Authorization: Bearer ${API_TOKEN}" \
    -H "Content-Type: application/json")
echo "LISTS RESPONSE: $current_lists"

if ! echo "${current_lists}" | jq -e '.success' > /dev/null 2>&1; then
    error "Failed to get current lists from Cloudflare"
fi

echo "Fetching current policies from Cloudflare..."
current_policies=$(curl -sSL -X GET "https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_ID}/gateway/rules" \
    -H "Authorization: Bearer ${API_TOKEN}" \
    -H "Content-Type: application/json")
echo "POLICIES RESPONSE: $current_policies"

if ! echo "${current_policies}" | jq -e '.success' > /dev/null 2>&1; then
    error "Failed to get current policies from Cloudflare"
fi

current_lists_count=$(echo "${current_lists}" | jq -r --arg PREFIX "${PREFIX}" 'if (.result | length > 0) then .result | map(select(.name | contains($PREFIX))) | length else 0 end')
current_lists_count_without_prefix=$(echo "${current_lists}" | jq -r --arg PREFIX "${PREFIX}" 'if (.result | length > 0) then .result | map(select(.name | contains($PREFIX) | not)) | length else 0 end')

split -l ${MAX_LIST_SIZE} adguard_domains.txt adguard_domains.txt. || error "Failed to split the domains list"

chunked_lists=()
for file in adguard_domains.txt.*; do
    chunked_lists+=("${file}")
done

used_list_ids=()
excess_list_ids=()
list_counter=1

if [[ ${current_lists_count} -gt 0 ]]; then
    for list_id in $(echo "${current_lists}" | jq -r --arg PREFIX "${PREFIX}" '.result | map(select(.name | contains($PREFIX))) | .[].id'); do
        if [[ ${#chunked_lists[@]} -eq 0 ]]; then
            echo "Marking list ${list_id} for deletion..."
            excess_list_ids+=("${list_id}")
            continue
        fi

        echo "Updating list ${list_id}..."
        list_name=$(echo "${current_lists}" | jq -r --arg id "${list_id}" '.result[] | select(.id == $id) | .name')

        jq -R -s --arg name "${list_name}" '
            split("\n") | 
            map(sub("\r$"; "") | sub("^[[:space:]]+"; "") | sub("[[:space:]]+$"; "")) |
            map(select(length > 0) | { "value": . }) as $items |
            { "name": $name, "type": "DOMAIN", "items": $items }
        ' < "${chunked_lists[0]}" > payload.json

        response=$(curl -sSL -X PUT "https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_ID}/gateway/lists/${list_id}" \
            -H "Authorization: Bearer ${API_TOKEN}" \
            -H "Content-Type: application/json" \
            --data @payload.json)

        if ! echo "$response" | jq -e '.success' > /dev/null 2>&1; then
            echo "Update Error Response: $response"
            error "Failed to update list ${list_id}"
        fi

        used_list_ids+=("${list_id}")
        rm -f "${chunked_lists[0]}" payload.json
        chunked_lists=("${chunked_lists[@]:1}")
        list_counter=$((list_counter + 1))
    done
fi

for file in "${chunked_lists[@]}"; do
    formatted_counter=$(printf "%03d" "$list_counter")
    echo "Creating domain list ${formatted_counter}..."

    jq -R -s --arg PREFIX "${PREFIX} - ${formatted_counter}" '
        split("\n") | 
        map(sub("\r$"; "") | sub("^[[:space:]]+"; "") | sub("[[:space:]]+$"; "")) |
        map(select(length > 0) | { "value": . }) as $items |
        { "name": $PREFIX, "type": "DOMAIN", "items": $items }
    ' < "${file}" > payload.json

    response=$(curl -sSL -X POST "https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_ID}/gateway/lists" \
        -H "Authorization: Bearer ${API_TOKEN}" \
        -H "Content-Type: application/json" \
        --data @payload.json)

    if ! echo "$response" | jq -e '.success' > /dev/null 2>&1; then
        echo "Create Error Response: $response"
        error "Failed to create list ${formatted_counter}"
    fi

    used_list_ids+=("$(echo "$response" | jq -r '.result.id')")
    rm -f "${file}" payload.json
    list_counter=$((list_counter + 1))
done

policy_id=$(echo "${current_policies}" | jq -r --arg PREFIX "${PREFIX}" '.result | map(select(.name == $PREFIX)) | .[0].id')

conditions=()
if [[ ${#used_list_ids[@]} -eq 1 ]]; then
    conditions='
        "any": {
            "in": {
                "lhs": { "splat": "dns.domains" },
                "rhs": "$'"${used_list_ids[0]}"'"
            }
        }'
else
    for list_id in "${used_list_ids[@]}"; do
        conditions+=('{
            "any": {
                "in": {
                    "lhs": { "splat": "dns.domains" },
                    "rhs": "$'"$list_id"'"
                }
            }
        }')
    done
    conditions=$(IFS=','; echo "${conditions[*]}")
    conditions='"or": ['"$conditions"']'
fi

json_data='{
    "name": "'${PREFIX}'",
    "conditions": [
        {
            "type": "traffic",
            "expression": { '"$conditions"' }
        }
    ],
    "action": "block",
    "enabled": true,
    "description": "",
    "rule_settings": {
        "block_page_enabled": false,
        "block_reason": "",
        "biso_admin_controls": {
            "dcp": false, "dcr": false, "dd": false, "dk": false, "dp": false, "du": false
        },
        "add_headers": {},
        "ip_categories": false,
        "override_host": "",
        "override_ips": null,
        "l4override": null,
        "check_session": null
    },
    "filters": ["dns"]
}'

if [[ -z "${policy_id}" || "${policy_id}" == "null" ]]; then
    echo "Creating policy..."
    policy_res=$(curl -sSL -X POST "https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_ID}/gateway/rules" \
        -H "Authorization: Bearer ${API_TOKEN}" \
        -H "Content-Type: application/json" \
        --data "$json_data")
else
    echo "Updating policy ${policy_id}..."
    policy_res=$(curl -sSL -X PUT "https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_ID}/gateway/rules/${policy_id}" \
        -H "Authorization: Bearer ${API_TOKEN}" \
        -H "Content-Type: application/json" \
        --data "$json_data")
fi

if ! echo "$policy_res" | jq -e '.success' > /dev/null 2>&1; then
    echo "Policy Error Response: $policy_res"
    error "Failed to create/update policy"
fi

for list_id in "${excess_list_ids[@]}"; do
    echo "Deleting list ${list_id}..."
    curl -sSL -X DELETE "https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_ID}/gateway/lists/${list_id}" \
        -H "Authorization: Bearer ${API_TOKEN}" \
        -H "Content-Type: application/json" > /dev/null
done

git config --global user.email "${GITHUB_ACTOR_ID}+${GITHUB_ACTOR}@users.noreply.github.com"
git config --global user.name "$(gh api /users/${GITHUB_ACTOR} | jq .name -r)"
git add adguard_domains.txt
git commit -m "Update domains list" --author=. || echo "No changes to commit"
git push origin main || echo "Nothing to push"
