#!/bin/bash

JSON="../reports/remote_login_check.json"
CKL="../reports/remote_login_check.ckl"

read result_status < <(jq -r '.status' "$JSON")
read result_comment < <(jq -r '.comment' "$JSON")
read corrective_action < <(jq -r '.corrective_action' "$JSON")

if [[ "$result_status" == "PASS" ]]; then
    status_ckl="Not a Finding"
else
    status_ckl="Open"
fi

cat <<EOF > "$CKL"
<?xml version="1.0" encoding="UTF-8"?>
<CHECKLIST>
    <ASSET>
        <HOST_NAME>$(hostname)</HOST_NAME>
        <HOST_IP>$(hostname -I | awk '{print $1}')</HOST_IP>
        <ROLE>Server</ROLE>
        <TARGET_KEY>1</TARGET_KEY>
    </ASSET>
    <STIGS>
        <STIG>
            <VULN>
                <VULN_NUM>V-000001</VULN_NUM>
                <RULE_ID>AC-15</RULE_ID>
                <STATUS>$result_status</STATUS>
                <FINDING_DETAILS>$result_comment</FINDING_DETAILS>
                <COMMENTS>$corrective_action</COMMENTS>
            </VULN>
        </STIG>
    </STIGS>
</CHECKLIST>
EOF

echo ".ckl created at $CKL"

ACCESS_TOKEN=$(curl -s -X POST http://192.168.86.1:3327/auth/realms/openrmf/protocol/openid-connect/token \
				-H "Content-Type: application/x-www-form-urlencoded" \
				-d "username=woojin" \
				-d "password=RNjsdnwls12@@" \
				-d "grant_type=password" \
				-d "client_id=openrmf" | jq -r '.access_token')

if [[ -z "$ACCESS_TOKEN" || "$ACCESS_TOKEN" == "null" ]]; then
  	echo "[ERROR] Failed to obtain access token. Upload aborted."
  	exit 1
else
    echo "[DEBUG] ACCESS_TOKEN = $ACCESS_TOKEN"
fi

HTTP_RESPONSE=$(curl -s -o /dev/null -w "%{http_code}" \
    -X POST http://192.168.86.1:3340\
  	-H "Authorization: Bearer $ACCESS_TOKEN" \
  	-F "file=@$CKL")

if [[ "$HTTP_RESPONSE" == "200" || "$HTTP_RESPONSE" == "201" ]]; then
  	echo "[INFO] Upload successful. Checklists updated in 'KISA' system package."
else
  	echo "[ERROR] Upload failed. HTTP status: $HTTP_RESPONSE"
fi