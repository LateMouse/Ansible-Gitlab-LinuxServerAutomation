#!/bin/bash

KNOWN_HOSTS="${HOME}/.ssh/known_hosts"

echo "[+] Creating the ~/.ssh directory and the known_hosts file"
mkdir -p "${HOME}/.ssh"
touch "${KNOWN_HOSTS}"

TEMP_HOSTS=$(mktemp)
echo "[+] Temporary hosts file: $TEMP_HOSTS"

extract_hosts() {
    local input="$1"
    echo "$input" | grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' | sort -u >> "$TEMP_HOSTS"
    echo "$input" | grep -oE '\b[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}\b' >> "$TEMP_HOSTS"
}

if [[ $# -eq 1 ]]; then
    INPUT_FILE="$1"
    if [[ ! -f "$INPUT_FILE" ]]; then
        echo "[!] Error: file '$INPUT_FILE' does not exist." >&2
        exit 1
    fi
    echo "[+] Reading data from file: $INPUT_FILE"
    CONTENT=$(cat "$INPUT_FILE")
elif [[ ! -t 0 ]]; then
    echo "[+] Reading data from stdin (pipe)"
    CONTENT=$(cat)
else
    echo "[!] Usage: $0 <file> or pass data through a pipe (for example: echo '...' | $0)" >&2
    exit 1
fi

extract_hosts "$CONTENT"
sort -u "$TEMP_HOSTS" | grep -v '^$' > "${TEMP_HOSTS}.clean"
mv "${TEMP_HOSTS}.clean" "$TEMP_HOSTS"

if [[ ! -s "$TEMP_HOSTS" ]]; then
    echo "[=] No IP addresses or FQDNs found."
    rm -f "$TEMP_HOSTS"
    exit 0
fi

#echo "[=] The following hosts were found:"
#cat "$TEMP_HOSTS"
#echo

while IFS= read -r host; do
    echo "[*] Scanning SSH key for host: $host"
    ssh-keyscan -H "$host" >> "${KNOWN_HOSTS}" 2>/dev/null
    if [[ $? -eq 0 ]]; then
        echo "    - Successfully added key(s) for $host"
    else
        echo "    - Failed to retrieve key for $host (SSH may not be responding)"
    fi
done < "$TEMP_HOSTS"

rm -f "$TEMP_HOSTS"
