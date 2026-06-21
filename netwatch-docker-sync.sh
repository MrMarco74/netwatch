#!/bin/bash
# Syncs Docker Container IPs and Names to Netwatch
set -e

HOST=$(hostname)
NETWATCH_API="http://192.168.10.50:8080/api/devices"

# Loop over all running containers and extract their IPs and names
docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}| {{.Name}}' $(docker ps -q) | while IFS='|' read -r ips name; do
  # Remove leading slash and whitespace from name
  name=$(echo "$name" | tr -d ' /')
  
  for ip in $ips; do
    if [ -n "$ip" ]; then
      # Post to Netwatch API
      curl -s -X POST -H "Content-Type: application/json" \
           -d "{\"os_name\": \"Docker Container\", \"device_type\": \"$HOST / $name\"}" \
           "$NETWATCH_API/$ip/metadata" > /dev/null
    fi
  done
done
