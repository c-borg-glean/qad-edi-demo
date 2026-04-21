#!/bin/bash
# edi_cert_monitor_cron.sh — Daily AS2 certificate expiry monitoring
# Resolves QAD-3201: automated cert expiry alerting
#
# Crontab entry (run daily at 06:00 AM EST):
#   0 6 * * * /app/edi/cron/edi_cert_monitor_cron.sh >> /var/log/edi/cert_monitor.log 2>&1

set -euo pipefail

DLC="${DLC:-/usr/dlc}"
PROPATH="${PROPATH:-/app/edi/code}"
DB_CONNECT="${DB_CONNECT:--db qaddb -H localhost -S 9000}"
LOG_DIR="${LOG_DIR:-/var/log/edi}"

LOG_FILE="${LOG_DIR}/cert_monitor_$(date +%Y%m%d_%H%M%S).log"

echo "=== EDI Certificate Monitor — $(date) ===" | tee -a "$LOG_FILE"

"${DLC}/bin/_progres" -b \
    -p edi_cert_monitor.p \
    ${DB_CONNECT} \
    -T /tmp \
    >> "$LOG_FILE" 2>&1

EXIT_CODE=$?

if [ $EXIT_CODE -ne 0 ]; then
    echo "ERROR: Certificate monitor exited with code ${EXIT_CODE}" | tee -a "$LOG_FILE"
fi

echo "=== Completed — $(date) ===" | tee -a "$LOG_FILE"
exit $EXIT_CODE
