#!/bin/bash
# ============================================================================
# EDI Certificate Expiry Monitor — Cron Wrapper
# Closes QAD-3201; addresses SE-5095/SE-5097 post-mortem action items #1, #2
#
# Schedule:
#   Daily cert expiry check: 06:00 AM EST
#   Weekly health report:    Monday 07:00 AM EST
#
# Crontab entries (add via: crontab -e):
#   # Daily EDI cert expiry monitoring (QAD-3201)
#   0 6 * * * /path/to/cron/edi_cert_monitor_cron.sh check-certs >> /var/log/edi/cert_monitor.log 2>&1
#
#   # Weekly EDI health report (Mondays at 7 AM EST)
#   0 7 * * 1 /path/to/cron/edi_cert_monitor_cron.sh health-report >> /var/log/edi/health_report.log 2>&1
#
# ASSUMPTION: Adjust DLC, PROPATH, and database connection parameters
# to match your environment. These are placeholders.
# ============================================================================

set -euo pipefail

# --- Environment configuration ---
# ASSUMPTION: Set these to match your Progress OpenEdge installation
export DLC="${DLC:-/usr/dlc}"
export PROPATH="${PROPATH:-/app/edi/code}"
DB_CONNECT="${DB_CONNECT:--db qaddb -H localhost -S 9000}"
LOG_DIR="${LOG_DIR:-/var/log/edi}"

mkdir -p "${LOG_DIR}"

TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')

case "${1:-check-certs}" in
    check-certs)
        echo "[$TIMESTAMP] Starting daily certificate expiry check..."
        "${DLC}/bin/_progres" -b -p edi_cert_monitor.p ${DB_CONNECT} \
            >> "${LOG_DIR}/cert_monitor.log" 2>&1
        echo "[$TIMESTAMP] Certificate expiry check complete."
        ;;
    health-report)
        echo "[$TIMESTAMP] Starting weekly health report..."
        "${DLC}/bin/_progres" -b -p edi_weekly_health_report.p ${DB_CONNECT} \
            >> "${LOG_DIR}/health_report.log" 2>&1
        echo "[$TIMESTAMP] Weekly health report complete."
        ;;
    *)
        echo "Usage: $0 {check-certs|health-report}"
        exit 1
        ;;
esac
