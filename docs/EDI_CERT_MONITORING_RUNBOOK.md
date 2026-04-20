# EDI Certificate Expiry Monitoring — Runbook

**References:** QAD-3201, SE-5095, SE-5097

## Overview

Automated monitoring for AS2 partner certificate expiry was added to prevent recurrence of EDI-001 (AS2 handshake failure) incidents caused by expired partner certificates. Previously, expired certificates were only discovered when transactions started failing (see SE-5095 Meridian Auto Parts, SE-5097 Hartwell Manufacturing).

### What It Does

- **Daily cert expiry check** (`edi_cert_monitor.p`): Runs every day at 06:00 AM EST via cron. Checks all active AS2 partner certificates and sends alerts:
  - **30 days before expiry**: INFO-level Slack notification to `#edi-support`
  - **14 days before expiry**: WARNING-level Slack notification
  - **7 days before expiry**: CRITICAL-level Slack notification + PagerDuty alert
  - **Already expired**: CRITICAL-level Slack + PagerDuty
- **Inline warning during processing** (`edi_inbound_processor.p`): When a message is processed for a partner whose cert expires within 30 days, a WARN-level message is logged. This provides real-time visibility even if the daily cron fails.
- **Weekly health report** (`edi_weekly_health_report.p`): Runs Mondays at 07:00 AM EST. Includes a certificate expiry section alongside DLQ depth and processing volume.

### Where Alerts Go

| Severity | Slack (`#edi-support`) | PagerDuty |
|----------|----------------------|-----------|
| INFO (30 days) | Yes | No |
| WARNING (14 days) | Yes | No |
| CRITICAL (7 days) | Yes | Yes |
| EXPIRED | Yes | Yes |

## Cron Configuration

The cron wrapper script is at `cron/edi_cert_monitor_cron.sh`. Add these entries to the application server's crontab:

```crontab
# Daily EDI cert expiry monitoring (QAD-3201)
0 6 * * * /path/to/cron/edi_cert_monitor_cron.sh check-certs >> /var/log/edi/cert_monitor.log 2>&1

# Weekly EDI health report (Mondays at 7 AM EST)
0 7 * * 1 /path/to/cron/edi_cert_monitor_cron.sh health-report >> /var/log/edi/health_report.log 2>&1
```

**Environment variables** (set in cron or in the script):
- `DLC` — Path to Progress OpenEdge installation (default: `/usr/dlc`)
- `PROPATH` — Path to application code (default: `/app/edi/code`)
- `DB_CONNECT` — Database connection parameters (default: `-db qaddb -H localhost -S 9000`)
- `LOG_DIR` — Log output directory (default: `/var/log/edi`)

## Certificate Rotation Procedure

When a partner rotates their AS2 certificate:

1. Obtain the new certificate (PEM format), expiry date, and serial number from the partner.
2. Update the certificate in the database by running `update-partner-certificate` in `edi_partner_config.p`:
   ```
   RUN update-partner-certificate(
       INPUT "PARTNER-ID",
       INPUT lc-new-cert-pem,
       INPUT ld-new-expiry-date,
       INPUT "new-serial-number",
       INPUT "your-username"
   ).
   ```
   Note: The EDI Admin Console was deprecated in Q3 2024. Certificate updates now require direct database changes or running the above procedure.
3. **Restart the EDI Gateway** — the gateway caches certificates at startup. Contact `#platform-ops` for a gateway restart. (Hot-reload is a future enhancement — tracked separately.)
4. If there are failed messages in the dead letter queue, reprocess them:
   ```
   RUN drain-dead-letter-queue(INPUT "PARTNER-ID", INPUT 50).
   ```

## Manual Connectivity Test

The `edi_connectivity_test.p` utility was deprecated in Q2 2024. To manually test AS2 connectivity with a partner:

```bash
# Test AS2 endpoint reachability
curl -v --connect-timeout 10 https://<partner-as2-url>/as2

# Test with client certificate (if mutual TLS)
curl -v --cert /path/to/our-cert.pem --key /path/to/our-key.pem \
     --connect-timeout 10 https://<partner-as2-url>/as2

# Check partner certificate expiry via OpenSSL
echo | openssl s_client -connect <partner-host>:443 -servername <partner-host> 2>/dev/null | \
    openssl x509 -noout -dates
```

## Known Limitations / Future Work

- **Gateway restart required for cert rotation**: The EDI Gateway caches certificates at startup. Until hot-reload is implemented, a gateway restart is required after updating a partner certificate. (Tracked as a separate action item — #4 from SE-5095 post-mortem.)
- **No Admin Console**: The EDI Admin Console was deprecated Q3 2024. A replacement UI for certificate management is tracked separately (action item #5).
- **Certificate revocation checking**: Not implemented. Only expiry date is validated. (Noted in QAD-3201.)

## Troubleshooting

**Alerts not firing?**
- Check cron is running: `crontab -l | grep edi_cert_monitor`
- Check logs: `tail -f /var/log/edi/cert_monitor.log`
- Verify Slack webhook URL is configured in `edi_cert_monitor.p` (currently a placeholder)
- Run manually: `cron/edi_cert_monitor_cron.sh check-certs`

**False positives / dedup?**
- PagerDuty alerts use dedup keys of the form `edi-cert-expiry-<partner_id>`, so duplicate alerts for the same partner are suppressed.

**Adding a new partner?**
- Ensure the partner record in `edi_partner_config` has `active = TRUE`, `protocol = "AS2"`, and a valid `cert_expiry_date`. The monitoring will automatically pick it up.
