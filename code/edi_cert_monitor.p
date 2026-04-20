/*------------------------------------------------------------------------
    File        : edi_cert_monitor.p
    Purpose     : Scheduled AS2 certificate expiry monitoring and alerting
    Description : Runs daily via cron. Checks all active AS2 partner
                  certificates and fires alerts at 30, 14, and 7 days
                  before expiry. Sends notifications via Slack webhook
                  and PagerDuty (for critical/expired certs).
    Author(s)   : EDI Team
    Created     : 2026-04-20
    Notes       : Closes QAD-3201, addresses SE-5095/SE-5097 post-mortem
                  action items #1 and #2.
                  Scheduling: see cron/edi_cert_monitor_cron.sh
  ----------------------------------------------------------------------*/

BLOCK-LEVEL ON ERROR UNDO, THROW.

{edi/edi_common_defs.i}

/* ================================================================== */
/* Configuration                                                       */
/* ASSUMPTION: Slack webhook URL should be set via environment variable */
/* or config table. Using a constant here as a stub — reviewers should  */
/* confirm the correct webhook URL for #edi-support channel.            */
/* ================================================================== */

DEFINE VARIABLE gc-slack-webhook-url AS CHARACTER NO-UNDO
    INIT "https://hooks.slack.com/services/PLACEHOLDER/EDI_SUPPORT_WEBHOOK".
DEFINE VARIABLE gc-alert-email       AS CHARACTER NO-UNDO
    INIT "edi-team@company.com".


/* ================================================================== */
/* MAIN: Run expiry check and send alerts                              */
/* ================================================================== */

DEFINE VARIABLE li-expiring-count AS INTEGER NO-UNDO.

MESSAGE SUBSTITUTE("EDI Cert Monitor: Starting daily certificate expiry check at &1",
                    STRING(NOW)).

/* Invoke the expiry alert procedure from edi_partner_config.p */
/* This checks all active AS2 partners and fires alerts at 30/14/7 day thresholds */
RUN edi_partner_config.p PERSISTENT SET {&SELF}. /* ASSUMPTION: adjust if partner config is loaded differently */
RUN check-cert-expiry-alerts IN THIS-PROCEDURE (
    INPUT "send-alert"
).

/* Also run the list for logging purposes */
RUN list-expiring-certs IN THIS-PROCEDURE (
    INPUT 30,
    OUTPUT li-expiring-count
).

IF li-expiring-count = 0 THEN
    MESSAGE "EDI Cert Monitor: All AS2 certificates are valid for 30+ days.".
ELSE
    MESSAGE SUBSTITUTE("EDI Cert Monitor: &1 certificate(s) expiring within 30 days.", li-expiring-count).

MESSAGE SUBSTITUTE("EDI Cert Monitor: Completed at &1", STRING(NOW)).

RETURN.


/* ================================================================== */
/* PROCEDURE: Send alert via Slack webhook and log                     */
/* This is passed as a callback to check-cert-expiry-alerts            */
/* ================================================================== */

PROCEDURE send-alert:
    DEFINE INPUT PARAMETER ipc-severity  AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipc-summary   AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipc-dedup-key AS CHARACTER NO-UNDO.

    DEFINE VARIABLE lc-slack-payload AS LONGCHAR  NO-UNDO.
    DEFINE VARIABLE lc-response      AS LONGCHAR  NO-UNDO.
    DEFINE VARIABLE lc-icon          AS CHARACTER NO-UNDO.

    /* Choose icon by severity */
    CASE ipc-severity:
        WHEN "critical" THEN ASSIGN lc-icon = ":red_circle:".
        WHEN "warning"  THEN ASSIGN lc-icon = ":warning:".
        OTHERWISE             ASSIGN lc-icon = ":information_source:".
    END CASE.

    /* Send Slack notification to #edi-support */
    ASSIGN lc-slack-payload = SUBSTITUTE(
        '~{"text":"&1 *EDI Cert Expiry [&2]*: &3"~}',
        lc-icon,
        CAPS(ipc-severity),
        ipc-summary
    ).

    RUN util/http_post.p (
        INPUT gc-slack-webhook-url,
        INPUT lc-slack-payload,
        INPUT "application/json",
        OUTPUT lc-response
    ) NO-ERROR.

    IF ERROR-STATUS:ERROR THEN
        MESSAGE SUBSTITUTE("WARN: Failed to send Slack alert: &1", ERROR-STATUS:GET-MESSAGE(1)).

    /* For critical alerts (7 days or expired), also fire PagerDuty */
    IF ipc-severity = "critical" THEN
        RUN fire-pagerduty-cert-alert(
            INPUT ipc-severity,
            INPUT ipc-summary,
            INPUT ipc-dedup-key
        ).

END PROCEDURE.


/* ================================================================== */
/* PROCEDURE: Fire PagerDuty alert for critical cert issues            */
/* ================================================================== */

PROCEDURE fire-pagerduty-cert-alert:
    DEFINE INPUT PARAMETER ipc-severity  AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipc-summary   AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipc-dedup-key AS CHARACTER NO-UNDO.

    DEFINE VARIABLE lc-payload  AS LONGCHAR  NO-UNDO.
    DEFINE VARIABLE lc-response AS LONGCHAR  NO-UNDO.

    ASSIGN lc-payload = SUBSTITUTE(
        '~{"routing_key":"edi-oncall-routing-key-prod","event_action":"trigger","dedup_key":"&1","payload":~{"summary":"&2","severity":"&3","source":"edi-cert-monitor"~}~}',
        ipc-dedup-key,
        ipc-summary,
        ipc-severity
    ).

    RUN util/http_post.p (
        INPUT "https://events.pagerduty.com/v2/enqueue",
        INPUT lc-payload,
        INPUT "application/json",
        OUTPUT lc-response
    ) NO-ERROR.

    IF ERROR-STATUS:ERROR THEN
        MESSAGE SUBSTITUTE("WARN: Failed to send PagerDuty alert: &1", ERROR-STATUS:GET-MESSAGE(1)).

END PROCEDURE.
