/*------------------------------------------------------------------------
    File        : edi_cert_monitor.p
    Purpose     : Automated AS2 certificate expiration monitoring
    Description : Scans edi_partner_config for active AS2 partners and
                  emits tiered alerts when certificates approach expiry.
                  Resolves QAD-3201 (automated cert expiry monitoring).
    Author(s)   : QAD EDI Team
    Created     : 2026-04-21
    Notes       : Run daily via cron (see cron/edi_cert_monitor_cron.sh).
                  Alert thresholds: 30d (info), 14d (warning), 7d (critical).
  ----------------------------------------------------------------------*/

BLOCK-LEVEL ON ERROR UNDO, THROW.

{edi/edi_common_defs.i}

DEFINE VARIABLE gc-slack-webhook-url AS CHARACTER NO-UNDO
    INIT "https://hooks.slack.com/services/PLACEHOLDER/EDI_SUPPORT_WEBHOOK".
DEFINE VARIABLE gc-pagerduty-endpoint AS CHARACTER NO-UNDO
    INIT "https://events.pagerduty.com/v2/enqueue".
DEFINE VARIABLE gc-pagerduty-routing-key AS CHARACTER NO-UNDO
    INIT "edi-oncall-routing-key-prod".

DEFINE VARIABLE gi-threshold-info     AS INTEGER NO-UNDO INIT 30.
DEFINE VARIABLE gi-threshold-warning  AS INTEGER NO-UNDO INIT 14.
DEFINE VARIABLE gi-threshold-critical AS INTEGER NO-UNDO INIT 7.

DEFINE TEMP-TABLE tt-cert-alert NO-UNDO
    FIELD partner_id     AS CHARACTER FORMAT "X(30)"
    FIELD partner_name   AS CHARACTER FORMAT "X(100)"
    FIELD cert_expiry    AS DATE
    FIELD days_remaining AS INTEGER
    FIELD severity       AS CHARACTER FORMAT "X(10)".  /* info, warning, critical */


/* ================================================================== */
/* MAIN: Run certificate expiry scan                                   */
/* ================================================================== */

RUN scan-expiring-certs.
RUN send-alerts.

MESSAGE SUBSTITUTE("EDI cert monitor completed at &1", STRING(NOW)).

RETURN.


/* ================================================================== */
/* PROCEDURE: Scan for expiring certificates                           */
/* ================================================================== */

PROCEDURE scan-expiring-certs:
    DEFINE VARIABLE li-days-left AS INTEGER NO-UNDO.

    FOR EACH edi_partner_config WHERE
        edi_partner_config.active = TRUE AND
        edi_partner_config.protocol = "AS2"
        NO-LOCK:

        ASSIGN li-days-left = edi_partner_config.cert_expiry_date - TODAY.

        IF li-days-left <= gi-threshold-info THEN DO:
            CREATE tt-cert-alert.
            ASSIGN
                tt-cert-alert.partner_id     = edi_partner_config.partner_id
                tt-cert-alert.partner_name   = edi_partner_config.partner_name
                tt-cert-alert.cert_expiry    = edi_partner_config.cert_expiry_date
                tt-cert-alert.days_remaining = li-days-left.

            IF li-days-left <= 0 THEN
                ASSIGN tt-cert-alert.severity = "critical".
            ELSE IF li-days-left <= gi-threshold-critical THEN
                ASSIGN tt-cert-alert.severity = "critical".
            ELSE IF li-days-left <= gi-threshold-warning THEN
                ASSIGN tt-cert-alert.severity = "warning".
            ELSE
                ASSIGN tt-cert-alert.severity = "info".
        END.
    END.

END PROCEDURE.


/* ================================================================== */
/* PROCEDURE: Send alerts for expiring certificates                    */
/* ================================================================== */

PROCEDURE send-alerts:
    DEFINE VARIABLE ll-has-alerts    AS LOGICAL   NO-UNDO.
    DEFINE VARIABLE ll-has-critical  AS LOGICAL   NO-UNDO.
    DEFINE VARIABLE lc-slack-message AS LONGCHAR  NO-UNDO.
    DEFINE VARIABLE lc-alert-detail  AS CHARACTER NO-UNDO.

    ASSIGN
        ll-has-alerts   = FALSE
        ll-has-critical = FALSE
        lc-slack-message = "".

    FOR EACH tt-cert-alert BY tt-cert-alert.days_remaining:
        ASSIGN ll-has-alerts = TRUE.

        IF tt-cert-alert.severity = "critical" THEN
            ASSIGN ll-has-critical = TRUE.

        IF tt-cert-alert.days_remaining <= 0 THEN
            ASSIGN lc-alert-detail = SUBSTITUTE(
                ":rotating_light: *EXPIRED* | &1 (&2) | Expired &3 days ago (was &4)",
                tt-cert-alert.partner_id,
                tt-cert-alert.partner_name,
                STRING(ABS(tt-cert-alert.days_remaining)),
                STRING(tt-cert-alert.cert_expiry, "99/99/9999")
            ).
        ELSE
            ASSIGN lc-alert-detail = SUBSTITUTE(
                "&1 | &2 (&3) | Expires in &4 days (&5)",
                (IF tt-cert-alert.severity = "critical" THEN ":red_circle:" ELSE
                 IF tt-cert-alert.severity = "warning"  THEN ":warning:"    ELSE ":large_blue_circle:"),
                tt-cert-alert.partner_id,
                tt-cert-alert.partner_name,
                STRING(tt-cert-alert.days_remaining),
                STRING(tt-cert-alert.cert_expiry, "99/99/9999")
            ).

        ASSIGN lc-slack-message = lc-slack-message
            + (IF lc-slack-message <> "" THEN CHR(10) ELSE "")
            + lc-alert-detail.
    END.

    IF NOT ll-has-alerts THEN DO:
        MESSAGE "No certificate expiry alerts to send.".
        RETURN.
    END.

    /* Send Slack notification for all severity levels */
    ASSIGN lc-slack-message = "*EDI Certificate Expiry Monitor*" + CHR(10) + CHR(10)
        + lc-slack-message + CHR(10) + CHR(10)
        + "_Action: Obtain renewed certificates from partners and update via_ `edi_update_cert.p`".

    RUN send-slack-notification(INPUT lc-slack-message).

    /* Fire PagerDuty only for critical alerts */
    IF ll-has-critical THEN DO:
        DEFINE VARIABLE lc-pd-summary AS CHARACTER NO-UNDO.
        DEFINE VARIABLE li-crit-count AS INTEGER   NO-UNDO.

        FOR EACH tt-cert-alert WHERE tt-cert-alert.severity = "critical":
            ASSIGN li-crit-count = li-crit-count + 1.
        END.

        ASSIGN lc-pd-summary = SUBSTITUTE(
            "EDI: &1 partner certificate(s) expired or expiring within &2 days. Immediate action required.",
            li-crit-count, gi-threshold-critical
        ).

        RUN fire-pagerduty-alert(
            INPUT "critical",
            INPUT lc-pd-summary,
            INPUT "edi-cert-expiry-critical"
        ).
    END.

END PROCEDURE.


/* ================================================================== */
/* PROCEDURE: Send Slack webhook notification                          */
/* ================================================================== */

PROCEDURE send-slack-notification:
    DEFINE INPUT PARAMETER ipc-message AS LONGCHAR NO-UNDO.

    DEFINE VARIABLE lc-payload  AS LONGCHAR NO-UNDO.
    DEFINE VARIABLE lc-response AS LONGCHAR NO-UNDO.

    ASSIGN lc-payload = SUBSTITUTE('~{"text":"&1"~}', ipc-message).

    RUN util/http_post.p (
        INPUT gc-slack-webhook-url,
        INPUT lc-payload,
        INPUT "application/json",
        OUTPUT lc-response
    ).

    MESSAGE "Slack notification sent to #edi-support.".

END PROCEDURE.


/* ================================================================== */
/* PROCEDURE: Fire PagerDuty alert                                     */
/* ================================================================== */

PROCEDURE fire-pagerduty-alert:
    DEFINE INPUT PARAMETER ipc-severity  AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipc-summary   AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipc-dedup-key AS CHARACTER NO-UNDO.

    DEFINE VARIABLE lc-payload  AS LONGCHAR NO-UNDO.
    DEFINE VARIABLE lc-response AS LONGCHAR NO-UNDO.

    ASSIGN lc-payload = SUBSTITUTE(
        '~{"routing_key":"&1","event_action":"trigger","dedup_key":"&2","payload":~{"summary":"&3","severity":"&4","source":"qad-edi-cert-monitor"~}~}',
        gc-pagerduty-routing-key,
        ipc-dedup-key,
        ipc-summary,
        ipc-severity
    ).

    RUN util/http_post.p (
        INPUT gc-pagerduty-endpoint,
        INPUT lc-payload,
        INPUT "application/json",
        OUTPUT lc-response
    ).

    MESSAGE SUBSTITUTE("PagerDuty alert fired: &1 - &2", ipc-severity, ipc-summary).

END PROCEDURE.
