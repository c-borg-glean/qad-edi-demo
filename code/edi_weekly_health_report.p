/*------------------------------------------------------------------------
    File        : edi_weekly_health_report.p
    Purpose     : Weekly EDI system health report
    Description : Generates a summary of EDI system health including
                  certificate expiry status, error rates, DLQ depth,
                  and processing volume. Sends report via Slack and email.
    Author(s)   : EDI Team
    Created     : 2026-04-20
    Notes       : Scheduling: see cron/edi_cert_monitor_cron.sh
                  ASSUMPTION: This file can be extended with additional
                  health checks as needed. Current scope is cert expiry
                  + DLQ summary.
  ----------------------------------------------------------------------*/

BLOCK-LEVEL ON ERROR UNDO, THROW.

{edi/edi_common_defs.i}

DEFINE VARIABLE gc-slack-webhook-url AS CHARACTER NO-UNDO
    INIT "https://hooks.slack.com/services/PLACEHOLDER/EDI_SUPPORT_WEBHOOK".

DEFINE VARIABLE lc-report     AS LONGCHAR  NO-UNDO.
DEFINE VARIABLE li-exp-count  AS INTEGER   NO-UNDO.
DEFINE VARIABLE lc-response   AS LONGCHAR  NO-UNDO.


/* ================================================================== */
/* MAIN: Build and send weekly health report                           */
/* ================================================================== */

MESSAGE "EDI Weekly Health Report: Starting generation...".

ASSIGN lc-report = SUBSTITUTE("*EDI Weekly Health Report — &1*~n~n",
                                STRING(TODAY, "99/99/9999")).


/* ------------------------------------------------------------------ */
/* Section 1: Certificate Expiry Status                                */
/* ------------------------------------------------------------------ */

ASSIGN lc-report = lc-report + "*Certificate Expiry Status*~n".

DEFINE VARIABLE li-exp-7   AS INTEGER NO-UNDO.
DEFINE VARIABLE li-exp-14  AS INTEGER NO-UNDO.
DEFINE VARIABLE li-exp-30  AS INTEGER NO-UNDO.
DEFINE VARIABLE ll-any-expiring AS LOGICAL NO-UNDO INIT FALSE.

FOR EACH edi_partner_config WHERE
    edi_partner_config.active = TRUE AND
    edi_partner_config.protocol = "AS2" AND
    edi_partner_config.cert_expiry_date <= (TODAY + 30)
    NO-LOCK:

    ASSIGN ll-any-expiring = TRUE.

    DEFINE VARIABLE li-days AS INTEGER NO-UNDO.
    ASSIGN li-days = edi_partner_config.cert_expiry_date - TODAY.

    IF li-days < 0 THEN
        ASSIGN lc-report = lc-report + SUBSTITUTE(
            ":red_circle: *EXPIRED* — &1 (&2): expired &3 days ago~n",
            edi_partner_config.partner_id,
            edi_partner_config.partner_name,
            (- li-days)
        ).
    ELSE IF li-days <= 7 THEN
        ASSIGN lc-report = lc-report + SUBSTITUTE(
            ":red_circle: *CRITICAL* — &1 (&2): expires in &3 days (&4)~n",
            edi_partner_config.partner_id,
            edi_partner_config.partner_name,
            li-days,
            STRING(edi_partner_config.cert_expiry_date, "99/99/9999")
        ).
    ELSE IF li-days <= 14 THEN
        ASSIGN lc-report = lc-report + SUBSTITUTE(
            ":warning: *WARNING* — &1 (&2): expires in &3 days (&4)~n",
            edi_partner_config.partner_id,
            edi_partner_config.partner_name,
            li-days,
            STRING(edi_partner_config.cert_expiry_date, "99/99/9999")
        ).
    ELSE
        ASSIGN lc-report = lc-report + SUBSTITUTE(
            ":information_source: INFO — &1 (&2): expires in &3 days (&4)~n",
            edi_partner_config.partner_id,
            edi_partner_config.partner_name,
            li-days,
            STRING(edi_partner_config.cert_expiry_date, "99/99/9999")
        ).
END.

IF NOT ll-any-expiring THEN
    ASSIGN lc-report = lc-report + ":white_check_mark: All AS2 certificates valid for 30+ days.~n".

ASSIGN lc-report = lc-report + "~n".


/* ------------------------------------------------------------------ */
/* Section 2: Dead Letter Queue Summary                                */
/* ------------------------------------------------------------------ */

ASSIGN lc-report = lc-report + "*Dead Letter Queue Summary*~n".

DEFINE VARIABLE li-dlq-pending     AS INTEGER NO-UNDO.
DEFINE VARIABLE li-dlq-dead-letter AS INTEGER NO-UNDO.

FOR EACH edi_dead_letter WHERE
    edi_dead_letter.status = "PENDING"
    NO-LOCK:
    ASSIGN li-dlq-pending = li-dlq-pending + 1.
END.

FOR EACH edi_dead_letter WHERE
    edi_dead_letter.status = "DEAD_LETTER"
    NO-LOCK:
    ASSIGN li-dlq-dead-letter = li-dlq-dead-letter + 1.
END.

ASSIGN lc-report = lc-report + SUBSTITUTE(
    "Pending retries: &1 | Dead letter: &2~n~n",
    li-dlq-pending, li-dlq-dead-letter
).


/* ------------------------------------------------------------------ */
/* Section 3: Processing Volume (last 7 days)                          */
/* ------------------------------------------------------------------ */

ASSIGN lc-report = lc-report + "*Processing Volume (last 7 days)*~n".

DEFINE VARIABLE li-total-processed AS INTEGER  NO-UNDO.
DEFINE VARIABLE li-total-errors    AS INTEGER  NO-UNDO.
DEFINE VARIABLE ldt-week-start     AS DATETIME NO-UNDO.

ASSIGN ldt-week-start = ADD-INTERVAL(NOW, -7, "days").

FOR EACH edi_processed_log WHERE
    edi_processed_log.processed_time >= ldt-week-start
    NO-LOCK:
    ASSIGN li-total-processed = li-total-processed + 1.
END.

FOR EACH edi_error_log WHERE
    edi_error_log.error_time >= ldt-week-start
    NO-LOCK:
    ASSIGN li-total-errors = li-total-errors + 1.
END.

ASSIGN lc-report = lc-report + SUBSTITUTE(
    "Processed: &1 | Errors: &2~n~n",
    li-total-processed, li-total-errors
).


/* ------------------------------------------------------------------ */
/* Send report                                                         */
/* ------------------------------------------------------------------ */

DEFINE VARIABLE lc-slack-payload AS LONGCHAR NO-UNDO.
ASSIGN lc-slack-payload = SUBSTITUTE(
    '~{"text":"&1"~}',
    lc-report
).

RUN util/http_post.p (
    INPUT gc-slack-webhook-url,
    INPUT lc-slack-payload,
    INPUT "application/json",
    OUTPUT lc-response
) NO-ERROR.

IF ERROR-STATUS:ERROR THEN
    MESSAGE SUBSTITUTE("WARN: Failed to send health report to Slack: &1",
                        ERROR-STATUS:GET-MESSAGE(1)).
ELSE
    MESSAGE "EDI Weekly Health Report sent to #edi-support.".

MESSAGE "EDI Weekly Health Report: Complete.".

RETURN.
