/*------------------------------------------------------------------------
    File        : edi_error_handler.p
    Purpose     : EDI error handling, retry logic, and alerting
    Description : Manages the retry queue for failed EDI messages.
                  Implements exponential backoff with max retry limits.
                  Triggers PagerDuty alerts when thresholds are breached.
    Author(s)   : Ravi Krishnamurthy, Deepak Malhotra
    Created     : 2008-03-20
    Modified    : 2024-11-15 by Ravi Krishnamurthy (post QAD-4892 improvements)
    Notes       : Runs as a scheduled agent every 5 minutes.
                  Dead letter queue messages require manual intervention.
  ----------------------------------------------------------------------*/

BLOCK-LEVEL ON ERROR UNDO, THROW.

{edi/edi_common_defs.i}
{edi/edi_error_codes.i}

/* Configuration */
DEFINE VARIABLE gc-pagerduty-endpoint   AS CHARACTER NO-UNDO
    INIT "https://events.pagerduty.com/v2/enqueue".
DEFINE VARIABLE gc-pagerduty-routing-key AS CHARACTER NO-UNDO
    INIT "edi-oncall-routing-key-prod".
DEFINE VARIABLE gi-dlq-alert-threshold  AS INTEGER   NO-UNDO INIT 10.
DEFINE VARIABLE gd-error-rate-threshold AS DECIMAL   NO-UNDO INIT 5.0.  /* percent */
DEFINE VARIABLE gi-error-rate-window    AS INTEGER   NO-UNDO INIT 15.   /* minutes */
DEFINE VARIABLE hCertMonitor            AS HANDLE    NO-UNDO.


/* ================================================================== */
/* MAIN: Process retry queue                                           */
/* ================================================================== */

PROCEDURE process-retry-queue:
    DEFINE VARIABLE li-processed   AS INTEGER NO-UNDO.
    DEFINE VARIABLE li-succeeded   AS INTEGER NO-UNDO.
    DEFINE VARIABLE li-failed      AS INTEGER NO-UNDO.
    DEFINE VARIABLE li-dead-letter AS INTEGER NO-UNDO.

    FOR EACH edi_dead_letter WHERE
        edi_dead_letter.status = "PENDING" AND
        edi_dead_letter.retry_count < 3  /* max retries hardcoded — should be from partner config */
        EXCLUSIVE-LOCK:

        /* Check if enough time has passed since last retry (exponential backoff) */
        IF edi_dead_letter.last_retry_time <> ? AND
           INTERVAL(NOW, edi_dead_letter.last_retry_time, "seconds") <
           (edi_dead_letter.retry_count * 300) THEN  /* 5min, 10min, 15min */
            NEXT.

        ASSIGN li-processed = li-processed + 1.

        /* Attempt reprocessing */
        DEFINE VARIABLE lc-status    AS CHARACTER NO-UNDO.
        DEFINE VARIABLE lc-err-code  AS CHARACTER NO-UNDO.
        DEFINE VARIABLE lc-err-msg   AS CHARACTER NO-UNDO.

        RUN edi/edi_inbound_processor.p (
            INPUT edi_dead_letter.raw_message,
            INPUT "RETRY",
            INPUT NOW,
            OUTPUT lc-status,
            OUTPUT lc-err-code,
            OUTPUT lc-err-msg
        ).

        IF lc-status = "SUCCESS" THEN DO:
            ASSIGN
                edi_dead_letter.status = "RESOLVED"
                li-succeeded           = li-succeeded + 1.
        END.
        ELSE DO:
            ASSIGN
                edi_dead_letter.retry_count     = edi_dead_letter.retry_count + 1
                edi_dead_letter.last_retry_time = NOW
                edi_dead_letter.last_error      = lc-err-msg
                li-failed                       = li-failed + 1.

            /* Max retries exceeded — move to dead letter permanently */
            IF edi_dead_letter.retry_count >= 3 THEN DO:
                ASSIGN
                    edi_dead_letter.status = "DEAD_LETTER"
                    li-dead-letter         = li-dead-letter + 1.
            END.
        END.
    END.

    /* Log retry run results */
    IF li-processed > 0 THEN
        MESSAGE SUBSTITUTE("EDI Retry: processed=&1 succeeded=&2 failed=&3 dead_letter=&4",
                            li-processed, li-succeeded, li-failed, li-dead-letter).

    /* Check alert thresholds */
    RUN check-alert-thresholds.

END PROCEDURE.


/* ================================================================== */
/* PROCEDURE: Check alert thresholds and fire PagerDuty if needed      */
/* ================================================================== */

PROCEDURE check-alert-thresholds:
    DEFINE VARIABLE li-dlq-depth       AS INTEGER NO-UNDO.
    DEFINE VARIABLE li-total-messages   AS INTEGER NO-UNDO.
    DEFINE VARIABLE li-error-messages   AS INTEGER NO-UNDO.
    DEFINE VARIABLE ld-error-rate      AS DECIMAL NO-UNDO.
    DEFINE VARIABLE ldt-window-start   AS DATETIME NO-UNDO.

    /* Check dead letter queue depth */
    FOR EACH edi_dead_letter WHERE
        edi_dead_letter.status = "DEAD_LETTER"
        NO-LOCK:
        ASSIGN li-dlq-depth = li-dlq-depth + 1.
    END.

    IF li-dlq-depth > gi-dlq-alert-threshold THEN
        RUN fire-pagerduty-alert(
            INPUT "critical",
            INPUT SUBSTITUTE("EDI dead letter queue depth is &1 (threshold: &2)",
                              li-dlq-depth, gi-dlq-alert-threshold),
            INPUT "edi-dlq-depth"
        ).

    /* Check error rate over the window */
    ASSIGN ldt-window-start = ADD-INTERVAL(NOW, (- gi-error-rate-window), "minutes").

    FOR EACH edi_processed_log WHERE
        edi_processed_log.processed_time >= ldt-window-start
        NO-LOCK:
        ASSIGN li-total-messages = li-total-messages + 1.
    END.

    FOR EACH edi_error_log WHERE
        edi_error_log.error_time >= ldt-window-start
        NO-LOCK:
        ASSIGN li-error-messages = li-error-messages + 1.
    END.

    IF li-total-messages > 0 THEN
        ASSIGN ld-error-rate = (li-error-messages / li-total-messages) * 100.

    IF ld-error-rate > gd-error-rate-threshold THEN
        RUN fire-pagerduty-alert(
            INPUT "warning",
            INPUT SUBSTITUTE("EDI error rate is &1% over last &2 minutes (threshold: &3%)",
                              STRING(ld-error-rate, ">>9.9"), gi-error-rate-window, gd-error-rate-threshold),
            INPUT "edi-error-rate"
        ).

    /* Proactive certificate expiry monitoring (QAD-3201) */
    RUN edi/edi_partner_config.p PERSISTENT SET hCertMonitor.
    RUN check-cert-expiry-alerts IN hCertMonitor (
        INPUT 30,
        INPUT gc-pagerduty-endpoint,
        INPUT gc-pagerduty-routing-key
    ).
    DELETE OBJECT hCertMonitor NO-ERROR.

END PROCEDURE.


/* ================================================================== */
/* PROCEDURE: Fire PagerDuty alert                                     */
/* ================================================================== */

PROCEDURE fire-pagerduty-alert:
    DEFINE INPUT PARAMETER ipc-severity AS CHARACTER NO-UNDO.  /* critical, warning, info */
    DEFINE INPUT PARAMETER ipc-summary  AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipc-dedup-key AS CHARACTER NO-UNDO.

    DEFINE VARIABLE lc-payload AS LONGCHAR NO-UNDO.

    ASSIGN lc-payload = SUBSTITUTE(
        '~{"routing_key":"&1","event_action":"trigger","dedup_key":"&2","payload":~{"summary":"&3","severity":"&4","source":"qad-edi-processor"~}~}',
        gc-pagerduty-routing-key,
        ipc-dedup-key,
        ipc-summary,
        ipc-severity
    ).

    /* Fire the alert via HTTP POST */
    /* NOTE: Using the internal HTTP client — no external dependency */
    DEFINE VARIABLE lc-response AS LONGCHAR NO-UNDO.
    RUN util/http_post.p (
        INPUT gc-pagerduty-endpoint,
        INPUT lc-payload,
        INPUT "application/json",
        OUTPUT lc-response
    ).

    MESSAGE SUBSTITUTE("PagerDuty alert fired: &1 — &2", ipc-severity, ipc-summary).

END PROCEDURE.


/* ================================================================== */
/* PROCEDURE: Manual queue drain (for use after incident resolution)    */
/* Reprocesses dead letter messages in batches to avoid overwhelming   */
/* the partner endpoint. Used after incidents like QAD-4892.           */
/* ================================================================== */

PROCEDURE drain-dead-letter-queue:
    DEFINE INPUT PARAMETER ipc-partner-id  AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipi-batch-size  AS INTEGER   NO-UNDO.

    DEFINE VARIABLE li-count AS INTEGER NO-UNDO.

    FOR EACH edi_dead_letter WHERE
        edi_dead_letter.partner_id = ipc-partner-id AND
        (edi_dead_letter.status = "DEAD_LETTER" OR edi_dead_letter.status = "PENDING")
        EXCLUSIVE-LOCK:

        IF li-count >= ipi-batch-size THEN LEAVE.

        /* Reset and reprocess */
        ASSIGN
            edi_dead_letter.retry_count = 0
            edi_dead_letter.status      = "PENDING".

        ASSIGN li-count = li-count + 1.
    END.

    MESSAGE SUBSTITUTE("Queued &1 messages for reprocessing for partner &2",
                        li-count, ipc-partner-id).

    /* Now process the queue */
    RUN process-retry-queue.

END PROCEDURE.


/* ================================================================== */
/* PROCEDURE: Get dead letter queue summary by partner                 */
/* Useful for triage during incidents                                  */
/* ================================================================== */

PROCEDURE get-dlq-summary:
    FOR EACH edi_dead_letter WHERE
        edi_dead_letter.status = "DEAD_LETTER" OR
        edi_dead_letter.status = "PENDING"
        NO-LOCK
        BREAK BY edi_dead_letter.partner_id
              BY edi_dead_letter.error_code:

        IF FIRST-OF(edi_dead_letter.partner_id) THEN
            MESSAGE "---".

        ACCUMULATE edi_dead_letter.partner_id (COUNT BY edi_dead_letter.error_code).

        IF LAST-OF(edi_dead_letter.error_code) THEN
            DISPLAY
                edi_dead_letter.partner_id FORMAT "X(30)"
                edi_dead_letter.error_code FORMAT "X(10)"
                (ACCUM COUNT BY edi_dead_letter.error_code edi_dead_letter.partner_id) LABEL "Count"
                WITH FRAME f-dlq-summary DOWN.
    END.

END PROCEDURE.
