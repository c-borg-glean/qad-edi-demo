/*------------------------------------------------------------------------
    File        : edi_partner_config.p
    Purpose     : EDI partner configuration management
    Description : CRUD operations for trading partner configurations
                  including AS2 settings, certificates, delimiters,
                  and mapping overrides.
    Author(s)   : Ravi Krishnamurthy
    Created     : 2003-06-15
    Modified    : 2024-11-12 by Ravi Krishnamurthy (cert expiry logging)
    Notes       : Each trading partner has a unique config record.
                  Certificate rotation requires gateway restart.
  ----------------------------------------------------------------------*/

BLOCK-LEVEL ON ERROR UNDO, THROW.

{edi/edi_common_defs.i}

/* ================================================================== */
/* TEMP-TABLE: Partner configuration structure                         */
/* This mirrors the edi_partner_config database table                  */
/* ================================================================== */

DEFINE TEMP-TABLE tt-partner-config NO-UNDO
    FIELD partner_id          AS CHARACTER FORMAT "X(30)"   LABEL "Partner ID"
    FIELD partner_name        AS CHARACTER FORMAT "X(100)"  LABEL "Partner Name"
    FIELD as2_id              AS CHARACTER FORMAT "X(50)"   LABEL "AS2 Identifier"
    FIELD as2_url             AS CHARACTER FORMAT "X(255)"  LABEL "AS2 Endpoint URL"
    FIELD protocol            AS CHARACTER FORMAT "X(10)"   LABEL "Protocol"         /* AS2, SFTP, VAN */
    FIELD cert_public_key     AS CHARACTER FORMAT "X(2000)" LABEL "Public Key (PEM)"
    FIELD cert_expiry_date    AS DATE                       LABEL "Cert Expiry Date"
    FIELD cert_serial_number  AS CHARACTER FORMAT "X(50)"   LABEL "Cert Serial"
    FIELD segment_delimiter   AS CHARACTER FORMAT "X(5)"    LABEL "Segment Delim"    /* ~, |, \n */
    FIELD element_delimiter   AS CHARACTER FORMAT "X(5)"    LABEL "Element Delim"    /* usually * */
    FIELD sub_element_delim   AS CHARACTER FORMAT "X(5)"    LABEL "Sub-Element Delim"
    FIELD timeout_seconds     AS INTEGER                    LABEL "Timeout (sec)"    /* default 30 */
    FIELD max_retries         AS INTEGER                    LABEL "Max Retries"      /* default 3 */
    FIELD retry_interval_sec  AS INTEGER                    LABEL "Retry Interval"   /* default 300 */
    FIELD active              AS LOGICAL                    LABEL "Active"
    FIELD created_date        AS DATE                       LABEL "Created"
    FIELD modified_date       AS DATE                       LABEL "Modified"
    FIELD modified_by         AS CHARACTER FORMAT "X(50)"   LABEL "Modified By"
    FIELD notes               AS CHARACTER FORMAT "X(500)"  LABEL "Notes"
    INDEX idx-partner-id IS PRIMARY UNIQUE partner_id
    INDEX idx-as2-id as2_id.


/* ================================================================== */
/* PROCEDURE: Get partner config                                       */
/* ================================================================== */

PROCEDURE get-partner-config:
    DEFINE INPUT  PARAMETER ipc-partner-id AS CHARACTER NO-UNDO.
    DEFINE OUTPUT PARAMETER TABLE FOR tt-partner-config.

    FIND FIRST edi_partner_config WHERE
        edi_partner_config.partner_id = ipc-partner-id
        NO-LOCK NO-ERROR.

    IF AVAILABLE edi_partner_config THEN DO:
        CREATE tt-partner-config.
        BUFFER-COPY edi_partner_config TO tt-partner-config.
    END.

END PROCEDURE.


/* ================================================================== */
/* PROCEDURE: Update certificate                                       */
/* Called when a trading partner rotates their AS2 certificate         */
/* IMPORTANT: Gateway restart required after cert update!              */
/* ================================================================== */

PROCEDURE update-partner-certificate:
    DEFINE INPUT PARAMETER ipc-partner-id   AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipc-new-cert-pem AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipd-new-expiry   AS DATE      NO-UNDO.
    DEFINE INPUT PARAMETER ipc-serial-num   AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipc-updated-by   AS CHARACTER NO-UNDO.

    FIND FIRST edi_partner_config WHERE
        edi_partner_config.partner_id = ipc-partner-id
        EXCLUSIVE-LOCK NO-ERROR.

    IF NOT AVAILABLE edi_partner_config THEN DO:
        MESSAGE SUBSTITUTE("ERROR: Partner config not found for &1", ipc-partner-id).
        RETURN.
    END.

    /* Log the old cert details before overwriting */
    /* Added after QAD-4892 incident — we had no record of old cert details */
    RUN log-cert-change(
        INPUT ipc-partner-id,
        INPUT edi_partner_config.cert_serial_number,
        INPUT edi_partner_config.cert_expiry_date,
        INPUT ipc-serial-num,
        INPUT ipd-new-expiry,
        INPUT ipc-updated-by
    ).

    ASSIGN
        edi_partner_config.cert_public_key    = ipc-new-cert-pem
        edi_partner_config.cert_expiry_date   = ipd-new-expiry
        edi_partner_config.cert_serial_number = ipc-serial-num
        edi_partner_config.modified_date      = TODAY
        edi_partner_config.modified_by        = ipc-updated-by.

    /* The new certificate will NOT take effect until the EDI Gateway  */
    /* is restarted. The gateway caches certs at startup.              */
    /* Contact #platform-ops on Slack for gateway restart.             */
    /* Use edi_update_cert.p CLI tool for certificate rotations.       */
    MESSAGE "Certificate updated. GATEWAY RESTART REQUIRED for changes to take effect.".
    MESSAGE "Contact #platform-ops on Slack to schedule gateway restart.".

END PROCEDURE.


/* ================================================================== */
/* PROCEDURE: Update segment delimiter                                 */
/* No restart required — delimiter is read at message processing time */
/* ================================================================== */

PROCEDURE update-segment-delimiter:
    DEFINE INPUT PARAMETER ipc-partner-id   AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipc-new-delim    AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipc-updated-by   AS CHARACTER NO-UNDO.

    FIND FIRST edi_partner_config WHERE
        edi_partner_config.partner_id = ipc-partner-id
        EXCLUSIVE-LOCK NO-ERROR.

    IF NOT AVAILABLE edi_partner_config THEN DO:
        MESSAGE SUBSTITUTE("ERROR: Partner config not found for &1", ipc-partner-id).
        RETURN.
    END.

    ASSIGN
        edi_partner_config.segment_delimiter = ipc-new-delim
        edi_partner_config.modified_date     = TODAY
        edi_partner_config.modified_by       = ipc-updated-by.

    MESSAGE SUBSTITUTE("Segment delimiter updated to '&1' for partner &2",
                        ipc-new-delim, ipc-partner-id).

END PROCEDURE.


/* ================================================================== */
/* PROCEDURE: List all partners with cert expiry within N days         */
/* Added after QAD-4892. Now runs daily via edi_cert_monitor.p        */
/* and cron/edi_cert_monitor_cron.sh (QAD-3201 resolved).             */
/* ================================================================== */

PROCEDURE list-expiring-certs:
    DEFINE INPUT PARAMETER ipi-days-threshold AS INTEGER NO-UNDO.

    DEFINE VARIABLE ld-threshold-date AS DATE NO-UNDO.
    ASSIGN ld-threshold-date = TODAY + ipi-days-threshold.

    FOR EACH edi_partner_config WHERE
        edi_partner_config.active = TRUE AND
        edi_partner_config.protocol = "AS2" AND
        edi_partner_config.cert_expiry_date <= ld-threshold-date
        NO-LOCK:

        DISPLAY
            edi_partner_config.partner_id     FORMAT "X(30)"
            edi_partner_config.partner_name   FORMAT "X(40)"
            edi_partner_config.cert_expiry_date
            (edi_partner_config.cert_expiry_date - TODAY) LABEL "Days Left"
            WITH FRAME f-expiring-certs DOWN.
    END.

END PROCEDURE.


/* ================================================================== */
/* PROCEDURE: Log certificate changes for audit trail                  */
/* ================================================================== */

PROCEDURE log-cert-change:
    DEFINE INPUT PARAMETER ipc-partner-id    AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipc-old-serial    AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipd-old-expiry    AS DATE      NO-UNDO.
    DEFINE INPUT PARAMETER ipc-new-serial    AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipd-new-expiry    AS DATE      NO-UNDO.
    DEFINE INPUT PARAMETER ipc-changed-by    AS CHARACTER NO-UNDO.

    CREATE edi_cert_audit_log.
    ASSIGN
        edi_cert_audit_log.partner_id       = ipc-partner-id
        edi_cert_audit_log.old_serial       = ipc-old-serial
        edi_cert_audit_log.old_expiry       = ipd-old-expiry
        edi_cert_audit_log.new_serial       = ipc-new-serial
        edi_cert_audit_log.new_expiry       = ipd-new-expiry
        edi_cert_audit_log.changed_by       = ipc-changed-by
        edi_cert_audit_log.changed_date     = TODAY
        edi_cert_audit_log.changed_time     = TIME.

END PROCEDURE.
