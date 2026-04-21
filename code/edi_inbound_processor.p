/*------------------------------------------------------------------------
    File        : edi_inbound_processor.p
    Purpose     : Core EDI inbound message processing engine
    Description : Receives raw EDI messages from the gateway, parses X12
                  envelope structure, validates against partner config,
                  maps to QAD internal format, and creates ERP transactions.
    Author(s)   : Ravi Krishnamurthy, Priya Venkatesh
    Created     : 2003-06-15
    Modified    : 2024-09-10 by Ravi Krishnamurthy
    Notes       : Supports X12 4010 and 5010 standards
                  Partner-specific mappings in edi_partner_config
  ----------------------------------------------------------------------*/

BLOCK-LEVEL ON ERROR UNDO, THROW.

/* Includes */
{edi/edi_common_defs.i}
{edi/edi_error_codes.i}

/* Input Parameters */
DEFINE INPUT PARAMETER ipc-raw-message    AS LONGCHAR   NO-UNDO.
DEFINE INPUT PARAMETER ipc-source-channel AS CHARACTER  NO-UNDO.  /* AS2, SFTP, VAN */
DEFINE INPUT PARAMETER ipc-received-time  AS DATETIME   NO-UNDO.

/* Output Parameters */
DEFINE OUTPUT PARAMETER opc-status        AS CHARACTER  NO-UNDO.  /* SUCCESS, FAILED, QUEUED */
DEFINE OUTPUT PARAMETER opc-error-code    AS CHARACTER  NO-UNDO.
DEFINE OUTPUT PARAMETER opc-error-message AS CHARACTER  NO-UNDO.

/* Local Variables */
DEFINE VARIABLE lc-partner-id       AS CHARACTER  NO-UNDO.
DEFINE VARIABLE lc-transaction-set  AS CHARACTER  NO-UNDO.
DEFINE VARIABLE lc-control-number   AS CHARACTER  NO-UNDO.
DEFINE VARIABLE lc-segment-delim    AS CHARACTER  NO-UNDO.
DEFINE VARIABLE lc-element-delim    AS CHARACTER  NO-UNDO.
DEFINE VARIABLE li-segment-count    AS INTEGER    NO-UNDO.
DEFINE VARIABLE ll-valid            AS LOGICAL    NO-UNDO.
DEFINE VARIABLE lc-isa-segment      AS CHARACTER  NO-UNDO.
DEFINE VARIABLE lc-gs-segment       AS CHARACTER  NO-UNDO.
DEFINE VARIABLE lc-st-segment       AS CHARACTER  NO-UNDO.
DEFINE VARIABLE ldt-process-start   AS DATETIME   NO-UNDO.

/* Temp-tables for parsed segments */
DEFINE TEMP-TABLE tt-edi-segment NO-UNDO
    FIELD segment-pos     AS INTEGER
    FIELD segment-id      AS CHARACTER
    FIELD segment-data    AS CHARACTER
    FIELD element-count   AS INTEGER.

/* ================================================================== */
/* MAIN PROCESSING BLOCK                                               */
/* ================================================================== */

ASSIGN ldt-process-start = NOW.

/* Step 1: Extract partner ID from ISA envelope */
RUN extract-isa-header(
    INPUT  ipc-raw-message,
    OUTPUT lc-partner-id,
    OUTPUT lc-control-number,
    OUTPUT lc-element-delim
).

IF lc-partner-id = "" OR lc-partner-id = ? THEN DO:
    RUN log-error(
        INPUT "UNKNOWN",
        INPUT "EDI-003",
        INPUT "Could not identify trading partner from ISA header",
        INPUT ipc-raw-message
    ).
    ASSIGN
        opc-status        = "FAILED"
        opc-error-code    = "EDI-003"
        opc-error-message = "Partner identification failed — unknown sender AS2 ID".
    RETURN.
END.

/* Step 2: Load partner configuration */
FIND FIRST edi_partner_config WHERE
    edi_partner_config.partner_id = lc-partner-id
    NO-LOCK NO-ERROR.

IF NOT AVAILABLE edi_partner_config THEN DO:
    RUN log-error(
        INPUT lc-partner-id,
        INPUT "EDI-003",
        INPUT SUBSTITUTE("No partner config found for partner &1", lc-partner-id),
        INPUT ipc-raw-message
    ).
    ASSIGN
        opc-status        = "FAILED"
        opc-error-code    = "EDI-003"
        opc-error-message = SUBSTITUTE("Partner config not found: &1", lc-partner-id).
    RETURN.
END.

/* Step 3: Validate AS2 certificate (if AS2 channel) */
IF ipc-source-channel = "AS2" THEN DO:
    RUN validate-as2-certificate(
        INPUT lc-partner-id,
        OUTPUT ll-valid,
        OUTPUT opc-error-message
    ).

    IF NOT ll-valid THEN DO:
        RUN log-error(
            INPUT lc-partner-id,
            INPUT "EDI-001",
            INPUT opc-error-message,
            INPUT ipc-raw-message
        ).
        ASSIGN
            opc-status     = "FAILED"
            opc-error-code = "EDI-001".
        RETURN.
    END.
END.

/* Step 4: Get delimiter from partner config (static — does NOT auto-detect) */
/* NOTE: This has caused issues when partners change delimiters without notice */
/* See QAD-5234, QAD-5235. Auto-detection enhancement is in backlog.          */
ASSIGN lc-segment-delim = edi_partner_config.segment_delimiter.

IF lc-segment-delim = "" OR lc-segment-delim = ? THEN
    ASSIGN lc-segment-delim = "~".  /* Default to tilde */

/* Step 5: Parse segments */
RUN parse-segments(
    INPUT  ipc-raw-message,
    INPUT  lc-segment-delim,
    INPUT  lc-element-delim,
    OUTPUT li-segment-count
).

IF li-segment-count = 0 THEN DO:
    RUN log-error(
        INPUT lc-partner-id,
        INPUT "EDI-002",
        INPUT SUBSTITUTE("Message parse failed — 0 segments found. Check delimiter config. Expected: '&1'",
                          lc-segment-delim),
        INPUT ipc-raw-message
    ).
    ASSIGN
        opc-status        = "FAILED"
        opc-error-code    = "EDI-002"
        opc-error-message = "Message parse failure — no valid segments found".
    RETURN.
END.

/* Step 6: Check for duplicate control number */
RUN check-duplicate(
    INPUT lc-partner-id,
    INPUT lc-control-number,
    OUTPUT ll-valid
).

IF NOT ll-valid THEN DO:
    RUN log-error(
        INPUT lc-partner-id,
        INPUT "EDI-006",
        INPUT SUBSTITUTE("Duplicate control number: &1", lc-control-number),
        INPUT ipc-raw-message
    ).
    ASSIGN
        opc-status        = "FAILED"
        opc-error-code    = "EDI-006"
        opc-error-message = SUBSTITUTE("Duplicate message: control number &1", lc-control-number).
    RETURN.
END.

/* Step 7: Identify transaction set */
FIND FIRST tt-edi-segment WHERE
    tt-edi-segment.segment-id = "ST"
    NO-ERROR.

IF AVAILABLE tt-edi-segment THEN
    ASSIGN lc-transaction-set = ENTRY(1, tt-edi-segment.segment-data, lc-element-delim).

/* Step 8: Route to transaction-specific processor */
CASE lc-transaction-set:
    WHEN "850" THEN
        RUN edi/processors/edi_process_850.p (INPUT lc-partner-id, INPUT TABLE tt-edi-segment).
    WHEN "856" THEN
        RUN edi/processors/edi_process_856.p (INPUT lc-partner-id, INPUT TABLE tt-edi-segment).
    WHEN "860" THEN
        RUN edi/processors/edi_process_860.p (INPUT lc-partner-id, INPUT TABLE tt-edi-segment).
    WHEN "862" THEN
        RUN edi/processors/edi_process_862.p (INPUT lc-partner-id, INPUT TABLE tt-edi-segment).
    WHEN "997" THEN
        RUN edi/processors/edi_process_997.p (INPUT lc-partner-id, INPUT TABLE tt-edi-segment).
    OTHERWISE DO:
        RUN log-error(
            INPUT lc-partner-id,
            INPUT "EDI-004",
            INPUT SUBSTITUTE("Unsupported transaction set: &1", lc-transaction-set),
            INPUT ipc-raw-message
        ).
        ASSIGN
            opc-status        = "FAILED"
            opc-error-code    = "EDI-004"
            opc-error-message = SUBSTITUTE("Unsupported transaction set: &1", lc-transaction-set).
        RETURN.
    END.
END CASE.

/* Step 9: Send 997 Functional Acknowledgment */
RUN edi/edi_send_997.p (
    INPUT lc-partner-id,
    INPUT lc-control-number,
    INPUT "A"  /* A = Accepted */
).

/* Step 10: Log success */
RUN log-success(
    INPUT lc-partner-id,
    INPUT lc-transaction-set,
    INPUT lc-control-number,
    INPUT li-segment-count,
    INPUT ldt-process-start
).

ASSIGN
    opc-status        = "SUCCESS"
    opc-error-code    = ""
    opc-error-message = "".

RETURN.


/* ================================================================== */
/* INTERNAL PROCEDURES                                                 */
/* ================================================================== */

PROCEDURE extract-isa-header:
    DEFINE INPUT  PARAMETER ipc-message     AS LONGCHAR  NO-UNDO.
    DEFINE OUTPUT PARAMETER opc-partner     AS CHARACTER NO-UNDO.
    DEFINE OUTPUT PARAMETER opc-control-num AS CHARACTER NO-UNDO.
    DEFINE OUTPUT PARAMETER opc-elem-delim  AS CHARACTER NO-UNDO.

    DEFINE VARIABLE lc-isa AS CHARACTER NO-UNDO.

    /* ISA is always exactly 106 characters */
    ASSIGN lc-isa = SUBSTRING(ipc-message, 1, 106).

    /* Element delimiter is always at position 4 of ISA */
    ASSIGN opc-elem-delim = SUBSTRING(lc-isa, 4, 1).

    /* Sender ID is ISA element 6 (positions vary by delimiter) */
    ASSIGN opc-partner = TRIM(ENTRY(6, lc-isa, opc-elem-delim)).

    /* Control number is ISA element 13 */
    ASSIGN opc-control-num = TRIM(ENTRY(13, lc-isa, opc-elem-delim)).

END PROCEDURE.


PROCEDURE validate-as2-certificate:
    DEFINE INPUT  PARAMETER ipc-partner-id AS CHARACTER NO-UNDO.
    DEFINE OUTPUT PARAMETER opl-valid      AS LOGICAL   NO-UNDO.
    DEFINE OUTPUT PARAMETER opc-error-msg  AS CHARACTER NO-UNDO.

    DEFINE VARIABLE li-days-until-expiry AS INTEGER NO-UNDO.

    ASSIGN li-days-until-expiry = edi_partner_config.cert_expiry_date - TODAY.

    IF edi_partner_config.cert_expiry_date < TODAY THEN DO:
        ASSIGN
            opl-valid     = FALSE
            opc-error-msg = SUBSTITUTE(
                "EDI-001 AS2 HANDSHAKE FAILURE: Certificate expired for partner &1. "
                + "Expired &2 day(s) ago (expiry date: &3). "
                + "Resolution: Obtain renewed certificate from partner's EDI team, "
                + "update via edi_update_cert.p, then coordinate gateway restart with #platform-ops.",
                ipc-partner-id,
                STRING(ABS(li-days-until-expiry)),
                STRING(edi_partner_config.cert_expiry_date, "99/99/9999")
            ).
        RETURN.
    END.

    /* Log warning when cert is within 30 days of expiry */
    IF li-days-until-expiry <= 30 THEN DO:
        DEFINE VARIABLE lc-warn-severity AS CHARACTER NO-UNDO.
        IF li-days-until-expiry <= 7 THEN
            ASSIGN lc-warn-severity = "CRITICAL".
        ELSE IF li-days-until-expiry <= 14 THEN
            ASSIGN lc-warn-severity = "WARNING".
        ELSE
            ASSIGN lc-warn-severity = "INFO".

        MESSAGE SUBSTITUTE("CERT-EXPIRY-&1: Partner &2 certificate expires in &3 days (&4). "
            + "Proactively obtain renewed cert to avoid EDI-001 handshake failures.",
            lc-warn-severity, ipc-partner-id,
            STRING(li-days-until-expiry),
            STRING(edi_partner_config.cert_expiry_date, "99/99/9999")).
    END.

    ASSIGN opl-valid = TRUE.

END PROCEDURE.


PROCEDURE parse-segments:
    DEFINE INPUT  PARAMETER ipc-message    AS LONGCHAR NO-UNDO.
    DEFINE INPUT  PARAMETER ipc-seg-delim  AS CHARACTER NO-UNDO.
    DEFINE INPUT  PARAMETER ipc-elem-delim AS CHARACTER NO-UNDO.
    DEFINE OUTPUT PARAMETER opi-count      AS INTEGER   NO-UNDO.

    DEFINE VARIABLE li-pos     AS INTEGER   NO-UNDO.
    DEFINE VARIABLE lc-segment AS CHARACTER NO-UNDO.
    DEFINE VARIABLE li-num-seg AS INTEGER   NO-UNDO.

    ASSIGN li-num-seg = NUM-ENTRIES(STRING(ipc-message), ipc-seg-delim).

    DO li-pos = 1 TO li-num-seg:
        ASSIGN lc-segment = TRIM(ENTRY(li-pos, STRING(ipc-message), ipc-seg-delim)).

        IF lc-segment = "" THEN NEXT.

        CREATE tt-edi-segment.
        ASSIGN
            tt-edi-segment.segment-pos   = li-pos
            tt-edi-segment.segment-id    = ENTRY(1, lc-segment, ipc-elem-delim)
            tt-edi-segment.segment-data  = lc-segment
            tt-edi-segment.element-count = NUM-ENTRIES(lc-segment, ipc-elem-delim).

        ASSIGN opi-count = opi-count + 1.
    END.

END PROCEDURE.


PROCEDURE check-duplicate:
    DEFINE INPUT  PARAMETER ipc-partner-id   AS CHARACTER NO-UNDO.
    DEFINE INPUT  PARAMETER ipc-control-num  AS CHARACTER NO-UNDO.
    DEFINE OUTPUT PARAMETER opl-unique       AS LOGICAL   NO-UNDO.

    FIND FIRST edi_processed_log WHERE
        edi_processed_log.partner_id     = ipc-partner-id AND
        edi_processed_log.control_number = ipc-control-num
        NO-LOCK NO-ERROR.

    ASSIGN opl-unique = NOT AVAILABLE edi_processed_log.

END PROCEDURE.


PROCEDURE log-error:
    DEFINE INPUT PARAMETER ipc-partner-id AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipc-error-code AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipc-error-msg  AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipc-raw-msg    AS LONGCHAR  NO-UNDO.

    CREATE edi_error_log.
    ASSIGN
        edi_error_log.partner_id     = ipc-partner-id
        edi_error_log.error_code     = ipc-error-code
        edi_error_log.error_message  = ipc-error-msg
        edi_error_log.error_time     = NOW
        edi_error_log.raw_message    = STRING(ipc-raw-msg).

    /* Also write to dead letter queue for reprocessing */
    CREATE edi_dead_letter.
    ASSIGN
        edi_dead_letter.partner_id    = ipc-partner-id
        edi_dead_letter.error_code    = ipc-error-code
        edi_dead_letter.raw_message   = STRING(ipc-raw-msg)
        edi_dead_letter.queued_time   = NOW
        edi_dead_letter.retry_count   = 0
        edi_dead_letter.status        = "PENDING".

END PROCEDURE.


PROCEDURE log-success:
    DEFINE INPUT PARAMETER ipc-partner-id   AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipc-txn-set      AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipc-control-num  AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipi-seg-count    AS INTEGER   NO-UNDO.
    DEFINE INPUT PARAMETER ipdt-start       AS DATETIME  NO-UNDO.

    CREATE edi_processed_log.
    ASSIGN
        edi_processed_log.partner_id      = ipc-partner-id
        edi_processed_log.transaction_set  = ipc-txn-set
        edi_processed_log.control_number   = ipc-control-num
        edi_processed_log.segment_count    = ipi-seg-count
        edi_processed_log.processed_time   = NOW
        edi_processed_log.processing_ms    = INTERVAL(NOW, ipdt-start, "milliseconds").

END PROCEDURE.
