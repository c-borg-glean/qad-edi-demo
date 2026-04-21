/*------------------------------------------------------------------------
    File        : edi_update_cert.p
    Purpose     : CLI helper to update a partner's AS2 certificate
    Description : Replaces the deprecated EDI Admin Console (retired Q3 2024)
                  for certificate rotation. Validates the new certificate
                  before writing to edi_partner_config and provides
                  clear post-update instructions.
    Author(s)   : QAD EDI Team
    Created     : 2026-04-21
    Notes       : Usage: _progres -p edi_update_cert.p -param
                    "partner_id,/path/to/cert.pem,operator_name"
                  Requires database connection to qaddb.
  ----------------------------------------------------------------------*/

BLOCK-LEVEL ON ERROR UNDO, THROW.

{edi/edi_common_defs.i}

DEFINE VARIABLE gc-partner-id  AS CHARACTER NO-UNDO.
DEFINE VARIABLE gc-cert-path   AS CHARACTER NO-UNDO.
DEFINE VARIABLE gc-operator    AS CHARACTER NO-UNDO.
DEFINE VARIABLE gc-cert-pem    AS LONGCHAR  NO-UNDO.
DEFINE VARIABLE gd-expiry-date AS DATE      NO-UNDO.
DEFINE VARIABLE gc-serial-num  AS CHARACTER NO-UNDO.
DEFINE VARIABLE gl-valid       AS LOGICAL   NO-UNDO.
DEFINE VARIABLE gc-error-msg   AS CHARACTER NO-UNDO.


/* ================================================================== */
/* MAIN: Parse args, validate, and update                              */
/* ================================================================== */

RUN parse-arguments.

MESSAGE SUBSTITUTE("~n=== EDI Certificate Update Tool ===").
MESSAGE SUBSTITUTE("Partner ID : &1", gc-partner-id).
MESSAGE SUBSTITUTE("Cert File  : &1", gc-cert-path).
MESSAGE SUBSTITUTE("Operator   : &1", gc-operator).
MESSAGE "".

RUN validate-partner(OUTPUT gl-valid, OUTPUT gc-error-msg).
IF NOT gl-valid THEN DO:
    MESSAGE SUBSTITUTE("ERROR: &1", gc-error-msg).
    RETURN.
END.

RUN load-and-validate-cert(OUTPUT gl-valid, OUTPUT gc-error-msg).
IF NOT gl-valid THEN DO:
    MESSAGE SUBSTITUTE("ERROR: &1", gc-error-msg).
    RETURN.
END.

MESSAGE SUBSTITUTE("Certificate validated successfully.").
MESSAGE SUBSTITUTE("  Serial Number : &1", gc-serial-num).
MESSAGE SUBSTITUTE("  Expiry Date   : &1", STRING(gd-expiry-date, "99/99/9999")).
MESSAGE SUBSTITUTE("  Days Until Expiry: &1", STRING(gd-expiry-date - TODAY)).
MESSAGE "".

RUN confirm-and-update(OUTPUT gl-valid, OUTPUT gc-error-msg).
IF NOT gl-valid THEN DO:
    MESSAGE SUBSTITUTE("ERROR: &1", gc-error-msg).
    RETURN.
END.

MESSAGE "".
MESSAGE "=== Certificate updated successfully ===".
MESSAGE "".
MESSAGE "IMPORTANT — Next steps:".
MESSAGE "  1. Contact #platform-ops on Slack to restart the EDI Gateway.".
MESSAGE "     Certificates are cached at startup; hot-reload is not supported.".
MESSAGE "  2. After restart, test with a 997 Functional Acknowledgment.".
MESSAGE "  3. If messages accumulated in the dead letter queue, run:".
MESSAGE '     drain-dead-letter-queue("<partner_id>", <batch_size>)'.
MESSAGE "     in edi_error_handler.p to reprocess failed messages.".

RETURN.


/* ================================================================== */
/* PROCEDURE: Parse command-line arguments                             */
/* ================================================================== */

PROCEDURE parse-arguments:
    DEFINE VARIABLE lc-params AS CHARACTER NO-UNDO.

    ASSIGN lc-params = SESSION:PARAMETER.

    IF NUM-ENTRIES(lc-params) < 3 THEN DO:
        MESSAGE "Usage: _progres -p edi_update_cert.p -param ~"partner_id,/path/to/cert.pem,operator_name~"".
        MESSAGE "".
        MESSAGE "Arguments:".
        MESSAGE "  partner_id   - The trading partner ID in edi_partner_config".
        MESSAGE "  cert_path    - Absolute path to the new PEM certificate file".
        MESSAGE "  operator     - Your name (for audit trail)".
        RETURN ERROR "Missing required arguments.".
    END.

    ASSIGN
        gc-partner-id = TRIM(ENTRY(1, lc-params))
        gc-cert-path  = TRIM(ENTRY(2, lc-params))
        gc-operator   = TRIM(ENTRY(3, lc-params)).

END PROCEDURE.


/* ================================================================== */
/* PROCEDURE: Validate partner exists and uses AS2                     */
/* ================================================================== */

PROCEDURE validate-partner:
    DEFINE OUTPUT PARAMETER opl-valid     AS LOGICAL   NO-UNDO.
    DEFINE OUTPUT PARAMETER opc-error-msg AS CHARACTER NO-UNDO.

    FIND FIRST edi_partner_config WHERE
        edi_partner_config.partner_id = gc-partner-id
        NO-LOCK NO-ERROR.

    IF NOT AVAILABLE edi_partner_config THEN DO:
        ASSIGN
            opl-valid     = FALSE
            opc-error-msg = SUBSTITUTE("Partner '&1' not found in edi_partner_config.", gc-partner-id).
        RETURN.
    END.

    IF edi_partner_config.protocol <> "AS2" THEN DO:
        ASSIGN
            opl-valid     = FALSE
            opc-error-msg = SUBSTITUTE("Partner '&1' uses protocol '&2', not AS2. Certificate update not applicable.",
                                        gc-partner-id, edi_partner_config.protocol).
        RETURN.
    END.

    MESSAGE SUBSTITUTE("Current certificate:").
    MESSAGE SUBSTITUTE("  Serial Number : &1", edi_partner_config.cert_serial_number).
    MESSAGE SUBSTITUTE("  Expiry Date   : &1", STRING(edi_partner_config.cert_expiry_date, "99/99/9999")).
    IF edi_partner_config.cert_expiry_date < TODAY THEN
        MESSAGE "  Status        : ** EXPIRED **".
    ELSE
        MESSAGE SUBSTITUTE("  Status        : Valid (&1 days remaining)",
                            STRING(edi_partner_config.cert_expiry_date - TODAY)).

    ASSIGN opl-valid = TRUE.

END PROCEDURE.


/* ================================================================== */
/* PROCEDURE: Load certificate from file and validate                  */
/* ================================================================== */

PROCEDURE load-and-validate-cert:
    DEFINE OUTPUT PARAMETER opl-valid     AS LOGICAL   NO-UNDO.
    DEFINE OUTPUT PARAMETER opc-error-msg AS CHARACTER NO-UNDO.

    /* Check file exists */
    FILE-INFO:FILE-NAME = gc-cert-path.
    IF FILE-INFO:FULL-PATHNAME = ? THEN DO:
        ASSIGN
            opl-valid     = FALSE
            opc-error-msg = SUBSTITUTE("Certificate file not found: &1", gc-cert-path).
        RETURN.
    END.

    /* Read file contents */
    COPY-LOB FROM FILE gc-cert-path TO gc-cert-pem.

    IF LENGTH(gc-cert-pem) = 0 THEN DO:
        ASSIGN
            opl-valid     = FALSE
            opc-error-msg = "Certificate file is empty.".
        RETURN.
    END.

    /* Validate PEM format */
    IF INDEX(gc-cert-pem, "-----BEGIN CERTIFICATE-----") = 0 THEN DO:
        ASSIGN
            opl-valid     = FALSE
            opc-error-msg = "Invalid certificate format: missing PEM header (-----BEGIN CERTIFICATE-----).".
        RETURN.
    END.

    IF INDEX(gc-cert-pem, "-----END CERTIFICATE-----") = 0 THEN DO:
        ASSIGN
            opl-valid     = FALSE
            opc-error-msg = "Invalid certificate format: missing PEM footer (-----END CERTIFICATE-----).".
        RETURN.
    END.

    /* Extract expiry date and serial from certificate */
    RUN extract-cert-metadata(
        INPUT  gc-cert-pem,
        OUTPUT gd-expiry-date,
        OUTPUT gc-serial-num,
        OUTPUT opl-valid,
        OUTPUT opc-error-msg
    ).

    IF NOT opl-valid THEN RETURN.

    /* Validate expiry is in the future */
    IF gd-expiry-date <= TODAY THEN DO:
        ASSIGN
            opl-valid     = FALSE
            opc-error-msg = SUBSTITUTE("Certificate is already expired (expiry: &1). Obtain a valid certificate.",
                                        STRING(gd-expiry-date, "99/99/9999")).
        RETURN.
    END.

    /* Warn if expiry is less than 30 days out */
    IF gd-expiry-date - TODAY <= 30 THEN
        MESSAGE SUBSTITUTE("WARNING: New certificate expires in only &1 days. Consider requesting a longer-lived certificate.",
                            STRING(gd-expiry-date - TODAY)).

    ASSIGN opl-valid = TRUE.

END PROCEDURE.


/* ================================================================== */
/* PROCEDURE: Extract certificate metadata (expiry, serial)            */
/* Uses OpenEdge crypto utilities to parse PEM certificate             */
/* ================================================================== */

PROCEDURE extract-cert-metadata:
    DEFINE INPUT  PARAMETER ipc-cert-pem   AS LONGCHAR  NO-UNDO.
    DEFINE OUTPUT PARAMETER opd-expiry     AS DATE      NO-UNDO.
    DEFINE OUTPUT PARAMETER opc-serial     AS CHARACTER NO-UNDO.
    DEFINE OUTPUT PARAMETER opl-valid      AS LOGICAL   NO-UNDO.
    DEFINE OUTPUT PARAMETER opc-error-msg  AS CHARACTER NO-UNDO.

    DEFINE VARIABLE lh-x509 AS HANDLE NO-UNDO.

    CREATE X509 lh-x509.

    lh-x509:IMPORT-PEM-CERTIFICATE(STRING(ipc-cert-pem)) NO-ERROR.

    IF ERROR-STATUS:ERROR THEN DO:
        ASSIGN
            opl-valid     = FALSE
            opc-error-msg = SUBSTITUTE("Failed to parse certificate: &1",
                                        ERROR-STATUS:GET-MESSAGE(1)).
        DELETE OBJECT lh-x509 NO-ERROR.
        RETURN.
    END.

    ASSIGN
        opd-expiry = lh-x509:NOT-AFTER
        opc-serial = lh-x509:SERIAL-NUMBER
        opl-valid  = TRUE.

    DELETE OBJECT lh-x509 NO-ERROR.

END PROCEDURE.


/* ================================================================== */
/* PROCEDURE: Perform the certificate update                           */
/* ================================================================== */

PROCEDURE confirm-and-update:
    DEFINE OUTPUT PARAMETER opl-valid     AS LOGICAL   NO-UNDO.
    DEFINE OUTPUT PARAMETER opc-error-msg AS CHARACTER NO-UNDO.

    RUN code/edi_partner_config.p PERSISTENT SET THIS-PROCEDURE.

    RUN update-partner-certificate(
        INPUT gc-partner-id,
        INPUT STRING(gc-cert-pem),
        INPUT gd-expiry-date,
        INPUT gc-serial-num,
        INPUT gc-operator
    ) NO-ERROR.

    IF ERROR-STATUS:ERROR THEN DO:
        ASSIGN
            opl-valid     = FALSE
            opc-error-msg = SUBSTITUTE("Failed to update certificate: &1",
                                        ERROR-STATUS:GET-MESSAGE(1)).
        RETURN.
    END.

    ASSIGN opl-valid = TRUE.

END PROCEDURE.
