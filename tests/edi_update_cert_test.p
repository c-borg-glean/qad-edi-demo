/*------------------------------------------------------------------------
    File        : edi_update_cert_test.p
    Purpose     : Unit tests for the certificate update helper validation
    Author(s)   : QAD EDI Team
    Created     : 2026-04-21
  ----------------------------------------------------------------------*/

BLOCK-LEVEL ON ERROR UNDO, THROW.

{edi/edi_common_defs.i}

DEFINE VARIABLE gi-pass AS INTEGER NO-UNDO.
DEFINE VARIABLE gi-fail AS INTEGER NO-UNDO.


/* ================================================================== */
/* TEST RUNNER                                                         */
/* ================================================================== */

MESSAGE "=== EDI Certificate Update Tool Tests ===".
MESSAGE "".

RUN test-pem-header-validation.
RUN test-pem-footer-validation.
RUN test-empty-cert-rejected.
RUN test-expired-cert-rejected.
RUN test-valid-cert-accepted.
RUN test-near-expiry-warning-threshold.
RUN test-argument-count-validation.

MESSAGE "".
MESSAGE SUBSTITUTE("Results: &1 passed, &2 failed", gi-pass, gi-fail).

IF gi-fail > 0 THEN
    RETURN ERROR SUBSTITUTE("&1 test(s) failed.", gi-fail).

RETURN.


/* ================================================================== */
/* HELPER: Assert                                                      */
/* ================================================================== */

PROCEDURE assert-equals:
    DEFINE INPUT PARAMETER ipc-test-name AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipc-expected  AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipc-actual    AS CHARACTER NO-UNDO.

    IF ipc-expected = ipc-actual THEN DO:
        ASSIGN gi-pass = gi-pass + 1.
        MESSAGE SUBSTITUTE("  PASS: &1", ipc-test-name).
    END.
    ELSE DO:
        ASSIGN gi-fail = gi-fail + 1.
        MESSAGE SUBSTITUTE("  FAIL: &1 — expected '&2', got '&3'",
                            ipc-test-name, ipc-expected, ipc-actual).
    END.

END PROCEDURE.

PROCEDURE assert-true:
    DEFINE INPUT PARAMETER ipc-test-name AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipl-actual    AS LOGICAL   NO-UNDO.

    RUN assert-equals(ipc-test-name, "yes", STRING(ipl-actual)).
END PROCEDURE.

PROCEDURE assert-false:
    DEFINE INPUT PARAMETER ipc-test-name AS CHARACTER NO-UNDO.
    DEFINE INPUT PARAMETER ipl-actual    AS LOGICAL   NO-UNDO.

    RUN assert-equals(ipc-test-name, "no", STRING(ipl-actual)).
END PROCEDURE.


/* ================================================================== */
/* HELPER: Validate PEM format (mirrors edi_update_cert.p logic)       */
/* ================================================================== */

PROCEDURE validate-pem-format:
    DEFINE INPUT  PARAMETER ipc-cert     AS LONGCHAR  NO-UNDO.
    DEFINE OUTPUT PARAMETER opl-valid    AS LOGICAL   NO-UNDO.
    DEFINE OUTPUT PARAMETER opc-error    AS CHARACTER NO-UNDO.

    IF LENGTH(ipc-cert) = 0 THEN DO:
        ASSIGN
            opl-valid = FALSE
            opc-error = "Certificate file is empty.".
        RETURN.
    END.

    IF INDEX(ipc-cert, "-----BEGIN CERTIFICATE-----") = 0 THEN DO:
        ASSIGN
            opl-valid = FALSE
            opc-error = "Missing PEM header.".
        RETURN.
    END.

    IF INDEX(ipc-cert, "-----END CERTIFICATE-----") = 0 THEN DO:
        ASSIGN
            opl-valid = FALSE
            opc-error = "Missing PEM footer.".
        RETURN.
    END.

    ASSIGN opl-valid = TRUE.

END PROCEDURE.


/* ================================================================== */
/* HELPER: Validate expiry (mirrors edi_update_cert.p logic)           */
/* ================================================================== */

PROCEDURE validate-expiry:
    DEFINE INPUT  PARAMETER ipd-expiry   AS DATE      NO-UNDO.
    DEFINE OUTPUT PARAMETER opl-valid    AS LOGICAL   NO-UNDO.
    DEFINE OUTPUT PARAMETER opl-warning  AS LOGICAL   NO-UNDO.

    ASSIGN
        opl-valid   = ipd-expiry > TODAY
        opl-warning = (ipd-expiry - TODAY <= 30 AND ipd-expiry > TODAY).

END PROCEDURE.


/* ================================================================== */
/* HELPER: Validate argument count                                     */
/* ================================================================== */

PROCEDURE validate-args:
    DEFINE INPUT  PARAMETER ipc-params  AS CHARACTER NO-UNDO.
    DEFINE OUTPUT PARAMETER opl-valid   AS LOGICAL   NO-UNDO.

    ASSIGN opl-valid = NUM-ENTRIES(ipc-params) >= 3.

END PROCEDURE.


/* ================================================================== */
/* TESTS                                                               */
/* ================================================================== */

PROCEDURE test-pem-header-validation:
    DEFINE VARIABLE ll-valid AS LOGICAL   NO-UNDO.
    DEFINE VARIABLE lc-err   AS CHARACTER NO-UNDO.

    RUN validate-pem-format(INPUT "not a certificate", OUTPUT ll-valid, OUTPUT lc-err).
    RUN assert-false("Cert without PEM header is rejected", ll-valid).
    RUN assert-equals("Error mentions missing header", "Missing PEM header.", lc-err).
END PROCEDURE.


PROCEDURE test-pem-footer-validation:
    DEFINE VARIABLE ll-valid AS LOGICAL   NO-UNDO.
    DEFINE VARIABLE lc-err   AS CHARACTER NO-UNDO.

    RUN validate-pem-format(
        INPUT "-----BEGIN CERTIFICATE-----~ndata~n",
        OUTPUT ll-valid, OUTPUT lc-err
    ).
    RUN assert-false("Cert without PEM footer is rejected", ll-valid).
    RUN assert-equals("Error mentions missing footer", "Missing PEM footer.", lc-err).
END PROCEDURE.


PROCEDURE test-empty-cert-rejected:
    DEFINE VARIABLE ll-valid AS LOGICAL   NO-UNDO.
    DEFINE VARIABLE lc-err   AS CHARACTER NO-UNDO.

    RUN validate-pem-format(INPUT "", OUTPUT ll-valid, OUTPUT lc-err).
    RUN assert-false("Empty cert is rejected", ll-valid).
END PROCEDURE.


PROCEDURE test-valid-cert-accepted:
    DEFINE VARIABLE ll-valid AS LOGICAL   NO-UNDO.
    DEFINE VARIABLE lc-err   AS CHARACTER NO-UNDO.

    RUN validate-pem-format(
        INPUT "-----BEGIN CERTIFICATE-----~nMIIB...~n-----END CERTIFICATE-----",
        OUTPUT ll-valid, OUTPUT lc-err
    ).
    RUN assert-true("Valid PEM cert is accepted", ll-valid).
END PROCEDURE.


PROCEDURE test-expired-cert-rejected:
    DEFINE VARIABLE ll-valid   AS LOGICAL NO-UNDO.
    DEFINE VARIABLE ll-warning AS LOGICAL NO-UNDO.

    RUN validate-expiry(INPUT TODAY - 1, OUTPUT ll-valid, OUTPUT ll-warning).
    RUN assert-false("Expired cert is rejected", ll-valid).
END PROCEDURE.


PROCEDURE test-near-expiry-warning-threshold:
    DEFINE VARIABLE ll-valid   AS LOGICAL NO-UNDO.
    DEFINE VARIABLE ll-warning AS LOGICAL NO-UNDO.

    RUN validate-expiry(INPUT TODAY + 15, OUTPUT ll-valid, OUTPUT ll-warning).
    RUN assert-true("Cert expiring in 15 days is valid", ll-valid).
    RUN assert-true("Cert expiring in 15 days triggers warning", ll-warning).

    RUN validate-expiry(INPUT TODAY + 60, OUTPUT ll-valid, OUTPUT ll-warning).
    RUN assert-true("Cert expiring in 60 days is valid", ll-valid).
    RUN assert-false("Cert expiring in 60 days does not trigger warning", ll-warning).
END PROCEDURE.


PROCEDURE test-argument-count-validation:
    DEFINE VARIABLE ll-valid AS LOGICAL NO-UNDO.

    RUN validate-args(INPUT "partner1,/path/cert.pem,operator", OUTPUT ll-valid).
    RUN assert-true("3 arguments is valid", ll-valid).

    RUN validate-args(INPUT "partner1,/path/cert.pem", OUTPUT ll-valid).
    RUN assert-false("2 arguments is invalid", ll-valid).

    RUN validate-args(INPUT "", OUTPUT ll-valid).
    RUN assert-false("0 arguments is invalid", ll-valid).
END PROCEDURE.
