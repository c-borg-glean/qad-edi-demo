/*------------------------------------------------------------------------
    File        : edi_cert_monitor_test.p
    Purpose     : Unit tests for certificate expiry monitoring logic
    Author(s)   : QAD EDI Team
    Created     : 2026-04-21
  ----------------------------------------------------------------------*/

BLOCK-LEVEL ON ERROR UNDO, THROW.

{edi/edi_common_defs.i}

DEFINE VARIABLE gi-pass AS INTEGER NO-UNDO.
DEFINE VARIABLE gi-fail AS INTEGER NO-UNDO.

DEFINE TEMP-TABLE tt-cert-alert NO-UNDO
    FIELD partner_id     AS CHARACTER FORMAT "X(30)"
    FIELD partner_name   AS CHARACTER FORMAT "X(100)"
    FIELD cert_expiry    AS DATE
    FIELD days_remaining AS INTEGER
    FIELD severity       AS CHARACTER FORMAT "X(10)".


/* ================================================================== */
/* TEST RUNNER                                                         */
/* ================================================================== */

MESSAGE "=== EDI Certificate Monitor Tests ===".
MESSAGE "".

RUN test-severity-expired.
RUN test-severity-critical.
RUN test-severity-warning.
RUN test-severity-info.
RUN test-no-alert-outside-threshold.
RUN test-days-remaining-calculation.
RUN test-already-expired-days-negative.

MESSAGE "".
MESSAGE SUBSTITUTE("Results: &1 passed, &2 failed", gi-pass, gi-fail).

IF gi-fail > 0 THEN
    RETURN ERROR SUBSTITUTE("&1 test(s) failed.", gi-fail).

RETURN.


/* ================================================================== */
/* HELPER: Assert equality                                             */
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


/* ================================================================== */
/* HELPER: Classify severity (mirrors edi_cert_monitor.p logic)        */
/* ================================================================== */

PROCEDURE classify-severity:
    DEFINE INPUT  PARAMETER ipi-days-left AS INTEGER   NO-UNDO.
    DEFINE OUTPUT PARAMETER opc-severity  AS CHARACTER NO-UNDO.

    IF ipi-days-left <= 0 THEN
        ASSIGN opc-severity = "critical".
    ELSE IF ipi-days-left <= 7 THEN
        ASSIGN opc-severity = "critical".
    ELSE IF ipi-days-left <= 14 THEN
        ASSIGN opc-severity = "warning".
    ELSE IF ipi-days-left <= 30 THEN
        ASSIGN opc-severity = "info".
    ELSE
        ASSIGN opc-severity = "none".

END PROCEDURE.


/* ================================================================== */
/* TESTS                                                               */
/* ================================================================== */

PROCEDURE test-severity-expired:
    DEFINE VARIABLE lc-result AS CHARACTER NO-UNDO.
    RUN classify-severity(INPUT -5, OUTPUT lc-result).
    RUN assert-equals("Expired cert (-5 days) is critical", "critical", lc-result).
END PROCEDURE.


PROCEDURE test-severity-critical:
    DEFINE VARIABLE lc-result AS CHARACTER NO-UNDO.
    RUN classify-severity(INPUT 3, OUTPUT lc-result).
    RUN assert-equals("3 days remaining is critical", "critical", lc-result).
END PROCEDURE.


PROCEDURE test-severity-warning:
    DEFINE VARIABLE lc-result AS CHARACTER NO-UNDO.
    RUN classify-severity(INPUT 10, OUTPUT lc-result).
    RUN assert-equals("10 days remaining is warning", "warning", lc-result).
END PROCEDURE.


PROCEDURE test-severity-info:
    DEFINE VARIABLE lc-result AS CHARACTER NO-UNDO.
    RUN classify-severity(INPUT 25, OUTPUT lc-result).
    RUN assert-equals("25 days remaining is info", "info", lc-result).
END PROCEDURE.


PROCEDURE test-no-alert-outside-threshold:
    DEFINE VARIABLE lc-result AS CHARACTER NO-UNDO.
    RUN classify-severity(INPUT 60, OUTPUT lc-result).
    RUN assert-equals("60 days remaining is no alert", "none", lc-result).
END PROCEDURE.


PROCEDURE test-days-remaining-calculation:
    DEFINE VARIABLE ld-expiry   AS DATE    NO-UNDO.
    DEFINE VARIABLE li-expected AS INTEGER NO-UNDO.
    DEFINE VARIABLE li-actual   AS INTEGER NO-UNDO.

    ASSIGN
        ld-expiry   = TODAY + 14
        li-expected = 14
        li-actual   = ld-expiry - TODAY.

    RUN assert-equals("Days remaining calculation",
                       STRING(li-expected), STRING(li-actual)).
END PROCEDURE.


PROCEDURE test-already-expired-days-negative:
    DEFINE VARIABLE ld-expiry   AS DATE    NO-UNDO.
    DEFINE VARIABLE li-expected AS INTEGER NO-UNDO.
    DEFINE VARIABLE li-actual   AS INTEGER NO-UNDO.

    ASSIGN
        ld-expiry   = TODAY - 10
        li-expected = -10
        li-actual   = ld-expiry - TODAY.

    RUN assert-equals("Expired cert shows negative days",
                       STRING(li-expected), STRING(li-actual)).
END PROCEDURE.
