IDENTIFICATION DIVISION.
PROGRAM-ID. FIELD.
PROCEDURE DIVISION.
    call "SHA256" using by reference ws-in by value 10 by reference ws-out  *> expect: SHA-256
    end-call
    CALL WS-PROGRAM USING WS-IN  *> not-seen: Unknown (chosen at run time)
    MOVE 'EVP_md5' TO WS-PROGRAM
    CALL 'CSNBOWH' USING RC RSN  *> expect: Unknown (chosen at run time)
    GOBACK.
