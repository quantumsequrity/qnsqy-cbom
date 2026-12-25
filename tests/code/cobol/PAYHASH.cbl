       IDENTIFICATION DIVISION.
       PROGRAM-ID. PAYHASH.
      * CALL "MD5" IN A COMMENT IS NO CALL.
       ENVIRONMENT DIVISION.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-DESCRIPTION       PIC X(40) VALUE "CALL MD5 OF THE FILE".
       01  WS-AES-TABLE         PIC X(16).
       01  WS-CONTEXT           PIC X(200).
       PROCEDURE DIVISION.
       MAIN-PARA.
           CALL "MD5_Init" USING WS-CONTEXT.                            *> expect: MD5
           CALL "MD5_Update" USING WS-CONTEXT WS-AES-TABLE.
           CALL "DES_ecb_encrypt" USING WS-AES-TABLE WS-CONTEXT.        *> expect: DES-ECB
           CALL 'SHA1' USING WS-CONTEXT.                                *> expect: SHA-1
           DISPLAY 'CALL "RC4"'.
           PERFORM MD5-PARA.
           STOP RUN.
       MD5-PARA.
           MOVE "SHA1" TO WS-DESCRIPTION.
