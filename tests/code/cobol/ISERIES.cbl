       IDENTIFICATION DIVISION.
       PROGRAM-ID. ISERIES.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  ALG-HASH.
           05  HASH-NUMBER          PIC 9(8) BINARY VALUE 3.
       01  ALG-CIPHER.
           05  CIPHER-NUMBER        PIC 9(8) BINARY.
           05  BLOCK-LENGTH         PIC 9(8) BINARY.
           05  CIPHER-MODE          PIC X.
           05  PAD-OPTION           PIC X.
           05  PAD-CHARACTER        PIC X.
           05  FILLER               PIC X.
           05  MAC-LENGTH           PIC 9(8) BINARY VALUE 0.
           05  KEY-SIZE             PIC 9(8) BINARY VALUE 0.
           05  START-VALUE          PIC X(32).
       01  ALG-SIGN.
           05  SIGN-NUMBER          PIC 9(8) BINARY VALUE 50.
           05  SIGN-FORMAT          PIC X    VALUE '1'.
           05  FILLER               PIC XXX  VALUE LOW-VALUES.
           05  SIGN-HASH            PIC 9(8) BINARY VALUE 2.
       01  FORMAT-NAME              PIC X(8).
       01  KEY-TYPE                 PIC 9(8) BINARY VALUE 22.
       01  KEY-BYTES                PIC 9(8) BINARY VALUE 32.
       01  D                        PIC X(200).
       01  N                        PIC 9(8) BINARY.
       PROCEDURE DIVISION.
       MAIN-PARA.
           CALL 'QC3CALHA' USING D N 'DATA0100' ALG-HASH 'ALGD0500'     *> expect: SHA-256
               '0' ' ' D N.
           MOVE 21 TO CIPHER-NUMBER.
           MOVE 8 TO BLOCK-LENGTH.
           MOVE '1' TO CIPHER-MODE.
           MOVE 'ALGD0200' TO FORMAT-NAME.
           CALL 'QC3ENCDT' USING D N 'DATA0100' ALG-CIPHER FORMAT-NAME  *> expect: 3DES-CBC
               D 'KEYD0200' '0' ' ' D N N N.
           CALL PROCEDURE 'Qc3CalculateSignature' USING D N 'DATA0100'  *> expect: RSA-PKCS1-1.5-SHA-1
               ALG-SIGN 'ALGD0400' D 'KEYD0100' '0' ' ' D N N N.
           CALL 'QC3GENSK' USING KEY-TYPE KEY-BYTES '0' '0' D D '0'     *> expect: AES-256
               ' ' D N N N.
           CALL 'QC3GENDK' USING D N '0' ' ' D D N N N.                 *> expect: FFDH
           CALL 'QC3GENRN' USING D N '0' '0' N.
       OTHER-PARA.
           ACCEPT CIPHER-NUMBER.
           CALL 'QC3DECDT' USING D N D 'ALGD0200' D 'KEYD0200'          *> expect: Unknown (DES or 3DES or AES or RC2 by the algorithm description)
               '0' ' ' D N N N.
           GOBACK.
