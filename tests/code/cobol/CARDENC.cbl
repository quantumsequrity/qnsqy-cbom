       IDENTIFICATION DIVISION.
       PROGRAM-ID. CARDENC.
       ENVIRONMENT DIVISION.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       77  RETURN-CODE-S            PIC S9(8) COMP.
       77  REASON-CODE-S            PIC S9(8) COMP.
       77  EXIT-LENGTH-S            PIC S9(8) COMP VALUE 0.
       77  EXIT-DATA-S              PIC X(4).
       77  CIPHER-PROCESSING-RULE   PIC X(8)  VALUE 'CUSP    '.
       77  AES-IN-CBC               PIC X(24)
           VALUE 'AES     CBC     KEY-CLR '.
       77  HASH-PROGRAM             PIC X(8)  VALUE 'CSNBOWH'.
       77  RULE-COUNT-S             PIC S9(8) COMP VALUE 1.
       01  RULE-ARRAY-S.
           05  RULE-1               PIC X(8).
           05  RULE-2               PIC X(8).
           05  RULE-3               PIC X(8).
       01  HASH-RULES               PIC X(16).
       01  SIGN-RULE                PIC X(8).
       01  KEY-LENGTH-S             PIC X(8).
       01  KEY-TYPE-1               PIC X(8)  VALUE 'DATA    '.
       01  KEY-TYPE-2               PIC X(8)  VALUE SPACES.
       01  KEY-FORM-S               PIC X(8)  VALUE 'OP      '.
       01  N                        PIC S9(8) COMP.
       01  X                        PIC X(256).
       PROCEDURE DIVISION.
       MAKE-KEY.
           MOVE 'KEYLN24 ' TO KEY-LENGTH-S.
           CALL 'CSNBKGN' USING RETURN-CODE-S REASON-CODE-S             *> expect: 3DES
               EXIT-LENGTH-S EXIT-DATA-S KEY-FORM-S KEY-LENGTH-S
               KEY-TYPE-1 KEY-TYPE-2 X X X X.
       ENCIPHER-OLD.
           MOVE CIPHER-PROCESSING-RULE TO RULE-ARRAY-S.
           CALL "CSNBENC" USING RETURN-CODE-S REASON-CODE-S             *> expect: Unknown (DES or 3DES in CBC mode by the length of the key)
               EXIT-LENGTH-S EXIT-DATA-S X N X X RULE-COUNT-S
               RULE-ARRAY-S X X X.
       ENCIPHER-NEW.
           CALL 'CSNBSYE' USING RETURN-CODE-S REASON-CODE-S             *> expect: AES-CBC
               EXIT-LENGTH-S EXIT-DATA-S RULE-COUNT-S AES-IN-CBC
               N X N X N X N X N X N X N X N X N.
           MOVE 'AES     ' TO RULE-1.
           MOVE 'ECB     ' TO RULE-2.
           MOVE 'KEYIDENT' TO RULE-3.
           CALL 'CSNBSAE' USING RETURN-CODE-S REASON-CODE-S             *> expect: AES-ECB
               EXIT-LENGTH-S EXIT-DATA-S RULE-COUNT-S RULE-ARRAY-S
               N X N X N X N X N X N X N X N X N.
       DECIPHER-OLD.
           MOVE 'DES     CBC     INITIAL ' TO RULE-ARRAY-S.
           CALL 'CSNBSYD' USING RETURN-CODE-S REASON-CODE-S             *> expect: Unknown (DES or 3DES in CBC mode by the length of the key)
               EXIT-LENGTH-S EXIT-DATA-S RULE-COUNT-S RULE-ARRAY-S
               N X N X N X N X N X N X N X N X N.
       HASH-BY-NAME.
           IF N > 100
               MOVE 'SHA-1   ONLY    ' TO HASH-RULES
           ELSE
               MOVE 'SHA-512 ONLY    ' TO HASH-RULES
           END-IF.
           CALL HASH-PROGRAM USING RETURN-CODE-S REASON-CODE-S          *> expect: Unknown (chosen at run time)
               EXIT-LENGTH-S EXIT-DATA-S RULE-COUNT-S HASH-RULES
               N X N X N X.
       SIGN-IT.
           MOVE 'PKCS-1.1' TO SIGN-RULE.
           CALL 'CSNDDSG' USING RETURN-CODE-S REASON-CODE-S             *> expect: RSA-PKCS1-1.5
               EXIT-LENGTH-S EXIT-DATA-S RULE-COUNT-S SIGN-RULE
               N X N X N N X.
           MOVE 'ECDSA' TO SIGN-RULE.
           CALL 'CSNDDSV' USING RETURN-CODE-S REASON-CODE-S             *> expect: ECDSA
               EXIT-LENGTH-S EXIT-DATA-S RULE-COUNT-S SIGN-RULE
               N X N X N X.
           CALL 'CSNDPKE' USING RETURN-CODE-S REASON-CODE-S             *> expect: RSA-PKCS1-1.5
               EXIT-LENGTH-S EXIT-DATA-S RULE-COUNT-S 'PKCS-1.2'
               N X N X N X N X.
           CALL 'CSNBRNG' USING RETURN-CODE-S REASON-CODE-S
               EXIT-LENGTH-S EXIT-DATA-S KEY-FORM-S X.
           DISPLAY 'CALL CSNBOWH FOR MD5'.
           GOBACK.
