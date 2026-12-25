000100 IDENTIFICATION DIVISION.                                         CRD00010
000200 PROGRAM-ID. CARDHASH.                                            CRD00020
000300* HASHES AND CODES WITH THE SERVICES OF THE MAINFRAME.             CRD00030
000400 ENVIRONMENT DIVISION.                                            CRD00040
000500 DATA DIVISION.                                                   CRD00050
000600 WORKING-STORAGE SECTION.                                         CRD00060
000700 01  WS-CRYPTO-PARMS.                                             CRD00070
000800     05  WS-RC               PIC S9(8) COMP.                      CRD00080
000900     05  WS-RSN              PIC S9(8) COMP.                      CRD00090
001000     05  WS-EXIT-LEN         PIC S9(8) COMP VALUE 0.              CRD00100
001100     05  WS-EXIT-DATA        PIC X(4).                            CRD00110
001200     05  WS-RULE-COUNT       PIC S9(8) COMP VALUE 1.              CRD00120
001300 01  WS-HASH-RULE            PIC X(8)  VALUE 'SHA-256 '.          CRD00130
001400 01  WS-OLD-HASH-RULES.                                           CRD00140
001500     05  FILLER              PIC X(8)  VALUE 'MD5     '.          CRD00150
001600     05  FILLER              PIC X(8)  VALUE 'ONLY    '.          CRD00160
001700 01  WS-HMAC-RULES           PIC X(24)                            CRD00170
001800         VALUE 'HMAC    SHA-1   ONLY    '.                        CRD00180
001900 01  WS-MAC-RULES.                                                CRD00190
002000     05  WS-MAC-RULE OCCURS 3 TIMES PIC X(8).                     CRD00200
002100 01  WS-ANY-RULE             PIC X(8).                            CRD00210
002200 01  WS-TEXT-LEN             PIC S9(8) COMP VALUE 80.             CRD00220
002300 01  WS-TEXT                 PIC X(80) VALUE 'RULE SHA-512'.      CRD00230
002400 01  WS-CHAIN-LEN            PIC S9(8) COMP VALUE 128.            CRD00240
002500 01  WS-CHAIN                PIC X(128).                          CRD00250
002600 01  WS-HASH-LEN             PIC S9(8) COMP VALUE 32.             CRD00260
002700 01  WS-HASH                 PIC X(64).                           CRD00270
002800 01  WS-KEY-LEN              PIC S9(8) COMP VALUE 64.             CRD00280
002900 01  WS-KEY                  PIC X(64).                           CRD00290
003000 PROCEDURE DIVISION.                                              CRD00300
003100 MAIN-LINE.                                                       CRD00310
003200     PERFORM HASH-NEW.                                            CRD00320
003300     PERFORM HASH-OLD.                                            CRD00330
003400     PERFORM CODE-HMAC.                                           CRD00340
003500     PERFORM CODE-DES.                                            CRD00350
003600     PERFORM HASH-ANY.                                            CRD00360
003700     GOBACK.                                                      CRD00370
003800 HASH-NEW.                                                        CRD00380
004000     CALL 'CSNBOWH' USING *> expect: SHA-256
004000         WS-RC WS-RSN WS-EXIT-LEN WS-EXIT-DATA                    CRD00400
004100         WS-RULE-COUNT WS-HASH-RULE WS-TEXT-LEN WS-TEXT           CRD00410
004200         WS-CHAIN-LEN WS-CHAIN WS-HASH-LEN WS-HASH.               CRD00420
004300 HASH-OLD.                                                        CRD00430
004400     MOVE 2 TO WS-RULE-COUNT.                                     CRD00440
004600     CALL 'CSNBOWH' USING *> expect: MD5
004700         BY REFERENCE WS-RC WS-RSN WS-EXIT-LEN WS-EXIT-DATA       CRD00470
004800         BY REFERENCE WS-RULE-COUNT WS-OLD-HASH-RULES             CRD00480
004900         WS-TEXT-LEN WS-TEXT                                      CRD00490
005000         WS-CHAIN-LEN WS-CHAIN WS-HASH-LEN WS-HASH                CRD00500
005100     END-CALL.                                                    CRD00510
005200 CODE-HMAC.                                                       CRD00520
005300     MOVE 3 TO WS-RULE-COUNT.                                     CRD00530
005500     CALL 'CSNBHMG' USING *> expect: HMAC-SHA-1
005500         WS-RC, WS-RSN, WS-EXIT-LEN,                              CRD00550
005600         WS-EXIT-DATA, WS-RULE-COUNT, WS-HMAC-RULES,              CRD00560
005700         WS-KEY-LEN, WS-KEY, WS-TEXT-LEN, WS-TEXT,                CRD00570
005800         WS-CHAIN-LEN, WS-CHAIN, WS-HASH-LEN, WS-HASH.            CRD00580
005900 CODE-DES.                                                        CRD00590
006000     MOVE 'TDES-MAC' TO WS-MAC-RULE (1).                          CRD00600
006100     MOVE 'ONLY    ' TO WS-MAC-RULE (2).                          CRD00610
006200     MOVE 'MACLEN8 ' TO WS-MAC-RULE (3).                          CRD00620
006400     CALL 'CSNBMGN' USING *> expect: Unknown (CBC-MAC with 3DES (ISO 16609))
006400         WS-RC WS-RSN WS-EXIT-LEN WS-EXIT-DATA                    CRD00640
006500         WS-KEY WS-TEXT-LEN WS-TEXT WS-RULE-COUNT WS-MAC-RULES    CRD00650
006600         WS-CHAIN WS-HASH.                                        CRD00660
006700 HASH-ANY.                                                        CRD00670
006800     ACCEPT WS-ANY-RULE.                                          CRD00680
007000     CALL 'CSNBOWH' USING *> expect: Unknown (chosen at run time)
007000         WS-RC WS-RSN WS-EXIT-LEN WS-EXIT-DATA                    CRD00700
007100         WS-RULE-COUNT WS-ANY-RULE WS-TEXT-LEN WS-TEXT            CRD00710
007200         WS-CHAIN-LEN WS-CHAIN WS-HASH-LEN WS-HASH.               CRD00720
