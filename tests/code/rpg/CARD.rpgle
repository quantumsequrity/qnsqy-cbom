     H DFTACTGRP(*NO)
      * CALLP Qc3EncryptData(Text) in a comment
     D EncryptData     PR                  ExtProc('Qc3EncryptData')
     D   Clear                    65535A   Options(*Varsize) Const
     D   ClearLen                    10I 0 Const
     D   ClearFmt                     8A   Const
     D   AlgDesc                    256A   Options(*Varsize) Const
     D   AlgFmt                       8A   Const
     D CalcHash        PR                  ExtPgm('QC3CALHA')
     D   Data                     65535A   Options(*Varsize)
     D   DataLen                     10I 0
     D OneWayHash      PR                  ExtProc('CSNBOWH')
     D   ReturnCode                  10I 0
     D Rc2Desc         DS                  Qualified
     D   Kind                        10I 0 Inz(23)
     D   BlockLen                    10I 0 Inz(8)
     D   Mode                         1A   Inz('1')
     D HashDesc        DS
     D   HashKind                    10I 0 Inz(2)
     D Rules           S              8A   Inz('MD5')
     D Text            S            100A   Inz('CALLP Qc3EncryptData(X)')
     C                   CallP     EncryptData(Text:TextLen:'DATA0100':         expect: RC2-CBC
     C                             Rc2Desc:'ALGD0200':KeyCtx:'KEYD0100':
     C                             '0':' ':Out:256:Given:Error)
     C* CallP EncryptData(Text) in a comment
      /free
       CalcHash(Text : TextLen : 'DATA0100' : HashDesc : 'ALGD0500' : '0');     // expect: SHA-1
      /end-free
     C                   CALL      'QC3CALHA'                                   expect: SHA-1
     C                   PARM                    Text
     C                   PARM                    TextLen
     C                   PARM      'DATA0100'    DataFmt
     C                   PARM                    HashDesc
     C                   PARM      'ALGD0500'    HashFmt
     C                   CALLP     OneWayHash(Rc:Rs:ExL:ExD:Count:Rules)        expect: MD5
     C                   SETON                                        LR
