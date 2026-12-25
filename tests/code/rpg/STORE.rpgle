**free
// The cryptographic services of IBM i. Qc3EncryptData(x) in a comment.
ctl-opt dftactgrp(*no);

dcl-c AES 22;
dcl-s text varchar(200) inz('Qc3EncryptData(clear : 8)');
dcl-s kindOfHash int(10);

dcl-ds oldCipher qualified;
  kind int(10) inz(20);
  blockLength int(10) inz(8);
  mode char(1) inz('0');
  pad char(1) inz('0');
end-ds;

dcl-ds newCipher qualified;
  kind int(10);
  blockLength int(10) inz(16);
  mode char(1);
end-ds;

dcl-ds hashKind qualified;
  kind int(10) inz(1);
end-ds;

dcl-ds openKind qualified;
  kind int(10);
end-ds;

dcl-pr encryptData extproc('Qc3EncryptData');
  clear char(65535) options(*varsize) const;
  clearLength int(10) const;
  clearFormat char(8) const;
  description char(256) options(*varsize) const;
  descriptionFormat char(8) const;
end-pr;

dcl-pr Qc3CalculateHash extproc(*dclcase);
  data char(65535) options(*varsize) const;
  length int(10) const;
end-pr;

dcl-pr makeKey extpgm('QC3GENSK');
  keyType int(10) const;
  keySize int(10) const;
end-pr;

encryptData(text : %len(text) : 'DATA0100' : oldCipher : 'ALGD0200' : key : 'KEYD0200' : '0' : ' ' : out : 256 : given : error); // expect: DES-ECB

newCipher.kind = AES;
newCipher.mode = '1';
encryptData(text : %len(text) : 'DATA0100' : // expect: AES-CBC
            newCipher : 'ALGD0200' : key : 'KEYD0200' :
            '0' : ' ' : out : 256 : given : error);

Qc3CalculateHash(text : %len(text) : 'DATA0100' : hashKind : 'ALGD0500' : '0' : ' ' : sum : error); // expect: MD5
openKind.kind = kindOfHash;
Qc3CalculateHash(text : %len(text) : 'DATA0100' : openKind : 'ALGD0500' : '0' : ' ' : sum : error); // expect: Unknown (chosen at run time)
makeKey(21 : 24 : '1' : '0' : key : 'KEYD0200' : '0' : ' ' : out : error); // expect: 3DES
return;
