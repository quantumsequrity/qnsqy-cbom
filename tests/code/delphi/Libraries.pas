unit Libraries;

{ TIdHashMessageDigest4.Create in a comment }
interface

uses
  Classes, SysUtils, IdHashMessageDigest, IdHashSHA, IdHMACMD5, IdHMACSHA1,
  DCPcrypt2, DCPblockciphers, DCPrijndael, DCPdes, DCPblowfish, DCPrc4, DCPsha1, DCPmd5,
  LbCipher, LbClass, LbString, LbRSA, LbAsym, uTPLb_Codec, uTPLb_Hash, uTPLb_Constants;

type
  TWork = class(TDataModule)
    LbRijndael1: TLbRijndael; // expect: AES
    procedure Sum(const Text: string);
  end;

implementation

const
  Note = 'TIdHashSHA1.Create in a text';

procedure TWork.Sum(const Text: string);
var
  Md5: TIdHashMessageDigest5;
  Mac: TIdHMACSHA256;
  Digest: TMD5Digest;
begin
  Md5 := TIdHashMessageDigest5.Create; // expect: MD5
  try
    WriteLn(Md5.HashStringAsHex(Text));
  finally
    Md5.Free;
  end;
  with TIdHashSHA1.Create do // expect: SHA-1
    Free;
  Mac := TIdHMACSHA256.Create; // expect: HMAC-SHA-256
  Mac.Free;
  HashMD5(Digest, PChar(Text)^, Length(Text)); // expect: MD5
  StringHashSHA1(TSHA1Digest(Digest), Text); // expect: SHA-1
end;

procedure Seal(const Key: string; Input, Output: TStream);
var
  Cipher: TDCP_rijndael;
  Old: TDCP_3des;
  Stream: TDCP_rc4;
begin
  Cipher := TDCP_rijndael.Create(nil); // expect: AES-CTR
  Cipher.InitStr(Key, TDCP_sha1); // expect: SHA-1
  Cipher.CipherMode := cmCTR;
  Cipher.EncryptStream(Input, Output, Input.Size);
  Old := TDCP_3des.Create(nil); // expect: 3DES-ECB
  Old.EncryptECB(Input, Output);
  Stream := TDCP_rc4.Create(nil); // expect: RC4
  Stream.Free;
end;

procedure Strings(const Text: string; var Sealed: string; Key: TKey64; Key128: TKey128);
var
  Rsa: TLbRSA;
begin
  DESEncryptString(Text, Sealed, Key, True); // expect: DES-ECB
  TripleDESEncryptStringCBC(Text, Sealed, Key128, True); // expect: 3DES-CBC
  BFEncryptString(Text, Sealed, Key128, True); // expect: Blowfish-ECB
  RDLEncryptStringCBC(Text, Sealed, Key128, 16, True); // expect: AES-CBC
  EncryptLBC(Context, Block); // expect: Unknown (LBC of LockBox)
  Rsa := TLbRSA.Create(nil); // expect: RSA-1024
  Rsa.KeySize := aks1024;
end;

procedure Three(Codec: TCodec; Hash: THash);
begin
  Codec.StreamCipherId := BlockCipher_ProgId;
  Codec.BlockCipherId := Format(AES_ProgId, [256]); // expect: AES-256-CBC
  Codec.ChainModeId := CBC_ProgId;
  Hash.HashId := SHA1_ProgId; // expect: SHA-1
  Hash.HashId := 'native.hash.MD5'; // expect: MD5
end;

end.
