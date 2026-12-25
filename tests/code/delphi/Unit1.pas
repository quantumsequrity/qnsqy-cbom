unit Unit1;

{ CryptCreateHash(Provider, CALG_MD5, 0, 0, Hash) in a comment }
interface

uses Windows;

const
  Description = 'MD5_Init(ctx) in a text, it''s no call';

function CryptCreateHash(hProv: Cardinal; Algid: Cardinal; hKey: Cardinal; dwFlags: Cardinal; var phHash: Cardinal): BOOL; stdcall; external 'advapi32.dll';
procedure MD5_Init(var ctx: TMD5Context); cdecl; external 'libeay32.dll';

implementation

function HashOf(Provider: Cardinal): Cardinal;
var
  Hash, Key: Cardinal;
  Context: TMD5Context;
begin
  // MD5_Init(Context)
  CryptCreateHash(Provider, CALG_MD5, 0, 0, Hash); // expect: MD5
  CryptDeriveKey(Provider, CALG_RC4, Hash, 0, Key); // expect: RC4
  MD5_Init(Context); // expect: MD5
  (* EVP_md5() *)
  EVP_DigestInit(@Context, EVP_sha1()); // expect: SHA-1
  AesTable(Description);
  Result := Hash;
end;

procedure AesTable(const Text: string);
begin
  WriteLn(Text, 'CALG_DES');
end;

end.
