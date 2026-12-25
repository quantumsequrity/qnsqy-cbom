program Field;
{$APPTYPE CONSOLE}
uses
  SysUtils, IdHashMessageDigest;
type
  THasher = class
    function MD5(const S: string): string;
  end;
function THasher.MD5(const S: string): string;
begin
  Result := S;
end;
var
  H: THasher; Alg: Cardinal;
begin
  H := THasher.Create;
  try
    WriteLn(H.MD5('x'));
    Alg := CALG_SHA1; // expect: SHA-1
    if Alg = CALG_MD5 then Exit;
    with TIdHashMessageDigest5.Create do // expect: MD5
      Free;
  finally
    H.Free;
  end;
end.
