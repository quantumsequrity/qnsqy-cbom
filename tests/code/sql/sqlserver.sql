/* CREATE SYMMETRIC KEY OldKey WITH ALGORITHM = DES */
CREATE MASTER KEY ENCRYPTION BY PASSWORD = 'made up, no password';
GO
CREATE CERTIFICATE CardCert WITH SUBJECT = 'Card numbers', EXPIRY_DATE = '20301231'; -- expect: RSA
CREATE CERTIFICATE OtherCert FROM FILE = 'c:\certs\other.cer';
CREATE ASYMMETRIC KEY SalesKey WITH ALGORITHM = RSA_1024 ENCRYPTION BY PASSWORD = 'made up'; -- expect: RSA-1024
GO
CREATE SYMMETRIC KEY CardKey
    WITH ALGORITHM = TRIPLE_DES -- expect: 3DES
    ENCRYPTION BY CERTIFICATE CardCert;
CREATE SYMMETRIC KEY [New Key] WITH KEY_SOURCE = 'made up words', ALGORITHM = AES_256, IDENTITY_VALUE = 'more words' ENCRYPTION BY CERTIFICATE CardCert; -- expect: AES-256
CREATE SYMMETRIC KEY #Temporary WITH ALGORITHM = RC4_128 ENCRYPTION BY PASSWORD = 'made up'; -- expect: RC4-128
CREATE SYMMETRIC KEY Misnamed WITH ALGORITHM = DESX ENCRYPTION BY CERTIFICATE CardCert; -- expect: 3DES
CREATE DATABASE ENCRYPTION KEY WITH ALGORITHM = AES_128 ENCRYPTION BY SERVER CERTIFICATE TdeCert; -- expect: AES-128
GO
OPEN SYMMETRIC KEY CardKey DECRYPTION BY CERTIFICATE CardCert;
UPDATE Cards SET Sealed = EncryptByKey(Key_GUID('CardKey'), Number); -- expect: Unknown (the algorithm of a symmetric key of the database)
UPDATE Cards SET Sealed = ENCRYPTBYPASSPHRASE('made up', Number); -- expect: Unknown (3DES or AES-256 by the version of the server)
UPDATE Cards SET Sealed = EncryptByCert(Cert_ID('CardCert'), Number); -- expect: RSA
UPDATE Cards SET Mark = SignByAsymKey(AsymKey_ID('SalesKey'), Number, N'made up'); -- expect: RSA
SELECT HASHBYTES('SHA2_512', Number), HASHBYTES(N'md2', Number) FROM Cards; -- expect: SHA-512, MD2
DECLARE @kind nvarchar(20) = (SELECT TOP 1 kind FROM Settings);
SELECT HASHBYTES(@kind, Number) FROM Cards; -- expect: Unknown (chosen at run time)
ALTER VIEW Listing AS SELECT 'HASHBYTES(''MD4'', x)' AS Example;
