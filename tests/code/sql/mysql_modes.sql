SET block_encryption_mode = 'aes-256-cbc'; -- expect: AES-256-CBC
SET SESSION block_encryption_mode='aes-128-ecb'; -- expect: AES-128-ECB
SELECT @@block_encryption_mode;
INSERT INTO t VALUES (AES_ENCRYPT('text', UNHEX(SHA2('made up', 0)), RANDOM_BYTES(16))); -- expect: AES-128-ECB, SHA-256
SELECT AES_DECRYPT(c, 'made up') FROM t; -- expect: AES-128-ECB
SELECT SHA2(c, 224), TO_BASE64(c) FROM t; -- expect: SHA-224
