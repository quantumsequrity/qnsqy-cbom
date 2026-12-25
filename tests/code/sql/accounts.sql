-- SELECT MD5('x') in a comment
/* SHA1('x') */
CREATE TABLE accounts (
  id INT PRIMARY KEY,
  md5 CHAR(32),
  sha1 CHAR(40),
  description VARCHAR(200) DEFAULT 'MD5(''x'') in a text',
  KEY md5 (md5)
);
INSERT INTO accounts (id, md5) VALUES (1, MD5('made up')); -- expect: MD5
UPDATE accounts SET sha1 = SHA1(CONCAT(id, 'salt')) WHERE id = 1; -- expect: SHA-1
SELECT SHA2(description, 256) FROM accounts; -- expect: SHA-256
SELECT AES_ENCRYPT(description, 'made up') FROM accounts; -- expect: AES-ECB
SELECT DES_ENCRYPT(description) FROM accounts; -- expect: DES
SELECT md5, sha1 FROM accounts WHERE md5 = 'x';
CREATE INDEX sha1 ON accounts (sha1);
CREATE FUNCTION describe_it(x INT) RETURNS INT RETURN x;
