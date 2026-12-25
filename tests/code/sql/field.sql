DELIMITER //
CREATE PROCEDURE login(IN name VARCHAR(50), IN password VARCHAR(50))
BEGIN
  DECLARE md5 INT;
  SELECT id FROM users WHERE user = name AND pass = md5(concat(password, 'x')); -- expect: MD5
  SELECT sha2(password, 512), "sha1(x)", `sha1` FROM users u JOIN sha1 (id); # expect: SHA-512
  SET @sum = Sha(password); -- expect: SHA-1
  SET PASSWORD FOR 'a'@'b' = OLD_PASSWORD('made up'); -- expect: Unknown (OLD_PASSWORD (MySQL))
END //
SELECT HASHBYTES('MD5', name) FROM users; -- expect: MD5
