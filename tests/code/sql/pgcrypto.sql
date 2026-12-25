-- crypt('x', gen_salt('md5')) in a comment
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE TABLE people (id serial, digest bytea, hmac bytea, pass text);
INSERT INTO people (pass) VALUES (crypt('made up', gen_salt('bf', 8))); -- expect: bcrypt
UPDATE people SET pass = crypt('made up', gen_salt('md5')); -- expect: md5crypt
UPDATE people SET pass = crypt('made up', gen_salt('des')); -- expect: descrypt
UPDATE people SET digest = digest(pass, 'sha224'); -- expect: SHA-224
UPDATE people SET hmac = hmac(pass::bytea, 'made up', 'md5'); -- expect: HMAC-MD5
SELECT encrypt(digest, 'made up', 'bf') FROM people; -- expect: Blowfish-CBC
SELECT decrypt_iv(digest, 'made up', 'made up', 'aes-cfb/pad:none') FROM people; -- expect: AES-CFB
SELECT encrypt(digest, 'made up', 'aes-ecb') FROM people; -- expect: AES-ECB
SELECT pgp_sym_encrypt(pass, 'made up') FROM people; -- expect: AES-128, OpenPGP-S2K-iterated-salted-SHA-1
SELECT pgp_sym_encrypt(pass, 'made up', 'compress-algo=1, cipher-algo=3des') FROM people; -- expect: 3DES, OpenPGP-S2K-iterated-salted-SHA-1
SELECT digest FROM people WHERE digest IS NOT NULL;
SELECT digest(pass, 'sha256'::text) FROM people; -- expect: SHA-256
