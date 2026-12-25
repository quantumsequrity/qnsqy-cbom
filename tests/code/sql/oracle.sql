-- DBMS_CRYPTO.ENCRYPT_DES in a comment
CREATE OR REPLACE PACKAGE BODY card_store AS
  c_card_type CONSTANT PLS_INTEGER :=
      DBMS_CRYPTO.ENCRYPT_AES256 + DBMS_CRYPTO.CHAIN_CBC + DBMS_CRYPTO.PAD_PKCS5;
  g_note VARCHAR2(80) := 'DBMS_CRYPTO.HASH(x, DBMS_CRYPTO.HASH_MD4)';

  FUNCTION seal(p_card IN VARCHAR2, p_key IN RAW) RETURN RAW IS
    l_out RAW(2000);
  BEGIN
    l_out := DBMS_CRYPTO.ENCRYPT( -- expect: AES-256-CBC
        src => UTL_I18N.STRING_TO_RAW(p_card, 'AL32UTF8'),
        typ => c_card_type,
        key => p_key);
    RETURN l_out;
  END seal;

  FUNCTION seal_old(p_card IN RAW, p_key IN RAW) RETURN RAW IS
  BEGIN
    RETURN dbms_crypto.encrypt(p_card, dbms_crypto.encrypt_des + dbms_crypto.chain_ecb + dbms_crypto.pad_zero, p_key); -- expect: DES-ECB
  END;

  FUNCTION mark(p_text IN CLOB, p_key IN RAW) RETURN RAW IS
    l_kind PLS_INTEGER;
  BEGIN
    IF p_key IS NULL THEN
      RETURN SYS.DBMS_CRYPTO.HASH(p_text, SYS.DBMS_CRYPTO.HASH_SH1); -- expect: SHA-1
    END IF;
    IF LENGTH(p_text) > 100 THEN
      RETURN DBMS_CRYPTO.MAC(p_text, DBMS_CRYPTO.HMAC_SH256, p_key); -- expect: HMAC-SHA-256
    END IF;
    SELECT kind INTO l_kind FROM settings WHERE id = 1;
    RETURN DBMS_CRYPTO.HASH(p_text, l_kind); -- expect: Unknown (chosen at run time)
  END mark;

  PROCEDURE older(p_text IN VARCHAR2, p_key IN VARCHAR2, p_out OUT VARCHAR2) IS
    l_sum VARCHAR2(32);
  BEGIN
    DBMS_OBFUSCATION_TOOLKIT.DESENCRYPT(input_string => p_text, key_string => p_key, encrypted_string => p_out); -- expect: DES
    DBMS_OBFUSCATION_TOOLKIT.DES3Decrypt(input_string => p_out, key_string => p_key, decrypted_string => p_out); -- expect: 3DES-CBC
    l_sum := DBMS_OBFUSCATION_TOOLKIT.MD5(input_string => p_text); -- expect: MD5
  END older;
END card_store;
/
SELECT RAWTOHEX(DBMS_CRYPTO.HASH(UTL_RAW.CAST_TO_RAW('made up'), 2)) FROM dual; -- expect: Unknown (type 2 of DBMS_CRYPTO)
