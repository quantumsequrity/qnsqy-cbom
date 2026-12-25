/* REXX: the services of ICSF. address linkpgm "CSNBDEC rc rs" in a comment. */
parse arg kind
rule_count = '00000001'x
hash_rules = 'SHA-1   '
address linkpgm "CSNBOWH" ,                                    /* expect: SHA-1 */
        "rc rs exit_length exit_data rule_count hash_rules" ,
        "text_length text chain_length chain hash_length hash"

enc_rules = 'CUSP    '
address linkpgm "CSNBENC rc rs exl exd key_id length text iv one enc_rules pad cv out" /* expect: Unknown (DES or 3DES in CBC mode by the length of the key) */

rules = left('AES', 8) || left('ECB', 8) || left('KEY-CLR', 8)
address linkpgm 'CSNBSYE' 'rc' 'rs' 'exl' 'exd' 'rule_count' 'rules' 'kl' 'key'        /* expect: AES-ECB */

address linkpgm
"CSNBOWH rc rs exl exd rule_count kind length text cl chain hl hash"                   /* expect: Unknown (chosen at run time) */
if rc <> 0 then say "CSNBENC failed with" rc
exit
