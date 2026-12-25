# Samples of program code

Small programs in every language that the tool reads, written for this test.
A line that calls cryptography says in a comment at its end what the tool has
to find there: `expect: MD5`, or `expect: DES-ECB, HMAC-SHA1` for two. A line
without such a comment has to give nothing, and many of these are traps: a
call in a comment or in a text, a function of the program's own with a known
name, a word such as `description` or `aes_table`.

`not-seen: MD5` marks a call that the tool is known not to find, because its
algorithm stands behind a macro, a wrapper or a name put together at run time.
It counts as missed.

`tests/code_calls.rs` reads the samples and prints precision and recall for
each language on its own. The keys and passwords in them are made up.
