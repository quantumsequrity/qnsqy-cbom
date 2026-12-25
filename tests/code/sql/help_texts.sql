-- Texts as MySQL and MariaDB write them: a backslash stands before a quote.
insert into `help_topic` values (1,'SHA1','Syntax\n------\n\nSHA1(str), SHA(str)\n\nmysql> SELECT SHA1(\'abc\');\n        -> \'a value\'\n','');
insert into `help_topic` values (2,'MD5','Syntax\n------\n\nMD5(str)\n\nmysql> SELECT MD5(\'testing\');\n        -> \'a value\'\n','');
update `users` set `code` = md5('it\'s made up') where `id` = 1; -- expect: MD5
