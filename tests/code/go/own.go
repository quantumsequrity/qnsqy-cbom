package own

import "example.com/project/md5"

func use(des cipherMaker, aes table) {
	md5.New()
	des.NewCipher(nil)
	aes.NewCipher(nil)
}
