package field

import (
	"crypto"
	_ "crypto/md5"
	"crypto/rsa"
	xdes "crypto/des"
	"crypto/sha512"
	"hash"

	"golang.org/x/crypto/md4" //nolint:staticcheck
	"golang.org/x/crypto/ripemd160"
)

type hasher struct {
	make func() hash.Hash
}

var hashers = map[string]hasher{
	"md4":    {make: md4.New},       // expect: MD4
	"ripemd": {make: ripemd160.New}, // expect: RIPEMD-160
}

func sign(key *rsa.PrivateKey, digest []byte) ([]byte, error) {
	h := crypto.MD5.New() // expect: MD5
	h.Write(digest)
	return rsa.SignPKCS1v15(nil, key, crypto.SHA1, digest) // expect: RSA-PKCS1-1.5-SHA-1
}

func block(key []byte) {
	c, _ := xdes.NewCipher(key[:8]) // expect: DES
	_ = c
	_ = sha512.New384() // expect: SHA-384
	go func() { _ = "xdes.NewCipher" }()
}
