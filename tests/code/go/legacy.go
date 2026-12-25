package legacy

import (
	"crypto/aes"
	"crypto/des"
	"crypto/elliptic"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	legacysha "crypto/sha1"
	"crypto/sha256"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/pbkdf2"
)

// md5.New() in a comment is no call.
const description = `md5.New() in a text`

var aesTable = [4]int{1, 2, 3, 4}

func hashes(data []byte) []byte {
	h := md5.New() // expect: MD5
	h.Write(data)
	sum := legacysha.Sum(data) // expect: SHA-1
	other := sha256.Sum256(data) // expect: SHA-256
	return append(h.Sum(nil), append(sum[:], other[:]...)...)
}

func ciphers(key []byte) error {
	if _, err := des.NewCipher(key); err != nil { // expect: DES
		return err
	}
	if _, err := des.NewTripleDESCipher(key); err != nil { // expect: 3DES
		return err
	}
	if _, err := rc4.NewCipher(key); err != nil { // expect: RC4
		return err
	}
	_, err := aes.NewCipher(key) // expect: AES
	return err
}

func tags(key []byte) {
	hmac.New(md5.New, key) // expect: HMAC-MD5
	hmac.New(sha256.New, key) // expect: HMAC-SHA-256
}

func keys() {
	rsa.GenerateKey(rand.Reader, 1024) // expect: RSA-1024
	ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // expect: ECDSA-P-256
}

func passwords(password, salt []byte) {
	bcrypt.GenerateFromPassword(password, 10) // expect: bcrypt
	pbkdf2.Key(password, salt, 4096, 32, legacysha.New) // expect: PBKDF2-SHA-1
}

type store struct{ md5 string }

func (s store) New() string { return s.md5 }

func traps(s store) {
	s.New()
	println("rc4.NewCipher(key)", s.md5)
}
