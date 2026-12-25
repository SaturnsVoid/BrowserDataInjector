// Package cryptoutil implements the browser-compatible encryption schemes the
// injector uses so generated secrets are decryptable exactly as a stealer
// would decrypt real data.
package cryptoutil

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"fmt"
)

// ---------------------------------------------------------------------------
// Chromium
// ---------------------------------------------------------------------------

// LinuxChromiumKey derives the legacy Linux Chromium key: PBKDF2-HMAC-SHA1
// over the hard-coded "peanuts"/"saltysalt" pair, 1 iteration, 16 bytes.
func LinuxChromiumKey() ([]byte, error) {
	return pbkdf2.Key(sha1.New, "peanuts", []byte("saltysalt"), 1, 16)
}

// linuxIV is the fixed IV Chromium uses on Linux ("16 spaces").
var linuxIV = []byte("                ")

// ChromiumCBCEncrypt encrypts plaintext with Chromium's legacy AES-128-CBC
// scheme and returns "v10" || ciphertext (no IV: the fixed 16-space IV is
// implied by the scheme and known to every reader).
func ChromiumCBCEncrypt(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	pad := aes.BlockSize - len(plaintext)%aes.BlockSize
	pt := make([]byte, len(plaintext)+pad)
	copy(pt, plaintext)
	for i := len(plaintext); i < len(pt); i++ {
		pt[i] = byte(pad)
	}
	out := make([]byte, 3+len(pt))
	copy(out, "v10")
	cipher.NewCBCEncrypter(block, linuxIV).CryptBlocks(out[3:], pt)
	return out, nil
}

// ChromiumGCMEncrypt encrypts plaintext with AES-256-GCM (Chromium v80+ on
// Windows) and returns "v10" || nonce(12) || ciphertext || tag(16).
func ChromiumGCMEncrypt(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte("v10"), nonce...)
	return gcm.Seal(out, nonce, plaintext, nil), nil
}

// CookiePlaintext builds the Chrome cookie plaintext: for DB schema >= 24 the
// encrypted value is SHA256(host_key) || value.
func CookiePlaintext(host, value string) []byte {
	h := sha256.Sum256([]byte(host))
	return append(h[:], []byte(value)...)
}

// ---------------------------------------------------------------------------
// Firefox NSS PBE
// ---------------------------------------------------------------------------

// OIDs used by Firefox/NSS.
var (
	OIDPBEWithSHA1And3DES = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 5, 1, 3}
	OIDPBES2              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	OIDPBKDF2             = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	OIDHMACWithSHA256     = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	OIDAES256CBC          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	OIDDESEDE3CBC         = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
)

// pbeParams is the AlgorithmIdentifier parameter shape for the legacy
// PBE-SHA1-3DES blob: SEQUENCE { OCTET STRING salt, INTEGER iterations }.
type pbeParams struct {
	Salt []byte
	Iter int
}

// pbeBlob is the outer container used by key4.db values:
// SEQUENCE { SEQUENCE { OID, params }, OCTET STRING ciphertext }.
type pbeBlob struct {
	Algorithm struct {
		Type   asn1.ObjectIdentifier
		Params asn1.RawValue
	}
	Ciphertext []byte
}

// FirefoxMasterKeyLen is the AES-256 master key size used by modern Firefox.
const FirefoxMasterKeyLen = 32

// DeriveFirefox3DESKey derives the 24-byte 3DES key and 8-byte IV from the
// global salt, master password and entry salt, following NSS's PBE scheme.
func DeriveFirefox3DESKey(globalSalt, masterPassword, entrySalt []byte) (key, iv []byte) {
	hp := sha1.Sum(append(append([]byte{}, globalSalt...), masterPassword...))
	pes := make([]byte, 20)
	copy(pes, entrySalt)
	chp := sha1.Sum(append(append([]byte{}, hp[:]...), entrySalt...))
	k1 := hmacSHA1(chp[:], append(append([]byte{}, pes...), entrySalt...))
	tk := hmacSHA1(chp[:], pes)
	k2 := hmacSHA1(chp[:], append(append([]byte{}, tk...), entrySalt...))
	k := append(k1, k2...)
	return k[:24], k[len(k)-8:]
}

func hmacSHA1(key, msg []byte) []byte {
	m := hmac.New(sha1.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

// FirefoxPBEEncryptLegacy encrypts data with PBE-SHA1-3DES and returns the DER
// blob stored in key4.db. Used for the "password-check" and master-key rows.
func FirefoxPBEEncryptLegacy(globalSalt, masterPassword, entrySalt, data []byte) ([]byte, error) {
	key, iv := DeriveFirefox3DESKey(globalSalt, masterPassword, entrySalt)
	block, err := des.NewTripleDESCipher(key)
	if err != nil {
		return nil, err
	}
	pad := des.BlockSize - len(data)%des.BlockSize
	pt := make([]byte, len(data)+pad)
	copy(pt, data)
	for i := len(data); i < len(pt); i++ {
		pt[i] = byte(pad)
	}
	ct := make([]byte, len(pt))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, pt)

	paramsDER, err := asn1.Marshal(pbeParams{Salt: entrySalt, Iter: 1})
	if err != nil {
		return nil, err
	}
	algDER, err := asn1.Marshal(struct {
		Type   asn1.ObjectIdentifier
		Params asn1.RawValue
	}{OIDPBEWithSHA1And3DES, asn1.RawValue{FullBytes: paramsDER}})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct {
		Algorithm  asn1.RawValue
		Ciphertext []byte
	}{asn1.RawValue{FullBytes: algDER}, ct})
}

// pbkdf2SHA256 implements PBKDF2-HMAC-SHA256 with the given iteration count.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) ([]byte, error) {
	return pbkdf2.Key(sha256.New, string(password), salt, iter, keyLen)
}

// FirefoxPBES2Encrypt encrypts data with PBES2 (PBKDF2-HMAC-SHA256 +
// AES-256-CBC), the modern key4.db scheme.
func FirefoxPBES2Encrypt(globalSalt, masterPassword, entrySalt, data []byte) ([]byte, error) {
	hp := sha1.Sum(append(append([]byte{}, globalSalt...), masterPassword...))
	// NSS encrypts key material with a single PBKDF2 iteration and stores the
	// iteration count in the blob, so readers (and stealers) parameterise from
	// the blob. Use 1 to match what Firefox itself writes.
	iter := 1
	key, err := pbkdf2SHA256(hp[:], entrySalt, iter, 32)
	if err != nil {
		return nil, err
	}
	// NSS derives the AES IV for these PBE blobs as the fixed prefix 0x04 0x0e
	// followed by 14 random bytes, and stores only the trailing 14 bytes in the
	// OCTET STRING. Readers (lclevy/firepwd) prepend 0x04 0x0e back, so the
	// leading two bytes of the real IV cannot be random.
	iv := make([]byte, 16)
	iv[0], iv[1] = 0x04, 0x0e
	if _, err := rand.Read(iv[2:]); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	pad := aes.BlockSize - len(data)%aes.BlockSize
	pt := make([]byte, len(data)+pad)
	copy(pt, data)
	for i := len(data); i < len(pt); i++ {
		pt[i] = byte(pad)
	}
	ct := make([]byte, len(pt))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, pt)

	// NSS stores the 16-byte AES IV as an OCTET STRING whose *content* omits
	// the leading two bytes (0x04, 0x0e) and readers prepend them back. Mirror
	// that quirk so NSS and existing Firefox stealers can decrypt the blob.
	ivStored := iv[2:]

	// Build the PBES2 AlgorithmIdentifier by hand: encoding/asn1 cannot nest
	// optional explicit tags cleanly here.
	pbkdf2Params, err := asn1.Marshal(struct {
		Salt   []byte
		Iter   int
		KeyLen int
		PRF    struct {
			Type asn1.ObjectIdentifier
		}
	}{entrySalt, iter, 32, struct{ Type asn1.ObjectIdentifier }{OIDHMACWithSHA256}})
	if err != nil {
		return nil, err
	}
	pbkdf2Alg, err := asn1.Marshal(struct {
		Type   asn1.ObjectIdentifier
		Params asn1.RawValue
	}{OIDPBKDF2, asn1.RawValue{FullBytes: pbkdf2Params}})
	if err != nil {
		return nil, err
	}
	encAlg, err := asn1.Marshal(struct {
		Type   asn1.ObjectIdentifier
		Params []byte
	}{OIDAES256CBC, ivStored})
	if err != nil {
		return nil, err
	}
	pbes2Params, err := asn1.Marshal(struct {
		KDF    asn1.RawValue
		Cipher asn1.RawValue
	}{asn1.RawValue{FullBytes: pbkdf2Alg}, asn1.RawValue{FullBytes: encAlg}})
	if err != nil {
		return nil, err
	}
	algDER, err := asn1.Marshal(struct {
		Type   asn1.ObjectIdentifier
		Params asn1.RawValue
	}{OIDPBES2, asn1.RawValue{FullBytes: pbes2Params}})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct {
		Algorithm  asn1.RawValue
		Ciphertext []byte
	}{asn1.RawValue{FullBytes: algDER}, ct})
}

// ---------------------------------------------------------------------------
// Firefox login blob (base64 DER in logins.json)
// ---------------------------------------------------------------------------

// FirefoxLoginKeyID is the 16-byte CKA_ID used for the encrypted-login key.
var FirefoxLoginKeyID = []byte{
	0xf8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
}

// FirefoxLoginEncrypt encrypts a single login field (username or password)
// with AES-CBC using the 32-byte master key. The result is the DER blob that
// gets base64-encoded into logins.json.
func FirefoxLoginEncrypt(masterKey, plaintext []byte) ([]byte, error) {
	if len(masterKey) != FirefoxMasterKeyLen {
		return nil, fmt.Errorf("firefox master key must be %d bytes, got %d", FirefoxMasterKeyLen, len(masterKey))
	}
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	pad := aes.BlockSize - len(plaintext)%aes.BlockSize
	pt := make([]byte, len(plaintext)+pad)
	copy(pt, plaintext)
	for i := len(plaintext); i < len(pt); i++ {
		pt[i] = byte(pad)
	}
	ct := make([]byte, len(pt))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, pt)

	algDER, err := asn1.Marshal(struct {
		Type asn1.ObjectIdentifier
		IV   []byte
	}{OIDAES256CBC, iv})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct {
		KeyID      []byte
		Algorithm  asn1.RawValue
		Ciphertext []byte
	}{FirefoxLoginKeyID, asn1.RawValue{FullBytes: algDER}, ct})
}

// FirefoxCheckPasswordEncrypt produces the "password-check\x02\x02" plaintext
// encrypted with the legacy PBE, as stored in metaData item2.
func FirefoxCheckPasswordEncrypt(globalSalt, masterPassword, entrySalt []byte) ([]byte, error) {
	plaintext := []byte("password-check\x02\x02")
	return FirefoxPBEEncryptLegacy(globalSalt, masterPassword, entrySalt, plaintext)
}

// ErrUnsupported is returned when an encryption mode is not available.
var ErrUnsupported = errors.New("unsupported encryption mode")
