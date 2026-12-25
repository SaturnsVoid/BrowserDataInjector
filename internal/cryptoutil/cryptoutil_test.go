package cryptoutil

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"encoding/asn1"
	"testing"
)

func TestLinuxChromiumKey(t *testing.T) {
	k, err := LinuxChromiumKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(k) != 16 {
		t.Fatalf("want 16 byte key, got %d", len(k))
	}
	want := []byte{0xfd, 0x62, 0x1f, 0xe5, 0xa2, 0xb4, 0x02, 0x53, 0x9d, 0xfa, 0x14, 0x7c, 0xa9, 0x27, 0x27, 0x78}
	if !bytes.Equal(k, want) {
		t.Fatalf("key = %x, want %x", k, want)
	}
}

func TestChromiumCBCRoundTrip(t *testing.T) {
	key, _ := LinuxChromiumKey()
	for _, pt := range []string{"", "hunter2", "a longer password with unicode \u00e9\u00e8", string(bytes.Repeat([]byte("x"), 100))} {
		blob, err := ChromiumCBCEncrypt(key, []byte(pt))
		if err != nil {
			t.Fatal(err)
		}
		if string(blob[:3]) != "v10" {
			t.Fatalf("missing v10 prefix: %q", blob[:3])
		}
		block, _ := aes.NewCipher(key)
		dec := cipher.NewCBCDecrypter(block, linuxIV)
		out := make([]byte, len(blob)-3)
		dec.CryptBlocks(out, blob[3:])
		pad := int(out[len(out)-1])
		if pad < 1 || pad > aes.BlockSize || !bytes.Equal(out[:len(out)-pad], []byte(pt)) {
			t.Fatalf("round trip failed for %q: got %q", pt, out)
		}
	}
}

func TestChromiumGCMRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	blob, err := ChromiumGCMEncrypt(key, []byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	if string(blob[:3]) != "v10" {
		t.Fatal("missing v10 prefix")
	}
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonce := blob[3 : 3+gcm.NonceSize()]
	pt, err := gcm.Open(nil, nonce, blob[3+gcm.NonceSize():], nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "hunter2" {
		t.Fatalf("got %q", pt)
	}
}

func TestCookiePlaintext(t *testing.T) {
	p := CookiePlaintext(".example.com", "abc")
	if len(p) != 32+3 {
		t.Fatalf("len = %d", len(p))
	}
	if string(p[32:]) != "abc" {
		t.Fatalf("value part = %q", p[32:])
	}
}

// TestFirefoxLegacyDecrypt round-trips FirefoxPBEEncryptLegacy and checks the
// blob decodes with the same DER shape NSS writes.
func TestFirefoxLegacyDecrypt(t *testing.T) {
	globalSalt := make([]byte, 20)
	rand.Read(globalSalt)
	entrySalt := make([]byte, 20)
	rand.Read(entrySalt)
	master := []byte("hunter2")
	blob, err := FirefoxPBEEncryptLegacy(globalSalt, master, entrySalt, []byte("password-check\x02\x02"))
	if err != nil {
		t.Fatal(err)
	}
	var b pbeBlob
	if _, err := asn1.Unmarshal(blob, &b); err != nil {
		t.Fatal(err)
	}
	if !b.Algorithm.Type.Equal(OIDPBEWithSHA1And3DES) {
		t.Fatalf("oid = %v", b.Algorithm.Type)
	}
	var pp pbeParams
	if _, err := asn1.Unmarshal(b.Algorithm.Params.FullBytes, &pp); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pp.Salt, entrySalt) || pp.Iter != 1 {
		t.Fatalf("params = %+v", pp)
	}
	key, iv := DeriveFirefox3DESKey(globalSalt, master, entrySalt)
	block, _ := des.NewTripleDESCipher(key)
	dec := cipher.NewCBCDecrypter(block, iv)
	out := make([]byte, len(b.Ciphertext))
	dec.CryptBlocks(out, b.Ciphertext)
	pad := int(out[len(out)-1])
	if string(out[:len(out)-pad]) != "password-check\x02\x02" {
		t.Fatalf("plaintext = %q", out[:len(out)-pad])
	}
}

func TestFirefoxLoginEncryptDecrypts(t *testing.T) {
	master := make([]byte, FirefoxMasterKeyLen)
	rand.Read(master)
	blob, err := FirefoxLoginEncrypt(master, []byte("doesntexist"))
	if err != nil {
		t.Fatal(err)
	}
	// Parse the outer SEQUENCE by hand: encoding/asn1 cannot untag a nested
	// AlgorithmIdentifier declared inline in the same struct.
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(blob, &seq); err != nil {
		t.Fatal(err)
	}
	rest := seq.Bytes
	var keyID []byte
	rest, err = asn1.Unmarshal(rest, &keyID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keyID, FirefoxLoginKeyID) {
		t.Fatalf("keyid = %x", keyID)
	}
	var alg asn1.RawValue
	rest, err = asn1.Unmarshal(rest, &alg)
	if err != nil {
		t.Fatal(err)
	}
	var algType asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(alg.Bytes, &algType); err != nil {
		t.Fatal(err)
	}
	if !algType.Equal(OIDAES256CBC) {
		t.Fatalf("oid = %v", algType)
	}
	var iv []byte
	if _, err := asn1.Unmarshal(alg.Bytes[len(mustMarshalOID(t, OIDAES256CBC)):], &iv); err != nil {
		t.Fatal(err)
	}
	var ct []byte
	if _, err := asn1.Unmarshal(rest, &ct); err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(master)
	dec := cipher.NewCBCDecrypter(block, iv)
	out := make([]byte, len(ct))
	dec.CryptBlocks(out, ct)
	pad := int(out[len(out)-1])
	if string(out[:len(out)-pad]) != "doesntexist" {
		t.Fatalf("plaintext = %q", out[:len(out)-pad])
	}
}

func mustMarshalOID(t *testing.T, oid asn1.ObjectIdentifier) []byte {
	t.Helper()
	b, err := asn1.Marshal(oid)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
