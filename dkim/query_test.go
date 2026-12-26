package dkim

import (
	cryptorand "crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
	"testing"
)

const dnsRawRSAPublicKey = "v=DKIM1; p=MIGJAoGBALVI635dLK4cJJAH3Lx6upo3X/L" +
	"m1tQz3mezcWTA3BUBnyIsdnRf57aD5BtNmhPrYYDlWlzw3" +
	"UgnKisIxktkk5+iMQMlFtAS10JB8L3YadXNJY+JBcbeSi5" +
	"TgJe4WFzNgW95FWDAuSTRXSWZfA/8xjflbTLDx0euFZOM7" +
	"C4T0GwLAgMBAAE="

const dnsPublicKey = "v=DKIM1; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQ" +
	"KBgQDwIRP/UC3SBsEmGqZ9ZJW3/DkMoGeLnQg1fWn7/zYt" +
	"IxN2SnFCjxOCKG9v3b4jYfcTNh5ijSsq631uBItLa7od+v" +
	"/RtdC2UzJ1lWT947qR+Rcac2gbto/NMqJ0fzfVjH4OuKhi" +
	"tdY9tf6mcwGjaNBcWToIMmPSPDdQPNUYckcQ2QIDAQAB"

const dnsPublicKeySFlag = "v=DKIM1; t=s; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQ" +
	"KBgQDwIRP/UC3SBsEmGqZ9ZJW3/DkMoGeLnQg1fWn7/zYt" +
	"IxN2SnFCjxOCKG9v3b4jYfcTNh5ijSsq631uBItLa7od+v" +
	"/RtdC2UzJ1lWT947qR+Rcac2gbto/NMqJ0fzfVjH4OuKhi" +
	"tdY9tf6mcwGjaNBcWToIMmPSPDdQPNUYckcQ2QIDAQAB"

const dnsEd25519PublicKey = "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="

func init() {
	queryMethods["dns/txt"] = queryTest
}

func queryTest(domain, selector string, txtLookup txtLookupFunc) (*queryResult, error) {
	record := selector + "._domainkey." + domain
	switch record {
	case "brisbane._domainkey.example.com", "brisbane._domainkey.example.org", "test._domainkey.football.example.com":
		return parsePublicKey(dnsPublicKey)
	case "newengland._domainkey.example.com":
		return parsePublicKey(dnsRawRSAPublicKey)
	case "brisbane._domainkey.football.example.com":
		return parsePublicKey(dnsEd25519PublicKey)
	case "helsinki._domainkey.example.com":
		return parsePublicKey(dnsPublicKeySFlag)
	}
	return nil, fmt.Errorf("unknown test DNS record %v", record)
}

func TestParsePublicKey_shortRSAKey(t *testing.T) {
	// See https://pkg.go.dev/crypto/rsa#hdr-Minimum_key_size
	t.Setenv("GODEBUG", "rsa1024min=0")

	key, err := rsa.GenerateKey(cryptorand.Reader, 1020)
	if err != nil {
		t.Fatal("Expected no error while generating RSA key, got:", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal("Expected no error while marshaling RSA key, got:", err)
	}
	record := "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)

	_, err = parsePublicKey(record)
	if !IsPermFail(err) {
		t.Errorf("Expected permfail for %v-bit RSA key, got: %v", key.N.BitLen(), err)
	}
}

// rsaPublicKeyRecord builds a DKIM TXT key record from an RSA public key.
func rsaPublicKeyRecord(pub *rsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der), nil
}

// syntheticRSAPublicKey builds an rsa.PublicKey with modulus BitLen bits
// without GenerateKey (too slow for large sizes).
func syntheticRSAPublicKey(bits int) *rsa.PublicKey {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits))
	n.Sub(n, big.NewInt(1))
	return &rsa.PublicKey{N: n, E: 65537}
}

func TestParsePublicKey_acceptedRSAKey(t *testing.T) {
	key, err := rsa.GenerateKey(cryptorand.Reader, 2048)
	if err != nil {
		t.Fatal("Expected no error while generating RSA key, got:", err)
	}
	record, err := rsaPublicKeyRecord(&key.PublicKey)
	if err != nil {
		t.Fatal("Expected no error while marshaling RSA key, got:", err)
	}

	res, err := parsePublicKey(record)
	if err != nil {
		t.Fatalf("Expected 2048-bit RSA key to be accepted, got: %v", err)
	}
	if res.KeyAlgo != "rsa" {
		t.Errorf("Expected key algo rsa, got: %v", res.KeyAlgo)
	}
}

func TestParsePublicKey_maxRSAKeyAccepted(t *testing.T) {
	pub := syntheticRSAPublicKey(maxRSAKeyBits)
	record, err := rsaPublicKeyRecord(pub)
	if err != nil {
		t.Fatal("Expected no error while marshaling RSA key, got:", err)
	}

	if _, err := parsePublicKey(record); err != nil {
		t.Fatalf("Expected %v-bit RSA key to be accepted, got: %v", pub.N.BitLen(), err)
	}
}

func TestParsePublicKey_oversizedRSAKey(t *testing.T) {
	pub := syntheticRSAPublicKey(maxRSAKeyBits + 1)
	record, err := rsaPublicKeyRecord(pub)
	if err != nil {
		t.Fatal("Expected no error while marshaling RSA key, got:", err)
	}

	_, err = parsePublicKey(record)
	if !IsPermFail(err) {
		t.Fatalf("Expected permfail for %v-bit RSA key, got: %v", pub.N.BitLen(), err)
	}
	if !strings.Contains(err.Error(), "too long") {
		t.Errorf("Expected error to mention too long, got: %v", err)
	}
}
