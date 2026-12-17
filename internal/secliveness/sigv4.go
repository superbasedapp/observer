package secliveness

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// stsBody is the GetCallerIdentity form body.
const stsBody = "Action=GetCallerIdentity&Version=2011-06-15"

// stsRegion and stsService are what the global STS endpoint signs with.
const (
	stsRegion  = "us-east-1"
	stsService = "sts"
)

// signSTS returns the headers of a SigV4-signed POST of body to host's "/":
// the content type, the date and the Authorization header, which carries the
// key id and the signature. The secret is used only as the HMAC key.
func signSTS(keyID, secret, host, body string, now time.Time) []Header {
	t := now.UTC()
	amzDate := t.Format("20060102T150405Z")
	date := t.Format("20060102")
	const contentType = "application/x-www-form-urlencoded; charset=utf-8"
	const signed = "content-type;host;x-amz-date"
	canonical := "POST\n/\n\n" +
		"content-type:" + contentType + "\nhost:" + host + "\nx-amz-date:" + amzDate + "\n\n" +
		signed + "\n" + sha256Hex(body)
	scope := date + "/" + stsRegion + "/" + stsService + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + sha256Hex(canonical)
	k := hmacSHA256([]byte("AWS4"+secret), date)
	k = hmacSHA256(k, stsRegion)
	k = hmacSHA256(k, stsService)
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, toSign))
	return []Header{
		{"Content-Type", contentType},
		{"X-Amz-Date", amzDate},
		{"Authorization", "AWS4-HMAC-SHA256 Credential=" + keyID + "/" + scope + ", SignedHeaders=" + signed + ", Signature=" + sig},
		{"User-Agent", UserAgent},
	}
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func hmacSHA256(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}
