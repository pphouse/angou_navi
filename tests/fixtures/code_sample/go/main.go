package main
import (
  "crypto/rsa"
  "crypto/md5"
  "crypto/ecdh"
  "crypto/mlkem"
  "crypto/tls"
)
func main() {
  k, _ := rsa.GenerateKey(rand.Reader, 4096)
  e := ecdh.X25519()
  dk, _ := mlkem.GenerateKey768()
  cfg := &tls.Config{MinVersion: tls.VersionTLS10, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
}
