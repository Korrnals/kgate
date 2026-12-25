package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// Ensure гарантирует полный набор сертификатов: корень (ca.crt/ca.key)
// создаётся ТОЛЬКО если его нет — существующий корень НИКОГДА не переминчивается
// (guard инцидента x509, спека OSC §2: генерация отминтила бы чужой/свой
// корень). Недостающие server/client пары дозгенерируются ПОД существующим
// корнем парой (полупара не восстанавливается — половина перезаписывается
// согласованно с новым ключом). created = «создан НОВЫЙ КОРЕНЬ» (нарратив
// WHAT/WHERE команды certs); дозгенерация пар корень не создаёт.
func Ensure(dir, routerIP string) (created bool, err error) {
	caPath := filepath.Join(dir, "ca.crt")
	caKeyPath := filepath.Join(dir, "ca.key")
	haveRoot := fileExists(caPath) && fileExists(caKeyPath)

	var caCert *x509.Certificate
	var caKey *ecdsa.PrivateKey
	if haveRoot {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return false, err
		}
		if caCert, caKey, err = loadCA(caPath, caKeyPath); err != nil {
			return false, fmt.Errorf("существующий корень не читается: %w — дозгенерация пар под ним невозможна; почини/удали корень осознанно", err)
		}
	} else {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return false, err
		}
		created = true
		caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return false, err
		}
		caTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "kgate-ca"},
			NotBefore:             time.Now().Add(-time.Minute),
			NotAfter:              time.Now().AddDate(10, 0, 0),
			IsCA:                  true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
		}
		caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
		if err != nil {
			return false, err
		}
		caCert, err = x509.ParseCertificate(caDER)
		if err != nil {
			return false, err
		}
		if err := writePEM(caPath, "CERTIFICATE", caDER, 0644); err != nil {
			return false, err
		}
		if err := writeKey(caKeyPath, caKey); err != nil {
			return false, err
		}
	}

	// server-пара: сертификат на роутерный IP и «kgate»
	if !fileExists(filepath.Join(dir, "server.crt")) || !fileExists(filepath.Join(dir, "server.key")) {
		serverKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		serverTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: "kgate-server"},
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().AddDate(10, 0, 0),
			IPAddresses:  []net.IP{net.ParseIP(routerIP), net.ParseIP("127.0.0.1")},
			DNSNames:     []string{"kgate", "localhost"},
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		serverDER, err := x509.CreateCertificate(rand.Reader, serverTmpl, caCert, &serverKey.PublicKey, caKey)
		if err != nil {
			return created, err
		}
		if err := writePEM(filepath.Join(dir, "server.crt"), "CERTIFICATE", serverDER, 0644); err != nil {
			return created, err
		}
		if err := writeKey(filepath.Join(dir, "server.key"), serverKey); err != nil {
			return created, err
		}
	}

	// client-пара
	if !fileExists(filepath.Join(dir, "client.crt")) || !fileExists(filepath.Join(dir, "client.key")) {
		clientKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		clientTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(3),
			Subject:      pkix.Name{CommonName: "kgate-client"},
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().AddDate(10, 0, 0),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		clientDER, err := x509.CreateCertificate(rand.Reader, clientTmpl, caCert, &clientKey.PublicKey, caKey)
		if err != nil {
			return created, err
		}
		if err := writePEM(filepath.Join(dir, "client.crt"), "CERTIFICATE", clientDER, 0644); err != nil {
			return created, err
		}
		if err := writeKey(filepath.Join(dir, "client.key"), clientKey); err != nil {
			return created, err
		}
	}
	return created, nil
}

// fileExists — файл существует (регистрация лишь факта, ошибка чтения =
// отсутствие для целей дозгенерации).
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// loadCA — чтение существующего корня (сертификат + EC-ключ).
func loadCA(certPath, keyPath string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, err
	}
	cb, _ := pem.Decode(certPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, nil, fmt.Errorf("%s: не CERTIFICATE-PEM", certPath)
	}
	caCert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, err
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, nil, fmt.Errorf("%s: не PEM", keyPath)
	}
	caKey, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return caCert, caKey, nil
}

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), mode)
}

func writeKey(path string, k *ecdsa.PrivateKey) error {
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return err
	}
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0600)
}
