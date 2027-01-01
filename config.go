package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

const version = "3.5.0"

// Config : les réglages modifiables dans l'onglet Connexion.
type Config struct {
	Port          int    `json:"port"`
	PortAuto      bool   `json:"portAuto"`   // prendre un autre port si la box refuse
	PortPublic    int    `json:"portPublic"` // 0 = comme Port ; utile avec une redirection faite à la main
	UPnP          bool   `json:"upnp"`
	Adresse       string `json:"adresse"` // IP, domaine ou URL https:// ; vide = IP publique détectée
	Cert          string `json:"cert"`
	Cle           string `json:"cle"`
	DebitEnvoi    int    `json:"debitEnvoi"` // Mbit/s, 0 = illimité
	DebitRecep    int    `json:"debitRecep"`
	Connexions    int    `json:"connexions"`
	Reception     string `json:"reception"` // dossier proposé par défaut
	Demarrage     bool   `json:"demarrage"`
	AntiVeille    bool   `json:"antiVeille"`
	Notifications bool   `json:"notifications"`
	Domaine       bool   `json:"domaine"`  // liens par nom de domaine
	Service       string `json:"service"`  // l'annuaire, transfert.tennocore.com
	LiensApp      bool   `json:"liensApp"` // ouvrir les liens tennotransfert://
}

func (c Config) verifier() error {
	switch {
	case c.Port < 1 || c.Port > 65535:
		return errors.New("le port doit être compris entre 1 et 65535")
	case c.PortPublic < 0 || c.PortPublic > 65535:
		return errors.New("le port public doit être compris entre 1 et 65535, ou vide")
	case c.DebitEnvoi < 0 || c.DebitRecep < 0:
		return errors.New("une limite de vitesse ne peut pas être négative")
	case c.Connexions < 1 || c.Connexions > 32:
		return errors.New("le nombre de connexions doit être compris entre 1 et 32")
	case c.Domaine && !formeService.MatchString(c.Service) && !boucleLocale(c.Service):
		return errors.New("nom de domaine des liens invalide")
	case (c.Cert == "") != (c.Cle == ""):
		return errors.New("il faut le certificat et sa clé, ou aucun des deux")
	}
	if c.Cert != "" {
		if _, err := tls.LoadX509KeyPair(c.Cert, c.Cle); err != nil {
			return errors.New("certificat illisible : " + err.Error())
		}
	}
	return nil
}

type etatDisque struct {
	Config     Config       `json:"config"`
	MotDePasse string       `json:"motDePasse,omitempty"` // haché, version serveur
	Partages   []*Partage   `json:"partages"`
	Receptions []*Reception `json:"receptions"`
}

func ecrireAtomique(p string, b []byte) error {
	t := p + ".tmp"
	f, err := os.OpenFile(t, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(t)
		return err
	}
	return os.Rename(t, p)
}

func lireEtat(dir string) (etatDisque, error) {
	reception, _ := os.UserHomeDir()
	for _, d := range dossiersPerso() {
		if d.Nom == "Téléchargements" {
			reception = d.Chemin
		}
	}
	e := etatDisque{Config: Config{
		Port: 8443, PortAuto: true, UPnP: true, Connexions: 8,
		Reception: reception, AntiVeille: true, Notifications: true, LiensApp: true,
		Domaine: true, Service: servicePropose,
	}}
	b, err := os.ReadFile(filepath.Join(dir, "etat.json"))
	if os.IsNotExist(err) {
		return e, nil
	}
	if err != nil {
		return e, err
	}
	return e, json.Unmarshal(b, &e)
}

// identite charge ou crée le certificat de ce PC. Il est conservé pour que
// les liens déjà envoyés restent valables après un redémarrage.
func identite(dir string) (tls.Certificate, error) {
	pc, pk := filepath.Join(dir, "certificat.pem"), filepath.Join(dir, "cle.pem")
	if c, err := tls.LoadX509KeyPair(pc, pk); err == nil {
		return c, nil
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serie, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return tls.Certificate{}, err
	}
	t := &x509.Certificate{
		SerialNumber: serie, Subject: pkix.Name{CommonName: "TennoTransfert"},
		NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		return tls.Certificate{}, err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := ecrireAtomique(pk, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})); err != nil {
		return tls.Certificate{}, err
	}
	if err := ecrireAtomique(pc, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return tls.Certificate{}, err
	}
	return tls.LoadX509KeyPair(pc, pk)
}

func empreinte(der []byte) string {
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:16])
}

func alea(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
