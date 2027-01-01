package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Liens par nom de domaine (transfert.tennocore.com).
//
// Le domaine n'est qu'un annuaire : il retient l'adresse du PC qui partage et
// l'aide à obtenir un vrai certificat, dont la clé privée ne quitte jamais le PC.
// Les fichiers vont directement d'un PC à l'autre. Le jeton du partage est après
// le # du lien : l'annuaire ne le reçoit pas.

const servicePropose = "transfert.tennocore.com"

// Domaine : état affiché dans l'interface. Protégé par Moteur.mu.
type Domaine struct {
	Etat      string `json:"etat"` // "arret", "encours", "pret", "erreur"
	Detail    string `json:"detail"`
	Joignable string `json:"joignable"` // vu depuis Internet : "", "oui", "non"
	zone      string
	id        *identiteAnnuaire
}

type identiteAnnuaire struct {
	Cle  ed25519.PrivateKey `json:"cle"`
	Code string             `json:"code"` // dans les liens : permet de retrouver ce PC, rien de plus
}

func lireIdentiteAnnuaire(dir string) (*identiteAnnuaire, error) {
	p := filepath.Join(dir, "annuaire.json")
	i := &identiteAnnuaire{}
	if b, err := os.ReadFile(p); err == nil && json.Unmarshal(b, i) == nil && len(i.Cle) == ed25519.PrivateKeySize && i.Code != "" {
		return i, nil
	}
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	i = &identiteAnnuaire{k, alea(12)}
	b, _ := json.Marshal(i)
	return i, ecrireAtomique(p, b)
}

// idPublic nomme un PC dans la zone DNS, à partir de sa clé publique.
func idPublic(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(s[:15]))
}

func aSigner(route, heure string, corps []byte) []byte {
	return fmt.Appendf(nil, "tennotransfert\n%s\n%s\n%x", route, heure, sha256.Sum256(corps))
}

type demandePresence struct {
	Code      string `json:"code"`
	Port      int    `json:"port"`
	Locale    string `json:"locale"`
	PortLocal int    `json:"portLocal"`
	Empreinte string `json:"empreinte"`
}
type reponsePresence struct {
	IP        string `json:"ip"`
	Zone      string `json:"zone"`
	Joignable bool   `json:"joignable"`
}
type reponseTrouver struct {
	Hote      string `json:"hote"` // nom avec certificat, pour les navigateurs
	IP        string `json:"ip"`
	Port      int    `json:"port"`
	Locale    string `json:"locale,omitempty"` // seulement si les deux PC sont derrière la même box
	HoteLocal string `json:"hoteLocal,omitempty"`
	PortLocal int    `json:"portLocal,omitempty"`
}
type reponseCertificat struct {
	Etat   string `json:"etat"` // "encours", "pret", "erreur"
	Chaine string `json:"chaine"`
	Erreur string `json:"erreur"`
}

var formeService = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z]{2,}(:\d+)?$`)

func nettoyerService(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.TrimRight(strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://"), "/")
}

func boucleLocale(hote string) bool { return strings.HasPrefix(hote, "127.0.0.1:") }

func urlService(hote string) string {
	if boucleLocale(hote) { // essais sur une seule machine
		return "http://" + hote
	}
	return "https://" + hote
}

// webAnnuaire passe par IPv4 : c'est l'adresse que l'annuaire doit voir.
var webAnnuaire = clientAnnuaire(&net.Dialer{Timeout: 10 * time.Second})

func clientAnnuaire(d *net.Dialer) *http.Client {
	return &http.Client{Timeout: 25 * time.Second, Transport: &http.Transport{
		DialContext:         func(ctx context.Context, _, a string) (net.Conn, error) { return d.DialContext(ctx, "tcp4", a) },
		TLSHandshakeTimeout: 10 * time.Second}}
}

func appelerAnnuaire(ctx context.Context, web *http.Client, service, route string, id *identiteAnnuaire, demande, reponse any) error {
	corps, err := json.Marshal(demande)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", urlService(service)+"/api/"+route, bytes.NewReader(corps))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if id != nil {
		h := strconv.FormatInt(time.Now().Unix(), 10)
		req.Header.Set("X-Cle", base64.StdEncoding.EncodeToString(id.Cle.Public().(ed25519.PublicKey)))
		req.Header.Set("X-Heure", h)
		req.Header.Set("X-Signature", base64.StdEncoding.EncodeToString(ed25519.Sign(id.Cle, aSigner(route, h, corps))))
	}
	r, err := web.Do(req)
	if err != nil {
		return fmt.Errorf("%s ne répond pas", service)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<18))
	if r.StatusCode != 200 {
		var e struct{ Erreur string }
		if json.Unmarshal(b, &e) == nil && e.Erreur != "" {
			return errors.New(e.Erreur)
		}
		return fmt.Errorf("%s ne propose pas ce service (réponse %d)", service, r.StatusCode)
	}
	return json.Unmarshal(b, reponse)
}

// ---- Côté expéditeur ----

func (c Config) parDomaine() bool { return c.Domaine && c.Adresse == "" && c.Service != "" }

func (c Config) portVu(ouvert int) int {
	if c.PortPublic != 0 {
		return c.PortPublic
	}
	return ouvert
}

func (m *Moteur) boucleDomaine() {
	attente := time.Minute
	for {
		m.mu.Lock()
		c, port := m.cfg, m.reseau.Port
		veille := m.reseau.Veille
		pret := m.reseau.Box != "" && m.reseau.Box != "recherche"
		m.mu.Unlock()
		d := time.Hour
		switch {
		case !c.parDomaine():
			m.mu.Lock()
			m.domaine.Etat, m.domaine.Detail, m.domaine.Joignable = "arret", "", ""
			m.mu.Unlock()
		case veille: // rien à partager : on n'annonce rien
			m.mu.Lock()
			m.domaine.Joignable = ""
			m.mu.Unlock()
		case port == 0 || !pret:
			d = 5 * time.Second
		default:
			if err := m.passerDomaine(c, port); err != nil {
				m.mu.Lock()
				m.domaine.Etat, m.domaine.Detail = "erreur", err.Error()
				m.mu.Unlock()
				d, attente = attente, min(2*attente, 30*time.Minute)
			} else {
				d, attente = 10*time.Minute, time.Minute
			}
		}
		select {
		case <-m.relanceDomaine:
		case <-time.After(d):
		}
	}
}

func (m *Moteur) reveillerDomaine() {
	select {
	case m.relanceDomaine <- struct{}{}:
	default:
	}
}

func (m *Moteur) presenter(ctx context.Context, c Config, port int) (reponsePresence, error) {
	m.mu.Lock()
	id, locale := m.domaine.id, m.reseau.Locale
	m.mu.Unlock()
	var rep reponsePresence
	err := appelerAnnuaire(ctx, webAnnuaire, c.Service, "presence", id, demandePresence{Code: id.Code, Port: c.portVu(port), Locale: locale,
		PortLocal: port, Empreinte: empreinte(m.certificat(c).Certificate[0])}, &rep)
	if err != nil {
		return rep, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.domaine.zone = rep.Zone
	m.domaine.Joignable = "non"
	if rep.Joignable {
		m.domaine.Joignable = "oui"
	}
	if rep.IP != "" {
		m.reseau.Publique = rep.IP
	}
	return rep, nil
}

func (m *Moteur) passerDomaine(c Config, port int) error {
	ctx, fin := context.WithTimeout(context.Background(), 5*time.Minute)
	defer fin()
	m.mu.Lock()
	if m.domaine.id == nil {
		id, err := lireIdentiteAnnuaire(m.dir)
		if err != nil {
			m.mu.Unlock()
			return err
		}
		m.domaine.id = id
	}
	id := m.domaine.id
	if m.domaine.Etat != "pret" {
		m.domaine.Etat, m.domaine.Detail = "encours", ""
	}
	m.mu.Unlock()

	// Chargé avant tout : les liens déjà envoyés restent les mêmes si l'annuaire est en panne.
	cert := m.certDomaine.Load()
	if cert == nil {
		x, err := tls.LoadX509KeyPair(filepath.Join(m.dir, "domaine.pem"), filepath.Join(m.dir, "domaine-cle.pem"))
		if err == nil && time.Now().Before(x.Leaf.NotAfter) && len(x.Leaf.DNSNames) == 1 &&
			(boucleLocale(c.Service) || strings.HasSuffix(x.Leaf.DNSNames[0], "."+strings.Split(c.Service, ":")[0])) {
			cert = &x
			m.certDomaine.Store(cert)
		}
	}
	rep, err := m.presenter(ctx, c, port)
	if err != nil {
		return err
	}
	nom := "*." + idPublic(id.Cle.Public().(ed25519.PublicKey)) + "." + rep.Zone
	if aRenouveler(cert, nom) {
		nouveau, err := m.demanderCertificat(ctx, c.Service, id, nom)
		if err != nil {
			if cert == nil || !valable(cert, nom) {
				return err
			}
		} else {
			cert = nouveau
		}
	}
	m.certDomaine.Store(cert)
	m.mu.Lock()
	m.domaine.Etat, m.domaine.Detail = "pret", ""
	m.mu.Unlock()
	return nil
}

func valable(c *tls.Certificate, nom string) bool {
	return c != nil && c.Leaf != nil && len(c.Leaf.DNSNames) == 1 && c.Leaf.DNSNames[0] == nom && time.Now().Before(c.Leaf.NotAfter)
}

// aRenouveler : au dernier tiers de sa durée de vie.
func aRenouveler(c *tls.Certificate, nom string) bool {
	return !valable(c, nom) || time.Until(c.Leaf.NotAfter) < c.Leaf.NotAfter.Sub(c.Leaf.NotBefore)/3
}

func (m *Moteur) demanderCertificat(ctx context.Context, service string, id *identiteAnnuaire, nom string) (*tls.Certificate, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{nom}}, k)
	if err != nil {
		return nil, err
	}
	for {
		var r reponseCertificat
		if err := appelerAnnuaire(ctx, webAnnuaire, service, "certificat", id, map[string]any{"csr": csr}, &r); err != nil {
			return nil, err
		}
		switch r.Etat {
		case "erreur":
			return nil, errors.New("certificat refusé : " + r.Erreur)
		case "pret":
			kb, err := x509.MarshalPKCS8PrivateKey(k)
			if err != nil {
				return nil, err
			}
			kp := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
			c, err := tls.X509KeyPair([]byte(r.Chaine), kp)
			if err != nil {
				return nil, err
			}
			if !valable(&c, nom) {
				return nil, errors.New("certificat reçu inattendu")
			}
			if err := ecrireAtomique(filepath.Join(m.dir, "domaine-cle.pem"), kp); err != nil {
				return nil, err
			}
			return &c, ecrireAtomique(filepath.Join(m.dir, "domaine.pem"), []byte(r.Chaine))
		}
		if dormir(ctx, 4*time.Second) != nil {
			return nil, errors.New("le certificat tarde à arriver, nouvel essai bientôt")
		}
	}
}

// choisirCertificat : le certificat du domaine pour les navigateurs, celui du PC sinon.
func (m *Moteur) choisirCertificat(defaut func() tls.Certificate) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if c := m.certDomaine.Load(); c != nil && h.ServerName != "" && c.Leaf.VerifyHostname(h.ServerName) == nil {
			return c, nil
		}
		c := defaut()
		return &c, nil
	}
}

// lienDomaine doit être appelé avec mu verrouillé. Vide si le domaine n'est pas prêt.
func (m *Moteur) lienDomaine(p *Partage) string {
	if !m.cfg.parDomaine() || m.domaine.id == nil || m.certDomaine.Load() == nil {
		return ""
	}
	return urlService(m.cfg.Service) + "/#" + p.Jeton + "~" + m.domaine.id.Code + "~" + empreinte(m.certificat(m.cfg).Certificate[0])
}

// autoriserPage laisse la page du domaine lire ce PC, et aucune autre. Rend true
// si la requête était seulement une demande d'autorisation du navigateur.
func (m *Moteur) autoriserPage(w http.ResponseWriter, r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return false
	}
	m.mu.Lock()
	ok := m.cfg.parDomaine() && o == urlService(m.cfg.Service)
	m.mu.Unlock()
	h := w.Header()
	h.Add("Vary", "Origin")
	if ok {
		h.Set("Access-Control-Allow-Origin", o)
	}
	if r.Method != http.MethodOptions {
		return false
	}
	if ok {
		h.Set("Access-Control-Allow-Methods", "GET")
		h.Set("Access-Control-Allow-Headers", "Range")
		h.Set("Access-Control-Max-Age", "7200")
		if r.Header.Get("Access-Control-Request-Private-Network") != "" {
			h.Set("Access-Control-Allow-Private-Network", "true")
		}
	}
	w.WriteHeader(http.StatusNoContent)
	return true
}

// ---- Côté destinataire ----

// localiser demande à l'annuaire où se trouve le PC, à chaque nouvelle connexion :
// le lien reste bon même si l'adresse de l'expéditeur change.
func (s *source) localiser(ctx context.Context) error {
	if s.code == "" {
		return nil
	}
	var r reponseTrouver
	web := webAnnuaire
	if s.reseau.Control != nil { // version serveur : pas d'adresse interne, même pour l'annuaire
		web = clientAnnuaire(s.reseau)
		defer web.CloseIdleConnections()
	}
	if err := appelerAnnuaire(ctx, web, s.annuaire, "trouver", nil, map[string]string{"code": s.code}, &r); err != nil {
		return err
	}
	hp := net.JoinHostPort(r.IP, strconv.Itoa(r.Port))
	if r.Locale != "" { // même box : on passe par le réseau local si c'est bien lui
		l := net.JoinHostPort(r.Locale, strconv.Itoa(r.PortLocal))
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second, Control: s.reseau.Control}, Config: s.tls}
		if c, err := d.DialContext(ctx, "tcp", l); err == nil {
			c.Close()
			hp = l
		}
	}
	s.base = "https://" + hp + "/" + url.PathEscape(s.jeton) + "/"
	return nil
}
