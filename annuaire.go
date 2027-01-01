//go:build !windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/confidentialite.html
var pageConfidentialite string

// PC : ce que l'annuaire retient d'un ordinateur qui partage. Jamais de nom de
// fichier, de contenu ni de jeton de partage : il ne les reçoit pas.
type pc struct {
	Code      string      `json:"code,omitempty"`
	IP        string      `json:"ip,omitempty"`
	Port      int         `json:"port,omitempty"`
	Locale    string      `json:"locale,omitempty"`
	PortLocal int         `json:"portLocal,omitempty"`
	Vu        int64       `json:"vu"`
	Certifs   []time.Time `json:"certifs,omitempty"` // demandes récentes

	demande *reponseCertificat
	csr     []byte
}

type serviceAnnuaire struct {
	domaine, zone string
	proxy         bool

	mu     sync.Mutex
	pcs    map[string]*pc
	codes  map[string]string // code du lien -> id
	defis  map[string][]string
	sale   bool
	dir    string
	quotas map[string][]time.Time

	ca     *acme
	caSeul sync.Mutex
	essais chan struct{}
}

const (
	oubliAdresse = 24 * time.Hour       // l'adresse d'un PC éteint est effacée
	oubliPC      = 120 * 24 * time.Hour // puis tout le reste, une fois le certificat expiré
)

// quota : au plus n fois par durée pour cette clé. À appeler avec mu verrouillé.
func (s *serviceAnnuaire) quota(cle string, n int, d time.Duration) bool {
	l := slices.DeleteFunc(s.quotas[cle], func(t time.Time) bool { return time.Since(t) > d })
	if len(l) >= n {
		s.quotas[cle] = l
		return false
	}
	s.quotas[cle] = append(l, time.Now())
	return true
}

func erreurAnnuaire(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"erreur": msg})
}

func (s *serviceAnnuaire) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cache-Control", "no-store")
	route, api := strings.CutPrefix(r.URL.Path, "/api/")
	if !api {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "méthode refusée", http.StatusMethodNotAllowed)
			return
		}
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; connect-src 'self' https://*."+s.zone+":*; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		switch r.URL.Path {
		case "/":
			w.Write(bytes.Replace(pageDestinataire, []byte("%MAGASIN%"), []byte(magasin()), 1))
		case "/confidentialite":
			io.WriteString(w, strings.NewReplacer("%DOMAINE%", html.EscapeString(s.domaine), "%CONTACT%", html.EscapeString(env("TENNO_CONTACT", ""))).Replace(pageConfidentialite))
		default:
			http.NotFound(w, r)
		}
		return
	}
	if r.Method != http.MethodPost {
		erreurAnnuaire(w, 405, "méthode refusée")
		return
	}
	corps, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil {
		erreurAnnuaire(w, 400, "demande trop longue")
		return
	}
	ip := net.ParseIP(ipClient(r, s.proxy))
	if ip == nil {
		erreurAnnuaire(w, 400, "adresse inconnue")
		return
	}
	var rep any
	code := 200
	switch route {
	case "trouver":
		rep, code, err = s.trouver(ip, corps)
	case "presence", "certificat":
		var id string
		if id, err = verifierSignature(r, route, corps); err != nil {
			code = 403
			break
		}
		if route == "presence" {
			rep, code, err = s.presence(r.Context(), id, ip, corps)
		} else {
			rep, code, err = s.certificat(id, corps)
		}
	default:
		code, err = 404, errors.New("page inconnue")
	}
	if err != nil {
		erreurAnnuaire(w, code, err.Error())
		return
	}
	h.Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(rep)
}

func magasin() string {
	if m := os.Getenv("TENNO_MAGASIN"); strings.HasPrefix(m, "https://") && !strings.ContainsAny(m, "'\"<>\\ ") {
		return m
	}
	return ""
}

func verifierSignature(r *http.Request, route string, corps []byte) (string, error) {
	pub, err1 := base64.StdEncoding.DecodeString(r.Header.Get("X-Cle"))
	sig, err2 := base64.StdEncoding.DecodeString(r.Header.Get("X-Signature"))
	t, err3 := strconv.ParseInt(r.Header.Get("X-Heure"), 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || len(pub) != ed25519.PublicKeySize {
		return "", errors.New("signature absente")
	}
	if d := time.Since(time.Unix(t, 0)); d > 10*time.Minute || d < -10*time.Minute {
		return "", errors.New("l'horloge de ce PC n'est pas à l'heure")
	}
	if !ed25519.Verify(pub, aSigner(route, r.Header.Get("X-Heure"), corps), sig) {
		return "", errors.New("signature refusée")
	}
	return idPublic(pub), nil
}

func (s *serviceAnnuaire) presence(ctx context.Context, id string, ip net.IP, corps []byte) (any, int, error) {
	var d demandePresence
	if json.Unmarshal(corps, &d) != nil || len(d.Code) != 16 || d.Port < 1 || d.Port > 65535 || d.PortLocal < 1 || d.PortLocal > 65535 || len(d.Empreinte) != 32 {
		return nil, 400, errors.New("demande invalide")
	}
	ip = ip.To4()
	if ip == nil {
		return nil, 400, errors.New("ce PC se présente en IPv6, il faut une adresse IPv4")
	}
	if l := net.ParseIP(d.Locale); l == nil || l.To4() == nil || !l.IsPrivate() {
		d.Locale = ""
	}
	s.mu.Lock()
	p := s.pcs[id]
	if p == nil {
		if !s.quota("nouveau "+ip.String(), 10, 24*time.Hour) {
			s.mu.Unlock()
			return nil, 429, errors.New("trop de nouveaux PC depuis cette connexion aujourd'hui")
		}
		p = &pc{}
		s.pcs[id] = p
	}
	if !s.quota("presence "+id, 30, 10*time.Minute) {
		s.mu.Unlock()
		return nil, 429, errors.New("trop de demandes, réessaie dans quelques minutes")
	}
	if q := s.codes[d.Code]; q != "" && q != id {
		s.mu.Unlock()
		return nil, 409, errors.New("code déjà pris")
	}
	delete(s.codes, p.Code)
	s.codes[d.Code] = id
	p.Code, p.IP, p.Port, p.Locale, p.PortLocal, p.Vu = d.Code, ip.String(), d.Port, d.Locale, d.PortLocal, time.Now().Unix()
	s.sale = true
	s.mu.Unlock()
	return reponsePresence{IP: ip.String(), Zone: s.zone, Joignable: s.joindre(ctx, ip, d.Port, d.Empreinte)}, 200, nil
}

// joindre vérifie que le PC répond bien depuis Internet. On ne contacte jamais que
// l'adresse d'où vient la demande.
func (s *serviceAnnuaire) joindre(ctx context.Context, ip net.IP, port int, emp string) bool {
	select {
	case s.essais <- struct{}{}:
		defer func() { <-s.essais }()
	case <-ctx.Done():
		return false
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{InsecureSkipVerify: true}}
	ctx, fin := context.WithTimeout(ctx, 8*time.Second)
	defer fin()
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		return false
	}
	defer c.Close()
	return empreinte(c.(*tls.Conn).ConnectionState().PeerCertificates[0].Raw) == emp
}

func (s *serviceAnnuaire) trouver(ip net.IP, corps []byte) (any, int, error) {
	var d struct{ Code string }
	if json.Unmarshal(corps, &d) != nil {
		return nil, 400, errors.New("demande invalide")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.quota("trouver "+ip.String(), 120, 10*time.Minute) {
		return nil, 429, errors.New("trop de demandes, réessaie dans quelques minutes")
	}
	id := s.codes[d.Code]
	p := s.pcs[id]
	if d.Code == "" || p == nil || p.IP == "" {
		return nil, 404, errors.New("le PC de l'expéditeur n'est pas connecté")
	}
	r := reponseTrouver{Hote: strings.ReplaceAll(p.IP, ".", "-") + "." + id + "." + s.zone, IP: p.IP, Port: p.Port}
	if p.Locale != "" && ip.String() == p.IP {
		r.Locale, r.PortLocal = p.Locale, p.PortLocal
		r.HoteLocal = strings.ReplaceAll(p.Locale, ".", "-") + "." + id + "." + s.zone
	}
	return r, 200, nil
}

func (s *serviceAnnuaire) certificat(id string, corps []byte) (any, int, error) {
	var d struct{ CSR []byte }
	if json.Unmarshal(corps, &d) != nil {
		return nil, 400, errors.New("demande invalide")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pcs[id]
	if p == nil {
		return nil, 403, errors.New("PC inconnu")
	}
	if p.demande != nil && bytes.Equal(p.csr, d.CSR) {
		return *p.demande, 200, nil
	}
	if p.demande != nil && p.demande.Etat == "encours" {
		return nil, 409, errors.New("une demande de certificat est déjà en cours")
	}
	nom := "*." + id + "." + s.zone
	c, err := x509.ParseCertificateRequest(d.CSR)
	if err != nil || c.CheckSignature() != nil || len(c.DNSNames) != 1 || c.DNSNames[0] != nom ||
		len(c.IPAddresses)+len(c.EmailAddresses)+len(c.URIs) != 0 || c.Subject.CommonName != "" {
		return nil, 400, errors.New("demande de certificat invalide")
	}
	p.Certifs = slices.DeleteFunc(p.Certifs, func(t time.Time) bool { return time.Since(t) > 7*24*time.Hour })
	if len(p.Certifs) >= 4 {
		return nil, 429, errors.New("trop de certificats demandés cette semaine")
	}
	p.Certifs = append(p.Certifs, time.Now())
	rep := &reponseCertificat{Etat: "encours"}
	p.demande, p.csr, s.sale = rep, d.CSR, true
	go func() {
		s.caSeul.Lock()
		ctx, fin := context.WithTimeout(context.Background(), 4*time.Minute)
		chaine, err := s.ca.certifier(ctx, nom, d.CSR, func(v string) func() {
			s.mu.Lock()
			s.defis[id] = append(s.defis[id], v)
			s.mu.Unlock()
			return func() {
				s.mu.Lock()
				delete(s.defis, id)
				s.mu.Unlock()
			}
		})
		fin()
		s.caSeul.Unlock()
		s.mu.Lock()
		defer s.mu.Unlock()
		if err != nil {
			log.Println("certificat refusé :", err)
			msg := err.Error()
			if errors.As(err, new(*url.Error)) || errors.Is(err, context.DeadlineExceeded) {
				msg = "l'autorité de certification ne répond pas"
			}
			*rep = reponseCertificat{Etat: "erreur", Erreur: msg}
			return
		}
		*rep = reponseCertificat{Etat: "pret", Chaine: chaine}
	}()
	return *rep, 200, nil
}

func (s *serviceAnnuaire) menage() {
	for n := 0; ; n++ {
		time.Sleep(5 * time.Second)
		s.mu.Lock()
		if n%60 == 0 {
			for id, p := range s.pcs {
				age := time.Since(time.Unix(p.Vu, 0))
				if age > oubliAdresse && p.Code != "" {
					delete(s.codes, p.Code)
					p.Code, p.IP, p.Port, p.Locale, p.PortLocal = "", "", 0, "", 0
					s.sale = true
				}
				if age > oubliPC {
					delete(s.pcs, id)
					s.sale = true
				}
			}
			for k, l := range s.quotas {
				if len(l) == 0 || time.Since(l[len(l)-1]) > 24*time.Hour {
					delete(s.quotas, k)
				}
			}
		}
		var b []byte
		if s.sale {
			b, _ = json.Marshal(s.pcs)
			s.sale = false
		}
		s.mu.Unlock()
		if b != nil {
			if err := ecrireAtomique(filepath.Join(s.dir, "pcs.json"), b); err != nil {
				log.Println("sauvegarde impossible :", err)
			}
		}
	}
}

func annuaire() error {
	dir := env("TENNO_DONNEES", "/config")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	s := &serviceAnnuaire{domaine: strings.ToLower(env("TENNO_DOMAINE", servicePropose)), proxy: oui("TENNO_PROXY"), dir: dir,
		pcs: map[string]*pc{}, codes: map[string]string{}, defis: map[string][]string{}, quotas: map[string][]time.Time{}, essais: make(chan struct{}, 50)}
	s.zone = strings.ToLower(env("TENNO_ZONE", "p2p."+s.domaine))
	if b, err := os.ReadFile(filepath.Join(dir, "pcs.json")); err == nil {
		if err := json.Unmarshal(b, &s.pcs); err != nil {
			return fmt.Errorf("pcs.json illisible : %w", err)
		}
		for id, p := range s.pcs {
			if p.Code != "" {
				s.codes[p.Code] = id
			}
		}
	}
	web := &http.Client{Timeout: 30 * time.Second}
	if f := os.Getenv("TENNO_ACME_RACINE"); f != "" { // autorité d'essai
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		r := x509.NewCertPool()
		r.AppendCertsFromPEM(b)
		web.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: r}}
	}
	var err error
	if s.ca, err = nouvelACME(dir, env("TENNO_ACME", "https://acme-v02.api.letsencrypt.org/directory"), os.Getenv("TENNO_CONTACT"), web); err != nil {
		return err
	}
	d := &dns{zone: s.zone, maitre: s.domaine,
		connu:  func(id string) bool { s.mu.Lock(); defer s.mu.Unlock(); return s.pcs[id] != nil },
		textes: func(id string) []string { s.mu.Lock(); defer s.mu.Unlock(); return slices.Clone(s.defis[id]) }}
	if err := d.servir(env("TENNO_DNS", ":53")); err != nil {
		return fmt.Errorf("DNS : %w", err)
	}
	ln, err := net.Listen("tcp", env("TENNO_WEB", ":8080"))
	if err != nil {
		return err
	}
	go s.menage()
	fmt.Printf("\n  Annuaire TennoTransfert %s\n  Page : https://%s (HTTP simple sur %s, derrière un reverse proxy)\n  Zone DNS : %s sur %s\n\n", version, s.domaine, ln.Addr(), s.zone, env("TENNO_DNS", ":53"))
	return (&http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 40 * time.Second, IdleTimeout: 2 * time.Minute}).Serve(ln)
}
