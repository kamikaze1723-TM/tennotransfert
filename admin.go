package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed web/app.html
var pageApp []byte

// Admin : l'interface. Sur PC, réservée à cette machine par une clé tirée au
// lancement ; sur serveur, protégée par un mot de passe.
type Admin struct {
	m       *Moteur
	hote    string // Host attendu, sur PC (bloque le « DNS rebinding »)
	cle     string
	cookie  string
	quitter func()

	mu       sync.Mutex
	sessions map[string]time.Time
	essai    sync.Mutex
	attente  atomic.Int32      // connexions qui attendent leur tour
	rates    map[string]*echec // par adresse IP
	aOuvrir  map[string]string // demandé par un second lancement : dossier ou lien
}

func hacher(mdp string) string {
	sel := make([]byte, 16)
	rand.Read(sel)
	return base64.StdEncoding.EncodeToString(append(sel, deriver(mdp, sel)...))
}

func deriver(mdp string, sel []byte) []byte {
	k, err := pbkdf2.Key(sha256.New, mdp, sel, 600000, 32)
	if err != nil {
		panic(err)
	}
	return k
}

func verifierMDP(hache, mdp string) bool {
	b, err := base64.StdEncoding.DecodeString(hache)
	return err == nil && len(b) == 48 && subtle.ConstantTimeCompare(b[16:], deriver(mdp, b[:16])) == 1
}

func (a *Admin) connecte(r *http.Request) bool {
	c, err := r.Cookie(a.cookie)
	if err != nil {
		return false
	}
	if a.cle != "" {
		return subtle.ConstantTimeCompare([]byte(c.Value), []byte(a.cle)) == 1
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	t, ok := a.sessions[c.Value]
	if ok && time.Since(t) > 30*24*time.Hour {
		delete(a.sessions, c.Value)
		return false
	}
	return ok
}

// Le cookie est réservé au HTTPS dès que la page en vient, y compris à travers un reverse proxy.
func (a *Admin) poserCookie(w http.ResponseWriter, r *http.Request, v string, age int) {
	sur := r.TLS != nil || a.m.proxy && r.Header.Get("X-Forwarded-Proto") == "https"
	http.SetCookie(w, &http.Cookie{Name: a.cookie, Value: v, Path: "/", HttpOnly: true, Secure: sur, SameSite: http.SameSiteStrictMode, MaxAge: age})
}

// ---- Essais de mot de passe : cinq par adresse, puis une attente qui double ----

type echec struct {
	n       int
	dernier time.Time
}

func (e *echec) attente() time.Duration {
	if e.n < 5 {
		return 0
	}
	return time.Until(e.dernier.Add(min(5*time.Minute, 30*time.Second<<min(e.n-5, 4))))
}

func (a *Admin) bloque(ip string) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.rates[ip]
	if e == nil {
		return 0
	}
	if time.Since(e.dernier) > 15*time.Minute {
		delete(a.rates, ip)
		return 0
	}
	return e.attente()
}

func (a *Admin) rater(ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.rates == nil {
		a.rates = map[string]*echec{}
	}
	if len(a.rates) > 5000 {
		for k, e := range a.rates {
			if time.Since(e.dernier) > 15*time.Minute {
				delete(a.rates, k)
			}
		}
	}
	e := a.rates[ip]
	if e == nil {
		e = &echec{}
		a.rates[ip] = e
	}
	e.n, e.dernier = e.n+1, time.Now()
}

func trop(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)
	json.NewEncoder(w).Encode(map[string]string{"erreur": msg})
}

func repondre(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		v = map[string]string{"erreur": message(err)}
	}
	if v == nil {
		v = struct{}{}
	}
	json.NewEncoder(w).Encode(v)
}

func (a *Admin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'")
	if a.hote != "" && r.Host != a.hote {
		http.Error(w, "adresse refusée", http.StatusForbidden)
		return
	}
	if r.URL.Path == "/" && r.Method == http.MethodGet {
		if k := r.URL.Query().Get("cle"); a.cle != "" && subtle.ConstantTimeCompare([]byte(k), []byte(a.cle)) == 1 {
			a.poserCookie(w, r, a.cle, 0)
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if a.cle != "" && !a.connecte(r) {
			http.Error(w, "Ouvre TennoTransfert depuis son icône, près de l'horloge.", http.StatusForbidden)
			return
		}
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.Write(pageApp)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		http.NotFound(w, r)
		return
	}
	// Un autre site ne peut pas envoyer cet en-tête à notre place.
	if r.Header.Get("X-Partage") != "1" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	if r.URL.Path == "/api/connexion" && a.cle == "" && r.Method == http.MethodPost {
		a.seConnecter(w, r)
		return
	}
	if !a.connecte(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"erreur":"connecte-toi"}`)
		return
	}
	a.api(w, r)
}

func (a *Admin) seConnecter(w http.ResponseWriter, r *http.Request) {
	var q struct{ MotDePasse string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&q); err != nil {
		repondre(w, nil, err)
		return
	}
	ip := ipClient(r, a.m.proxy)
	if d := a.bloque(ip); d > 0 {
		trop(w, fmt.Sprintf("trop d'essais : attends %d secondes", int(d.Seconds())+1))
		return
	}
	// File courte : une rafale d'essais ne doit pas faire attendre le vrai propriétaire.
	if a.attente.Add(1) > 8 {
		a.attente.Add(-1)
		trop(w, "trop de connexions en même temps, réessaie dans un instant")
		return
	}
	a.essai.Lock() // un essai à la fois, et une pause après chaque erreur
	a.attente.Add(-1)
	defer a.essai.Unlock()
	a.m.mu.Lock()
	hache := a.m.mdp
	a.m.mu.Unlock()
	if !verifierMDP(hache, q.MotDePasse) {
		a.rater(ip)
		log.Printf("administration : mot de passe refusé depuis %s", ip)
		time.Sleep(time.Second)
		repondre(w, nil, errors.New("mot de passe incorrect"))
		return
	}
	log.Printf("administration : connexion depuis %s", ip)
	s := alea(32)
	a.mu.Lock()
	delete(a.rates, ip)
	a.sessions[s] = time.Now()
	a.mu.Unlock()
	a.poserCookie(w, r, s, 30*24*3600)
	repondre(w, nil, nil)
}

type vueVisiteur struct {
	IP      string  `json:"ip"`
	Vitesse float64 `json:"vitesse"`
	Envoye  int64   `json:"envoye"`
	Fait    int64   `json:"fait"`
	Carte   string  `json:"carte"`
	Vu      int64   `json:"vu"`
}
type vuePartage struct {
	*Partage
	Lien      string        `json:"lien"`
	Local     string        `json:"lienLocal"`
	Direct    string        `json:"lienDirect"` // de secours, sans le nom de domaine
	Analyse   bool          `json:"analyse"`
	Erreur    string        `json:"erreur"`
	Ignores   int           `json:"ignores"`
	Sensibles int           `json:"sensibles"`
	Total     int64         `json:"total"`
	Nb        int           `json:"nb"`
	Fini      bool          `json:"fini"`
	Visiteurs []vueVisiteur `json:"visiteurs"`
}
type vueReception struct {
	*Reception
	Vitesse float64 `json:"vitesse"`
	Fait    int64   `json:"fait"`
	Carte   string  `json:"carte"`
}

// etat est encodé sous verrou : les valeurs bougent pendant les transferts.
func (a *Admin) etat() json.RawMessage {
	m := a.m
	m.mu.Lock()
	defer m.mu.Unlock()
	ps := []vuePartage{}
	var montant, descendant float64
	for _, p := range m.partages {
		v := vuePartage{Partage: p, Lien: m.lien(p), Direct: m.lienDirect(p), Analyse: p.analyse, Erreur: p.erreur, Ignores: p.ignores, Sensibles: p.sensibles,
			Total: p.total, Nb: p.nb, Fini: p.expire(), Visiteurs: []vueVisiteur{}}
		if m.bureau && m.reseau.Port != 0 && m.reseau.Locale != "" {
			v.Local = m.lienVers(p, m.reseau.Locale, m.reseau.Port)
		}
		for _, x := range p.visiteurs {
			n := x.octets.total.Load()
			fait, dessin := x.avancement()
			if n == 0 && fait == 0 {
				continue // a seulement regardé la page
			}
			montant += x.octets.vitesse
			v.Visiteurs = append(v.Visiteurs, vueVisiteur{x.ip, x.octets.vitesse, n, fait, dessin, x.dernier.Unix()})
		}
		sort.Slice(v.Visiteurs, func(i, j int) bool { return v.Visiteurs[i].Vu > v.Visiteurs[j].Vu })
		v.Visiteurs = v.Visiteurs[:min(len(v.Visiteurs), 20)]
		ps = append(ps, v)
	}
	rs := []vueReception{}
	for _, r := range m.receptions {
		v := vueReception{Reception: r, Vitesse: r.octets.vitesse}
		if r.carte != nil {
			v.Fait, v.Carte = r.carte.fait(), r.carte.texte()
		}
		if r.Etat == termine {
			v.Fait, v.Carte = r.Total, ""
		}
		if r.Etat != enCours {
			v.Vitesse = 0
		}
		descendant += v.Vitesse
		rs = append(rs, v)
	}
	a.mu.Lock()
	ouvrir := a.aOuvrir
	a.aOuvrir = nil
	a.mu.Unlock()
	b, _ := json.Marshal(map[string]any{"version": version, "bureau": m.bureau, "windows": estWindows, "icone": iconeAffichee(), "partages": ps, "receptions": rs, "reglages": m.cfg,
		"reseau": m.reseau, "domaine": m.domaine, "montant": montant, "descendant": descendant, "racine": m.racine, "ouvrir": ouvrir})
	return b
}

func nomDisque(p string) string {
	if p == "/" {
		return "Système"
	}
	if !estWindows {
		return filepath.Base(p)
	}
	return "Disque " + p
}

type entree struct {
	Nom    string `json:"nom"`
	Chemin string `json:"chemin"`
}

func (a *Admin) parcourir(p string) (any, error) {
	rac := []entree{}
	if a.m.racine != "" {
		rac = append(rac, entree{"Données", a.m.racine})
	} else {
		rac = append(rac, dossiersPerso()...)
		if h, err := os.UserHomeDir(); err == nil {
			rac = append(rac, entree{"Dossier personnel", h})
		}
		for _, l := range lecteurs() {
			rac = append(rac, entree{nomDisque(l), l})
		}
	}
	if p == "" {
		p = rac[0].Chemin
	}
	p, err := a.m.dossierAutorise(p)
	if err != nil {
		return nil, err
	}
	es, err := os.ReadDir(p)
	if err != nil {
		return nil, errors.New("accès refusé à ce dossier")
	}
	ds := []entree{}
	nf := 0
	fs := []map[string]any{}
	for _, e := range es {
		if !e.IsDir() {
			nf++
			if i, err := e.Info(); err == nil && i.Mode().IsRegular() && len(fs) < 5000 {
				fs = append(fs, map[string]any{"nom": e.Name(), "taille": i.Size()})
			}
		} else if !strings.HasPrefix(e.Name(), "$") && e.Name() != "System Volume Information" {
			ds = append(ds, entree{e.Name(), filepath.Join(p, e.Name())})
		}
	}
	sort.Slice(ds, func(i, j int) bool { return strings.ToLower(ds[i].Nom) < strings.ToLower(ds[j].Nom) })
	parent := filepath.Dir(p)
	if _, err := a.m.dossierAutorise(parent); err != nil || parent == p {
		parent = ""
	}
	libre, _ := espaceLibre(p)
	return map[string]any{"chemin": p, "parent": parent, "dossiers": ds, "fichiers": nf, "liste": fs, "raccourcis": rac, "libre": libre}, nil
}

func (a *Admin) api(w http.ResponseWriter, r *http.Request) {
	m := a.m
	route := strings.TrimPrefix(r.URL.Path, "/api/")
	if r.Method == http.MethodGet {
		switch route {
		case "etat":
			repondre(w, a.etat(), nil)
		case "parcourir":
			v, err := a.parcourir(r.URL.Query().Get("chemin"))
			repondre(w, v, err)
		default:
			http.NotFound(w, r)
		}
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "méthode refusée", http.StatusMethodNotAllowed)
		return
	}
	var q struct {
		ID, Action, Chemin, Nom, Lien, Dest, MotDePasse, Ancien string
		Fusion                                                  bool
		Elements                                                []string
		Depots                                                  []depot
		Heures                                                  int
		Reglages                                                *Config
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&q); err != nil {
		repondre(w, nil, err)
		return
	}
	switch route {
	case "partager":
		_, err := m.partager(q.Chemin, q.Elements, q.Heures)
		repondre(w, nil, err)
	case "deposer":
		if !m.bureau {
			http.NotFound(w, r)
			return
		}
		repondre(w, nil, m.deposer(q.Depots))
	case "partage":
		repondre(w, nil, m.actionPartage(q.ID, q.Action))
	case "apercu":
		l, err := m.apercu(r.Context(), q.Lien)
		if err != nil {
			repondre(w, nil, err)
			return
		}
		repondre(w, map[string]any{"nom": l.Nom, "total": l.Total, "nb": len(l.Fichiers)}, nil)
	case "recevoir":
		_, err := m.recevoir(r.Context(), q.Lien, q.Dest, q.Fusion)
		repondre(w, nil, err)
	case "reception":
		repondre(w, nil, m.actionReception(q.ID, q.Action))
	case "reglages":
		if q.Reglages == nil {
			repondre(w, nil, errors.New("réglages manquants"))
			return
		}
		repondre(w, nil, m.regler(*q.Reglages))
	case "dossier":
		p, err := m.dossierAutorise(q.Chemin)
		if err == nil && (q.Nom == "" || strings.ContainsAny(q.Nom, `/\:*?"<>|`) || !filepath.IsLocal(q.Nom) || q.Nom == ".") {
			err = errors.New("nom de dossier impossible")
		}
		if err == nil {
			p = filepath.Join(p, q.Nom)
			if err = os.Mkdir(p, 0o755); errors.Is(err, os.ErrExist) {
				err = errors.New("ce dossier existe déjà")
			}
		}
		repondre(w, map[string]string{"chemin": p}, err)
	case "tester":
		ok, msg := m.testerAcces(r.Context())
		m.reveillerReseau()
		repondre(w, map[string]any{"ok": ok, "message": msg}, nil)
	case "ouvrir":
		m.mu.Lock()
		p := ""
		if i := slices.IndexFunc(m.receptions, func(r *Reception) bool { return r.ID == q.ID }); i >= 0 {
			p = m.receptions[i].Dest
		}
		if i := slices.IndexFunc(m.partages, func(r *Partage) bool { return r.ID == q.ID }); i >= 0 {
			p = m.partages[i].Chemin
		}
		m.mu.Unlock()
		if p == "" || !m.bureau {
			repondre(w, nil, errors.New("dossier introuvable"))
			return
		}
		repondre(w, nil, ouvrirDossier(p))
	case "demande": // second lancement du programme, sur ce PC
		a.mu.Lock()
		if q.Lien != "" || q.Chemin != "" {
			a.aOuvrir = map[string]string{"lien": q.Lien, "chemin": q.Chemin, "nom": q.Nom}
		}
		a.mu.Unlock()
		repondre(w, nil, nil)
	case "motdepasse":
		if m.bureau {
			http.NotFound(w, r)
			return
		}
		if len(q.MotDePasse) < 10 {
			repondre(w, nil, errors.New("choisis un mot de passe d'au moins 10 caractères"))
			return
		}
		// L'ancien est exigé : une session volée ne suffit pas à s'approprier le serveur.
		a.essai.Lock()
		m.mu.Lock()
		hache := m.mdp
		m.mu.Unlock()
		bon := verifierMDP(hache, q.Ancien)
		if !bon {
			time.Sleep(time.Second)
		}
		a.essai.Unlock()
		if !bon {
			log.Printf("administration : changement de mot de passe refusé depuis %s", ipClient(r, m.proxy))
			repondre(w, nil, errors.New("mot de passe actuel incorrect"))
			return
		}
		log.Printf("administration : mot de passe changé depuis %s", ipClient(r, m.proxy))
		k := hacher(q.MotDePasse)
		m.mu.Lock()
		m.mdp = k
		m.sauver()
		m.mu.Unlock()
		a.mu.Lock()
		clear(a.sessions) // déconnecte partout
		a.mu.Unlock()
		repondre(w, nil, nil)
	case "deconnexion":
		if c, err := r.Cookie(a.cookie); err == nil {
			a.mu.Lock()
			delete(a.sessions, c.Value)
			a.mu.Unlock()
		}
		a.poserCookie(w, r, "", -1)
		repondre(w, nil, nil)
	case "quitter":
		if !m.bureau {
			http.NotFound(w, r)
			return
		}
		repondre(w, nil, nil)
		go func() { time.Sleep(300 * time.Millisecond); a.quitter() }()
	default:
		http.NotFound(w, r)
	}
}
