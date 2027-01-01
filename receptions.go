package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	listeMax   = 64 << 20 // taille maximale de la liste des fichiers d'un partage
	tailleBloc = 32 << 20
	suffixe    = ".partage-partiel" // nom d'origine gardé : les réceptions entamées reprennent

	enCours   = "encours"
	enAttente = "attente" // l'expéditeur ne répond pas, on réessaie tout seul
	enPause   = "pause"
	termine   = "termine"
	enErreur  = "erreur"
)

type Reception struct {
	ID     string `json:"id"`
	Lien   string `json:"lien"`
	Nom    string `json:"nom"`
	Dest   string `json:"dest"` // dossier final, nom compris
	Cree   int64  `json:"cree"`
	Etat   string `json:"etat"`
	Erreur string `json:"erreur"`
	Total  int64  `json:"total"`
	Nb     int    `json:"nb"`

	octets  compteur
	carte   *carte
	annuler context.CancelFunc
	fini    chan struct{}
}

// definitif : inutile de réessayer tout seul.
type definitif struct{ error }

type source struct {
	base string
	web  *http.Client
	tls  *tls.Config
	// Applique aussi à l'annuaire l'interdiction des adresses internes.
	reseau *net.Dialer

	// Lien par nom de domaine : base est inconnue jusqu'à localiser().
	annuaire, code, jeton, empreinte string
}

// versHTTP accepte aussi les liens de l'application (et ceux de l'ancien nom).
func versHTTP(lien string) string {
	for _, p := range []string{"tennotransfert://", "partage://"} {
		if s, ok := strings.CutPrefix(lien, p); ok {
			return "http://" + s
		}
	}
	return lien
}

// adresseInterne : cette machine, le réseau local ou celui de l'hébergeur.
func adresseInterne(ip net.IP) bool {
	_, partagee, _ := net.ParseCIDR("100.64.0.0/10")
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || partagee.Contains(ip)
}

func refuserInterne(_, adresse string, _ syscall.RawConn) error {
	h, _, _ := net.SplitHostPort(adresse)
	if ip := net.ParseIP(h); ip == nil || adresseInterne(ip) {
		return definitif{errors.New("ce lien pointe vers une adresse interne, refusée sur un serveur (TENNO_RESEAU_LOCAL=1 pour l'autoriser)")}
	}
	return nil
}

// sansPrive refuse les adresses internes, vérifiées après la résolution du nom.
func analyserLien(lien string, conns int, sansPrive bool) (*source, error) {
	lien = strings.TrimSpace(lien)
	lien = versHTTP(lien)
	u, err := url.Parse(lien)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, definitif{errors.New("ce n'est pas un lien de partage")}
	}
	jeton, emp, _ := strings.Cut(u.Fragment, ".")
	code := ""
	if x := strings.Split(u.Fragment, "~"); len(x) > 1 {
		jeton, code, emp = x[0], x[1], strings.Join(x[2:], "")
		if code == "" || len(emp) != 32 {
			jeton = ""
		}
	}
	if jeton == "" {
		return nil, definitif{errors.New("lien incomplet : copie-le en entier, avec ce qui suit le #")}
	}
	t := &tls.Config{}
	if emp != "" {
		// Certificat auto-signé : on vérifie son empreinte, présente dans le lien.
		t.InsecureSkipVerify = true
		t.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) > 0 && empreinte(cs.PeerCertificates[0].Raw) == emp {
				return nil
			}
			return definitif{errors.New("le PC qui répond n'est pas celui du lien")}
		}
	}
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	if sansPrive {
		d.Control = refuserInterne
	}
	base := ""
	if code == "" {
		base = "https://" + u.Host + "/" + url.PathEscape(jeton) + "/"
	}
	return &source{annuaire: u.Host, code: code, jeton: jeton, empreinte: emp, tls: t, reseau: d, base: base, web: &http.Client{Transport: &http.Transport{
		DialContext: d.DialContext, MaxIdleConnsPerHost: conns, ResponseHeaderTimeout: 30 * time.Second, TLSHandshakeTimeout: 15 * time.Second,
		IdleConnTimeout: time.Minute, ReadBufferSize: 256 << 10, TLSClientConfig: t,
		// HTTP/2 désactivé : plusieurs connexions TCP vont plus vite qu'une seule.
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
	}}}, nil
}

func refus2(r *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(r.Body, 300))
	err := errors.New(strings.TrimSpace(string(b)))
	if len(b) == 0 || strings.HasPrefix(strings.TrimSpace(string(b)), "<") {
		err = fmt.Errorf("réponse inattendue du serveur (%d)", r.StatusCode)
	}
	if r.StatusCode >= 500 {
		return err
	}
	return definitif{err}
}

func (s *source) liste(ctx context.Context) (*liste, error) {
	ctx, fin := context.WithTimeout(ctx, 2*time.Minute)
	defer fin()
	if err := s.localiser(ctx); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", s.base+"liste", nil)
	if err != nil {
		return nil, definitif{err}
	}
	r, err := s.web.Do(req)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return nil, refus2(r)
	}
	l := &liste{}
	lu := &io.LimitedReader{R: r.Body, N: listeMax + 1}
	if err := json.NewDecoder(lu).Decode(l); err != nil {
		if lu.N <= 0 {
			return nil, definitif{errors.New("liste de fichiers trop longue pour être acceptée")}
		}
		return nil, err
	}
	if !nomSur(l.Nom) || strings.Contains(l.Nom, "/") {
		return nil, definitif{errors.New("nom de dossier refusé")}
	}
	l.Total = 0
	vus := make(map[string]bool, len(l.Fichiers))
	for i := range l.Fichiers {
		f := &l.Fichiers[i]
		k := f.Chemin
		if estWindows { // qui ne distingue pas les majuscules
			k = strings.ToLower(k)
		}
		if !nomSur(f.Chemin) || f.Taille < 0 || strings.Contains(f.Chemin, suffixe) || vus[k] {
			return nil, definitif{fmt.Errorf("nom de fichier refusé : %q", f.Chemin)}
		}
		vus[k] = true
		f.debut = l.Total
		l.Total += f.Taille
	}
	for _, d := range l.Dossiers {
		if !nomSur(d) {
			return nil, definitif{fmt.Errorf("nom de dossier refusé : %q", d)}
		}
	}
	return l, nil
}

// annoncer dit à l'expéditeur où on en est, pour qu'il voie la vraie progression.
func (s *source) annoncer(c *carte) {
	ctx, fin := context.WithTimeout(context.Background(), 5*time.Second)
	defer fin()
	req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("%savancement?fait=%d&carte=%s", s.base, c.fait(), c.texte()), nil)
	if err != nil {
		return
	}
	if r, err := s.web.Do(req); err == nil {
		r.Body.Close()
	}
}

func memeChemin(a, b string) bool { return a == b || estWindows && strings.EqualFold(a, b) }

func nomSur(p string) bool {
	return p != "" && p != "." && !strings.Contains(p, `\`) && filepath.IsLocal(filepath.FromSlash(p))
}

func message(err error) string {
	var d definitif
	if errors.As(err, &d) {
		return d.Error()
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		if ue.Timeout() {
			return "l'expéditeur ne répond pas"
		}
		var ce *tls.CertificateVerificationError
		if errors.As(err, &ce) {
			return "lien incomplet, ou certificat de l'expéditeur invalide"
		}
		return "l'expéditeur est injoignable"
	}
	return err.Error()
}

func (m *Moteur) apercu(ctx context.Context, lien string) (*liste, error) {
	s, err := analyserLien(lien, 1, m.sansPrive)
	if err != nil {
		return nil, err
	}
	defer s.web.CloseIdleConnections()
	return s.liste(ctx)
}

// errExiste : le dossier d'arrivée contient déjà quelque chose, il faut l'accord de l'utilisateur.
var errExiste = errors.New("ce dossier existe déjà à cet endroit")

// recevoir lance une réception. fusion : accepte d'écrire dans un dossier déjà rempli.
func (m *Moteur) recevoir(ctx context.Context, lien, dest string, fusion bool) (*Reception, error) {
	dest, err := m.dossierAutorise(dest)
	if err != nil {
		return nil, err
	}
	l, err := m.apercu(ctx, lien)
	if err != nil {
		return nil, errors.New(message(err))
	}
	r := &Reception{ID: alea(6), Lien: strings.TrimSpace(lien), Nom: l.Nom, Dest: filepath.Join(dest, l.Nom),
		Cree: time.Now().Unix(), Total: l.Total, Nb: len(l.Fichiers)}
	// Le nom vient de l'expéditeur : pas question de remplir en silence un dossier existant.
	m.mu.Lock()
	connue := slices.ContainsFunc(m.receptions, func(q *Reception) bool { return memeChemin(q.Dest, r.Dest) })
	m.mu.Unlock()
	if es, err := os.ReadDir(r.Dest); !fusion && !connue && err == nil && len(es) > 0 {
		return nil, errExiste
	}
	// Même dossier d'arrivée : on remplace l'ancienne réception et on reprend où elle en était.
	for {
		m.mu.Lock()
		i := slices.IndexFunc(m.receptions, func(q *Reception) bool { return memeChemin(q.Dest, r.Dest) })
		if i < 0 {
			break
		}
		q := m.receptions[i]
		m.receptions = slices.Delete(m.receptions, i, i+1)
		m.mu.Unlock()
		q.arreter()
	}
	m.receptions = append([]*Reception{r}, m.receptions...)
	m.lancer(r)
	m.sauver()
	m.mu.Unlock()
	return r, nil
}

// arreter coupe le téléchargement et attend que tout soit écrit. Sans verrou.
func (r *Reception) arreter() {
	if r.annuler != nil {
		r.annuler()
		<-r.fini
	}
}

func (m *Moteur) actionReception(id, action string) error {
	m.mu.Lock()
	i := slices.IndexFunc(m.receptions, func(r *Reception) bool { return r.ID == id })
	if i < 0 {
		m.mu.Unlock()
		return errors.New("réception introuvable")
	}
	r := m.receptions[i]
	switch action {
	case "pause":
		if r.Etat == enCours || r.Etat == enAttente {
			r.Etat, r.Erreur = enPause, ""
			r.annuler()
		}
	case "reprise":
		if r.Etat != enCours {
			if r.annuler != nil {
				r.annuler()
			}
			m.lancer(r)
		}
	case "supprimer":
		m.receptions = slices.Delete(m.receptions, i, i+1)
		m.sauver()
		m.mu.Unlock()
		r.arreter()
		return nil
	default:
		m.mu.Unlock()
		return errors.New("action inconnue")
	}
	m.sauver()
	m.mu.Unlock()
	return nil
}

// arreter coupe tout proprement ; les réceptions en cours repartiront au prochain démarrage.
func (m *Moteur) arreter() {
	m.mu.Lock()
	l := slices.Clone(m.receptions)
	for _, r := range l {
		if r.annuler != nil {
			r.annuler()
		}
	}
	m.sauver()
	m.mu.Unlock()
	for _, r := range l {
		r.arreter()
	}
	m.fermerReseau()
}

// lancer doit être appelé avec mu verrouillé.
func (m *Moteur) lancer(r *Reception) {
	ctx, annuler := context.WithCancel(context.Background())
	precedent := r.fini
	fini := make(chan struct{})
	r.annuler, r.fini, r.Etat, r.Erreur = annuler, fini, enCours, ""
	conns := m.cfg.Connexions
	go func() {
		defer close(fini)
		defer annuler()
		if precedent != nil {
			<-precedent // jamais deux téléchargements sur les mêmes fichiers
		}
		for {
			err := m.telecharger(ctx, r, conns)
			if ctx.Err() != nil {
				return
			}
			m.mu.Lock()
			var d definitif
			switch {
			case err == nil:
				r.Etat, r.Erreur = termine, ""
			case errors.As(err, &d):
				r.Etat, r.Erreur = enErreur, message(err)
			default:
				r.Etat, r.Erreur = enAttente, message(err)
			}
			etat, avertir := r.Etat, m.cfg.Notifications
			m.sauver()
			m.mu.Unlock()
			if etat != enAttente {
				if avertir {
					if etat == termine {
						m.notifier("Réception terminée", "« "+r.Nom+" » est arrivé en entier.")
					} else {
						m.notifier("Réception arrêtée", "« "+r.Nom+" » : "+message(err))
					}
				}
				return
			}
			if dormir(ctx, 15*time.Second) != nil {
				return
			}
			m.mu.Lock()
			if ctx.Err() == nil {
				r.Etat = enCours
			}
			m.mu.Unlock()
		}
	}()
}

type envoi struct {
	fichier
	racine   *os.Root // dossier d'arrivée : rien ne s'écrit en dehors, même par un lien symbolique
	dest     string   // chemin dans ce dossier
	abs      string
	mu       sync.Mutex
	pret     sync.Once
	f        *os.File
	faits    []byte // un octet par bloc : '1' = reçu
	restant  int
	err      error
	sauve    sync.Mutex
	derniere time.Time
}

func (e *envoi) part() string   { return e.dest + suffixe }
func (e *envoi) entete() string { return fmt.Sprintf("%d %d %d\n", e.Taille, e.Mtime, tailleBloc) }

// sauver note les blocs reçus, après les avoir réellement écrits sur le disque.
func (e *envoi) sauver(force bool) {
	e.sauve.Lock()
	defer e.sauve.Unlock()
	if e.f == nil || !force && time.Since(e.derniere) < 5*time.Second {
		return
	}
	e.mu.Lock()
	b := append([]byte(e.entete()), e.faits...)
	e.mu.Unlock()
	if e.f.Sync() == nil {
		e.racine.WriteFile(e.part()+".etat", b, 0o644)
	}
	e.derniere = time.Now()
}

func (e *envoi) ouvrir() {
	defer func() {
		if e.err != nil {
			e.err = definitif{e.err}
		}
	}()
	if d := filepath.Dir(e.dest); d != "." {
		if e.err = e.racine.MkdirAll(d, 0o755); e.err != nil {
			return
		}
	}
	reprise := false
	if b, err := e.racine.ReadFile(e.part() + ".etat"); err == nil {
		h := e.entete()
		if len(b) == len(h)+len(e.faits) && string(b[:len(h)]) == h {
			if i, err := e.racine.Stat(e.part()); err == nil && i.Size() == e.Taille {
				copy(e.faits, b[len(h):])
				reprise = true
			}
		}
	}
	mode := os.O_RDWR | os.O_CREATE
	if !reprise {
		mode |= os.O_TRUNC
	}
	if e.f, e.err = e.racine.OpenFile(e.part(), mode, 0o644); e.err != nil {
		return
	}
	e.err = e.f.Truncate(e.Taille) // réserve la place
	e.derniere = time.Now()
}

func (e *envoi) terminer() error {
	e.sauve.Lock()
	defer e.sauve.Unlock()
	f := e.f
	e.f = nil
	if err := f.Close(); err != nil {
		return err
	}
	// Avant le renommage : un antivirus peut tenir le fichier un court instant.
	var err error
	for i := range 20 {
		if err = e.racine.Rename(e.part(), e.dest); err == nil {
			break
		}
		time.Sleep(time.Duration(i+1) * 50 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	e.racine.Remove(e.part() + ".etat")
	if e.Exec && !estWindows {
		e.racine.Chmod(e.dest, 0o755)
	}
	marquerWeb(e.abs) // avant la date : l'écrire la modifierait
	t := time.UnixMilli(e.Mtime)
	return e.racine.Chtimes(e.dest, t, t)
}

// complet : même taille, et pas plus ancien que l'original. Un fichier reçu par le
// navigateur porte la date du téléchargement : il ne faut pas le reprendre à zéro.
func complet(racine *os.Root, dest string, f fichier) bool {
	s, err := racine.Stat(dest)
	return err == nil && s.Mode().IsRegular() && s.Size() == f.Taille && s.ModTime().Unix() >= f.Mtime/1000
}

func (m *Moteur) telecharger(ctx context.Context, r *Reception, conns int) error {
	s, err := analyserLien(r.Lien, conns, m.sansPrive)
	if err != nil {
		return err
	}
	defer s.web.CloseIdleConnections()
	l, err := s.liste(ctx)
	if err != nil {
		return err
	}
	c := &carte{total: l.Total}
	m.mu.Lock()
	r.Total, r.Nb, r.carte = l.Total, len(l.Fichiers), c
	m.mu.Unlock()

	if err := os.MkdirAll(r.Dest, 0o755); err != nil {
		return definitif{err}
	}
	racine, err := os.OpenRoot(r.Dest)
	if err != nil {
		return definitif{err}
	}
	defer racine.Close()
	for _, d := range l.Dossiers {
		if err := racine.MkdirAll(filepath.FromSlash(d), 0o755); err != nil {
			return definitif{err}
		}
	}
	var aFaire []*envoi
	var besoin int64
	for _, f := range l.Fichiers {
		e := &envoi{fichier: f, racine: racine, dest: filepath.FromSlash(f.Chemin), abs: filepath.Join(r.Dest, filepath.FromSlash(f.Chemin))}
		if complet(racine, e.dest, f) {
			c.ajouter(f.debut, f.Taille)
			continue
		}
		if i, err := racine.Stat(e.part()); err != nil || i.Size() != f.Taille {
			besoin += f.Taille
		}
		aFaire = append(aFaire, e)
	}
	if libre, err := espaceLibre(r.Dest); err == nil && besoin > libre {
		return definitif{fmt.Errorf("il manque %s sur le disque : libère de la place ou choisis un autre dossier", octets(float64(besoin-libre)))}
	}

	ctx, annuler := context.WithCancelCause(ctx)
	defer annuler(nil)
	type tache struct {
		e *envoi
		n int
	}
	taches := make(chan tache)
	go func() {
		defer close(taches)
		for _, e := range aFaire {
			nb := max(1, int((e.Taille+tailleBloc-1)/tailleBloc))
			e.faits, e.restant = []byte(strings.Repeat("0", nb)), nb
			for n := range nb {
				select {
				case taches <- tache{e, n}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	var wg sync.WaitGroup
	for range conns {
		wg.Go(func() {
			buf := make([]byte, 256<<10)
			for t := range taches {
				e := t.e
				e.pret.Do(e.ouvrir)
				debut := int64(t.n) * tailleBloc
				long := min(tailleBloc, e.Taille-debut)
				e.mu.Lock()
				err, deja := e.err, e.faits[t.n] == '1'
				e.mu.Unlock()
				if err == nil && deja {
					c.ajouter(e.debut+debut, long)
				} else if err == nil && long > 0 {
					err = m.bloc(ctx, s, r, c, e, debut, long, buf)
				}
				e.mu.Lock()
				if err != nil && e.err == nil {
					e.err = err
				}
				if err == nil {
					e.faits[t.n] = '1'
				}
				e.restant--
				dernier, bon := e.restant == 0, e.err == nil
				e.mu.Unlock()
				if dernier && bon {
					if err := e.terminer(); err != nil {
						annuler(definitif{err})
					}
					continue
				}
				if bon {
					e.sauver(false)
				}
				if err != nil && !errors.As(err, new(refuse)) {
					annuler(err) // un fichier refusé n'arrête pas les autres, une panne si
				}
			}
		})
	}
	termineOK := make(chan struct{})
	go func() {
		for {
			s.annoncer(c)
			select {
			case <-time.After(3 * time.Second):
			case <-termineOK:
				return
			}
		}
	}()
	wg.Wait()
	close(termineOK)
	var echecs []string
	for _, e := range aFaire {
		if e.f != nil {
			e.sauver(true)
			e.f.Close()
		}
		if e.err != nil {
			echecs = append(echecs, e.Chemin+" : "+message(e.err))
		}
	}
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	s.annoncer(c)
	if n := len(echecs); n > 0 {
		return definitif{fmt.Errorf("%d fichier(s) non reçu(s). %s", n, strings.Join(echecs[:min(n, 3)], " ; "))}
	}
	return nil
}

// refuse : le serveur refuse ce fichier précis (modifié, illisible...).
type refuse struct{ error }

func (m *Moteur) bloc(ctx context.Context, s *source, r *Reception, c *carte, e *envoi, debut, long int64, buf []byte) error {
	var recu int64
	var err error
	for essai := 0; essai < 5; {
		avant := recu
		if err = m.morceau(ctx, s, r, c, e, debut, long, &recu, buf); err == nil {
			return nil
		}
		var d definitif
		var f refuse
		if ctx.Err() != nil || errors.As(err, &d) || errors.As(err, &f) {
			break
		}
		if recu > avant {
			essai = 0 // ça avance encore
		}
		essai++
		if dormir(ctx, time.Second<<essai/2) != nil {
			break
		}
	}
	c.ajouter(e.debut+debut, -recu)
	return err
}

func (m *Moteur) morceau(ctx context.Context, s *source, r *Reception, c *carte, e *envoi, debut, long int64, recu *int64, buf []byte) error {
	ctx, annuler := context.WithCancel(ctx)
	defer annuler()
	garde := time.AfterFunc(time.Minute, annuler) // coupe une connexion figée
	defer garde.Stop()
	req, err := http.NewRequestWithContext(ctx, "GET", s.base+"b/"+url.PathEscape(e.ID), nil)
	if err != nil {
		return definitif{err}
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", debut+*recu, debut+long-1))
	rep, err := s.web.Do(req)
	if err != nil {
		return err
	}
	defer rep.Body.Close()
	switch rep.StatusCode {
	case http.StatusPartialContent:
	case http.StatusForbidden, http.StatusConflict, http.StatusGone:
		return refuse{refus2(rep)}
	default:
		return refus2(rep)
	}
	if v := fmt.Sprintf("bytes %d-%d/%d", debut+*recu, debut+long-1, e.Taille); rep.Header.Get("Content-Range") != v {
		return definitif{errors.New("réponse incohérente du serveur")}
	}
	for *recu < long {
		n, err := rep.Body.Read(buf[:min(int64(m.recep.morceau()), long-*recu)])
		if n > 0 {
			garde.Reset(time.Minute)
			if _, e2 := e.f.WriteAt(buf[:n], debut+*recu); e2 != nil {
				return definitif{e2}
			}
			c.ajouter(e.debut+debut+*recu, int64(n))
			*recu += int64(n)
			r.octets.total.Add(int64(n))
			if m.recep.attendre(ctx, n) != nil && *recu < long {
				return ctx.Err()
			}
			garde.Reset(time.Minute)
		}
		if err != nil && *recu < long {
			return err
		}
	}
	return nil
}

func octets(n float64) string {
	for _, u := range []string{"o", "Ko", "Mo", "Go"} {
		if n < 1000 {
			if u == "o" {
				return fmt.Sprintf("%.0f o", n)
			}
			return strings.Replace(fmt.Sprintf("%.1f %s", n, u), ".", ",", 1)
		}
		n /= 1000
	}
	return strings.Replace(fmt.Sprintf("%.2f To", n), ".", ",", 1)
}
