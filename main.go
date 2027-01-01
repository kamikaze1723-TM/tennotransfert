// TennoTransfert : envoie un dossier complet, sans compression, par un simple lien.
//
//	tennotransfert                      l'application (interface + tâche de fond)
//	tennotransfert --fond               pareil, sans ouvrir la fenêtre
//	tennotransfert <dossier ou lien>    ouvre l'application sur ce dossier ou ce lien
//	tennotransfert serveur              version sans écran, administrée par le web
//	tennotransfert annuaire             le service derrière transfert.tennocore.com
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func main() {
	arg := ""
	if len(os.Args) > 1 {
		arg = os.Args[1]
	}
	var err error
	switch arg {
	case "serveur":
		err = serveur()
	case "annuaire":
		err = annuaire()
	case "version", "--version":
		fmt.Println(version)
	default:
		err = bureau(arg)
	}
	if err != nil {
		erreurFatale(err.Error())
		os.Exit(1)
	}
}

func signaux() <-chan os.Signal {
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	return c
}

// ---- Application sur PC ----

type instance struct{ Hote, Cle, Version string }

func (i instance) appeler(route string, corps any) error {
	b, _ := json.Marshal(corps)
	req, err := http.NewRequest("POST", "http://"+i.Hote+"/api/"+route, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("X-Partage", "1")
	req.AddCookie(&http.Cookie{Name: nomCookie(i.Hote), Value: i.Cle})
	c := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}}
	r, err := c.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", r.StatusCode)
	}
	return nil
}

func (i instance) url() string { return "http://" + i.Hote + "/?cle=" + i.Cle }

// Le port est dans le nom : les cookies de 127.0.0.1 sont communs à tous les ports.
func nomCookie(hote string) string {
	_, p, _ := net.SplitHostPort(hote)
	return "partage_" + p
}

// reprendreAncien récupère les réglages, liens et réceptions de l'application
// quand elle s'appelait « Partage ». L'ancienne est d'abord fermée si elle tourne.
func reprendreAncien(dir string) bool {
	vieux := filepath.Join(filepath.Dir(dir), "Partage")
	if _, err := os.Stat(filepath.Join(dir, "etat.json")); err == nil {
		return false
	}
	if _, err := os.Stat(filepath.Join(vieux, "etat.json")); err != nil {
		return false
	}
	fi := filepath.Join(vieux, "instance.json")
	if b, err := os.ReadFile(fi); err == nil {
		var i instance
		if json.Unmarshal(b, &i) == nil && i.appeler("quitter", struct{}{}) == nil {
			for range 100 {
				if _, err := os.Stat(fi); err != nil {
					break
				}
				time.Sleep(200 * time.Millisecond)
			}
		}
	}
	if os.MkdirAll(dir, 0o700) != nil {
		return false
	}
	// etat.json en dernier : sa présence marque une reprise complète.
	for _, n := range []string{"cle.pem", "certificat.pem", "etat.json"} {
		b, err := os.ReadFile(filepath.Join(vieux, n))
		if err != nil || ecrireAtomique(filepath.Join(dir, n), b) != nil {
			return false
		}
	}
	return true
}

func bureau(arg string) error {
	dir := os.Getenv("TENNO_DONNEES")
	if dir == "" {
		c, err := os.UserConfigDir()
		if err != nil {
			return err
		}
		dir = filepath.Join(c, "TennoTransfert")
	}
	reprise := reprendreAncien(dir)
	fond := arg == "--fond"
	demande := map[string]string{}
	if strings.Contains(arg, "://") {
		demande["lien"] = versHTTP(arg)
	} else if arg != "" && !fond {
		if p, err := filepath.Abs(strings.Trim(arg, `"`)); err == nil {
			demande["chemin"] = p
			if i, err := os.Stat(p); err == nil && !i.IsDir() {
				demande["chemin"], demande["nom"] = filepath.Dir(p), filepath.Base(p)
			}
		}
	}

	// Déjà lancé : on lui passe la demande et on ouvre sa fenêtre.
	fi := filepath.Join(dir, "instance.json")
	if b, err := os.ReadFile(fi); err == nil {
		var i instance
		ok := json.Unmarshal(b, &i) == nil && i.Hote != ""
		if ok && i.Version != version && i.appeler("quitter", struct{}{}) == nil {
			// Une autre version tourne : on prend sa place, les réceptions reprennent.
			for range 100 {
				if _, err := os.Stat(fi); err != nil {
					break
				}
				time.Sleep(200 * time.Millisecond)
			}
			time.Sleep(500 * time.Millisecond)
		} else if ok && i.appeler("demande", demande) == nil {
			if fond {
				return nil
			}
			return ouvrirFenetre(i.url(), dir)
		}
	}

	m, err := nouveauMoteur(dir)
	if err != nil {
		return err
	}
	m.bureau = true
	if f, err := os.OpenFile(filepath.Join(dir, "journal.txt"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600); err == nil {
		log.SetOutput(f)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	i := instance{ln.Addr().String(), alea(24), version}
	b, _ := json.Marshal(i)
	if err := ecrireAtomique(fi, b); err != nil {
		return err
	}
	var une sync.Once
	fini := make(chan struct{})
	quitter := func() {
		une.Do(func() {
			m.arreter()
			os.Remove(fi)
			close(fini)
			fermerIcone()
		})
	}
	a := &Admin{m: m, hote: i.Hote, cle: i.Cle, cookie: nomCookie(i.Hote), quitter: quitter, sessions: map[string]time.Time{}}
	if len(demande) > 0 {
		a.aOuvrir = demande
	}
	go (&http.Server{Handler: a, ReadHeaderTimeout: 10 * time.Second}).Serve(ln)
	m.notifier = notifier
	m.demarrer()
	if reprise {
		oublierAncienNom()
	}
	if m.cfg.Demarrage { // le programme a pu changer de place
		if err := demarrageAuto(true); err != nil {
			log.Println("démarrage automatique :", err)
		}
	}
	if m.cfg.LiensApp {
		if err := enregistrerProtocole(true); err != nil {
			log.Println("liens tennotransfert:// :", err)
		}
	}
	ouvrir := func() {
		if err := ouvrirFenetre(i.url(), dir); err != nil {
			erreurFatale(err.Error())
		}
	}
	go func() { <-signaux(); quitter() }()
	if !fond {
		ouvrir()
	}
	boucleIcone(ouvrir, quitter) // bloque sous Windows, jusqu'à « Quitter »
	<-fini
	return nil
}

// ---- Version serveur ----

func env(cle, defaut string) string {
	if v := os.Getenv(cle); v != "" {
		return v
	}
	return defaut
}

func oui(cle string) bool {
	v := strings.ToLower(os.Getenv(cle))
	return v == "1" || v == "oui" || v == "true"
}

func serveur() error {
	racine, err := filepath.Abs(env("TENNO_RACINE", "/data"))
	if err != nil {
		return err
	}
	if racine, err = filepath.EvalSymlinks(racine); err != nil {
		return fmt.Errorf("le dossier des fichiers (TENNO_RACINE) est inaccessible : %w", err)
	}
	dir, err := filepath.Abs(env("TENNO_DONNEES", "/config"))
	if err != nil {
		return err
	}
	if rel, err := filepath.Rel(racine, dir); err == nil && filepath.IsLocal(rel) {
		return fmt.Errorf("TENNO_DONNEES (%s) ne doit pas être dans TENNO_RACINE : tes clés seraient partageables", dir)
	}
	_, e := os.Stat(filepath.Join(dir, "etat.json"))
	premier := os.IsNotExist(e)
	m, err := nouveauMoteur(dir)
	if err != nil {
		return err
	}
	m.racine, m.proxy, m.sansPrive = racine, oui("TENNO_PROXY"), !oui("TENNO_RESEAU_LOCAL")
	if premier {
		m.cfg.Reception, m.cfg.UPnP, m.cfg.PortAuto, m.cfg.Demarrage, m.cfg.LiensApp = racine, false, false, false, false
	}
	// Les variables d'environnement l'emportent sur les réglages enregistrés.
	for k, d := range map[string]*int{"TENNO_PORT": &m.cfg.Port, "TENNO_PORT_PUBLIC": &m.cfg.PortPublic} {
		if v := os.Getenv(k); v != "" {
			if *d, err = strconv.Atoi(v); err != nil {
				return fmt.Errorf("%s doit être un nombre", k)
			}
		}
	}
	m.cfg.Adresse = strings.TrimSuffix(env("TENNO_ADRESSE", m.cfg.Adresse), "/")
	m.cfg.Cert, m.cfg.Cle = env("TENNO_CERT", m.cfg.Cert), env("TENNO_CLE", m.cfg.Cle)
	if err := m.cfg.verifier(); err != nil {
		return err
	}
	if v := os.Getenv("TENNO_MOT_DE_PASSE"); v != "" {
		if len(v) < 10 {
			return fmt.Errorf("TENNO_MOT_DE_PASSE doit faire au moins 10 caractères")
		}
		if !verifierMDP(m.mdp, v) {
			m.mdp = hacher(v)
		}
	} else if m.mdp == "" {
		v := alea(12)
		m.mdp = hacher(v)
		fmt.Println("\n  Mot de passe d'administration (affiché une seule fois) :", v)
	}
	m.sauver()

	adresse := env("TENNO_ADMIN", "127.0.0.1:8444")
	ln, err := net.Listen("tcp", adresse)
	if err != nil {
		return err
	}
	a := &Admin{m: m, cookie: "partage_admin", sessions: map[string]time.Time{}}
	var enClair http.Handler = a
	if !m.proxy {
		enClair = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://"+r.Host+"/", http.StatusTemporaryRedirect)
		})
	}
	servirDouble(ln, m.choisirCertificat(func() tls.Certificate {
		m.mu.Lock()
		c := m.cfg
		m.mu.Unlock()
		return m.certificat(c)
	}), enClair, a)
	m.demarrer()
	fmt.Printf("\n  TennoTransfert %s\n  Fichiers       : %s\n  Partage public : port %d\n  Administration : https://<ton-serveur>%s\n\n", version, racine, m.cfg.Port, adresse[strings.LastIndex(adresse, ":"):])
	<-signaux()
	m.arreter()
	return nil
}
