package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func appel(a *Admin, ip, route, corps string, c *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/api/"+route, strings.NewReader(corps))
	r.RemoteAddr = ip + ":1234"
	r.Header.Set("X-Partage", "1")
	if c != nil {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}

func TestConnexion(t *testing.T) {
	m, err := nouveauMoteur(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m.mdp = hacher("bon mot de passe")
	a := &Admin{m: m, cookie: "partage_admin", sessions: map[string]time.Time{}}

	if w := appel(a, "9.9.9.9", "etat", "{}", nil); w.Code != 401 {
		t.Fatal("accès sans connexion :", w.Code)
	}
	r := httptest.NewRequest("POST", "/api/connexion", strings.NewReader(`{"MotDePasse":"bon mot de passe"}`))
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("requête d'un autre site acceptée :", w.Code)
	}

	// Cinq erreurs : cette adresse attend, les autres non.
	for range 5 {
		a.rater("6.6.6.6")
	}
	if w := appel(a, "6.6.6.6", "connexion", `{"MotDePasse":"bon mot de passe"}`, nil); w.Code != 429 {
		t.Fatal("adresse bloquée acceptée :", w.Code)
	}
	w = appel(a, "7.7.7.7", "connexion", `{"MotDePasse":"bon mot de passe"}`, nil)
	if w.Code != 200 || len(w.Result().Cookies()) != 1 {
		t.Fatal("connexion refusée :", w.Code, w.Body)
	}
	c := w.Result().Cookies()[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Secure {
		t.Error("cookie mal réglé :", c)
	}

	// Sans l'ancien mot de passe, une session ne peut pas le changer.
	if w := appel(a, "7.7.7.7", "motdepasse", `{"MotDePasse":"nouveau mot de passe"}`, c); w.Code != 400 {
		t.Fatal("mot de passe changé sans l'ancien :", w.Code)
	}
	if w := appel(a, "7.7.7.7", "motdepasse", `{"Ancien":"bon mot de passe","MotDePasse":"nouveau mot de passe"}`, c); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if w := appel(a, "7.7.7.7", "etat", "{}", c); w.Code != 401 {
		t.Error("ancienne session encore valable :", w.Code)
	}
	if !verifierMDP(m.mdp, "nouveau mot de passe") {
		t.Error("mot de passe non changé")
	}
}

func TestCookieSur(t *testing.T) {
	m := &Moteur{proxy: true}
	a := &Admin{m: m, cookie: "c"}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	a.poserCookie(w, r, "v", 0)
	if !w.Result().Cookies()[0].Secure {
		t.Error("cookie non réservé au HTTPS derrière le proxy")
	}
}

func TestSensible(t *testing.T) {
	for _, p := range []string{".env", "a/.git", "x/ID_RSA", "cles/serveur.PEM", "coffre.kdbx"} {
		if !sensible(p) {
			t.Error(p)
		}
	}
	for _, p := range []string{"photo.jpg", ".git/config", "environnement.txt"} {
		if sensible(p) {
			t.Error("à tort :", p)
		}
	}
}

func TestAdresseInterne(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.1", "169.254.169.254", "100.64.0.1", "::1", "fe80::1", "fd00::1", "0.0.0.0", "::ffff:127.0.0.1"} {
		if !adresseInterne(net.ParseIP(ip)) {
			t.Error(ip)
		}
	}
	for _, ip := range []string{"1.1.1.1", "2001:4860:4860::8888"} {
		if adresseInterne(net.ParseIP(ip)) {
			t.Error("à tort :", ip)
		}
	}
}

// Une liste envoyée par un expéditeur malveillant ne doit ni sortir du dossier ni saturer la mémoire.
func TestListeHostile(t *testing.T) {
	var corps func(w io.Writer)
	h := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { corps(w) }))
	defer h.Close()
	s := &source{base: h.URL + "/jeton/", web: h.Client()}
	listes := []string{
		`{"nom":"../x","fichiers":[]}`,
		`{"nom":"a/b","fichiers":[]}`,
		`{"nom":"x","fichiers":[{"p":"../../etc/passwd","s":1}]}`,
		`{"nom":"x","fichiers":[{"p":"a\\b","s":1}]}`,
		`{"nom":"x","fichiers":[{"p":"a","s":-5}]}`,
		`{"nom":"x","fichiers":[{"p":"a","s":1},{"p":"a","s":1}]}`,
		`{"nom":"x","fichiers":[{"p":"a.partage-partiel","s":1}]}`,
		`{"nom":"x","fichiers":[],"dossiers":["../y"]}`,
	}
	if estWindows { // ailleurs, « C: » et « A » à côté de « a » sont des noms ordinaires
		listes = append(listes, `{"nom":"x","fichiers":[{"p":"C:/Windows/x","s":1}]}`, `{"nom":"x","fichiers":[{"p":"a","s":1},{"p":"A","s":1}]}`)
	}
	for _, l := range listes {
		corps = func(w io.Writer) { io.WriteString(w, l) }
		if _, err := s.liste(context.Background()); err == nil {
			t.Error("liste acceptée :", l)
		}
	}
	corps = func(w io.Writer) {
		io.WriteString(w, `{"nom":"x","fichiers":[`)
		ligne := strings.Repeat(`{"p":"`+strings.Repeat("a", 1000)+`","s":1},`, 1000)
		for range listeMax/len(ligne) + 2 {
			if _, err := io.WriteString(w, ligne); err != nil {
				return
			}
		}
	}
	_, err := s.liste(context.Background())
	if err == nil || !strings.Contains(fmt.Sprint(err), "trop longue") {
		t.Error("liste géante :", err)
	}
}
