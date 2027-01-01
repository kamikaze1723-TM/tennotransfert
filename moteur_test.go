package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNomSur(t *testing.T) {
	for _, p := range []string{"", ".", "..", "../x", "/etc/x", `a\..\b`, "a/../../b"} {
		if nomSur(p) {
			t.Error(p)
		}
	}
	if !nomSur("a/é b.txt") {
		t.Error("refus à tort")
	}
}

func TestCarte(t *testing.T) {
	for _, total := range []int64{0, 1, 239, 240, 241, 1e6 + 7} {
		c := &carte{total: total}
		c.ajouter(0, total)
		if c.fait() != total {
			t.Error(total, c.fait())
		}
		c.ajouter(0, -total)
		if c.fait() != 0 {
			t.Error("retrait", total)
		}
	}
}

func TestMotDePasse(t *testing.T) {
	h := hacher("correct horse")
	if !verifierMDP(h, "correct horse") || verifierMDP(h, "autre") || verifierMDP("", "") {
		t.Fatal()
	}
}

func TestRacine(t *testing.T) {
	m := &Moteur{racine: t.TempDir()}
	dehors := t.TempDir()
	os.Symlink(dehors, filepath.Join(m.racine, "lien"))
	for _, p := range []string{dehors, filepath.Join(m.racine, ".."), filepath.Join(m.racine, "lien"), "relatif", ""} {
		if _, err := m.dossierAutorise(p); err == nil {
			t.Error("accepté :", p)
		}
	}
	if _, err := m.dossierAutorise(m.racine); err != nil {
		t.Error(err)
	}
}

func TestTransfert(t *testing.T) {
	src, dst := filepath.Join(t.TempDir(), "jeu"), t.TempDir()
	os.MkdirAll(filepath.Join(src, "a", "vide"), 0o755)
	gros := make([]byte, 2*tailleBloc+12345)
	rand.Read(gros)
	fichiers := map[string][]byte{"gros.bin": gros, "zero": {}, "a/é #1 %20.txt": []byte("salut")}
	for n, b := range fichiers {
		if err := os.WriteFile(filepath.Join(src, n), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	a, err := nouveauMoteur(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b, err := nouveauMoteur(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer servirDouble(ln, a.choisirCertificat(func() tls.Certificate { return a.cert }), a, a)()
	p, err := a.partager(src, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	lien := a.lienVers(p, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port)
	if _, err := b.recevoir(context.Background(), lien[:len(lien)-4]+"zzzz", dst, false); err == nil {
		t.Fatal("empreinte fausse acceptée")
	}
	// Un dossier du même nom est déjà là : il faut un accord, puis son contenu est remplacé.
	os.MkdirAll(filepath.Join(dst, "jeu"), 0o755)
	os.WriteFile(filepath.Join(dst, "jeu", "zero"), []byte("ancien"), 0o644)
	if _, err := b.recevoir(context.Background(), lien, dst, false); err != errExiste {
		t.Fatal("dossier existant rempli sans accord :", err)
	}
	b.sansPrive = true
	if _, err := b.recevoir(context.Background(), lien, dst, true); err == nil {
		t.Fatal("adresse interne acceptée")
	}
	b.sansPrive = false
	r, err := b.recevoir(context.Background(), lien, dst, true)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-r.fini:
	case <-time.After(30 * time.Second):
		t.Fatal("trop long")
	}
	if r.Etat != termine {
		t.Fatal(r.Etat, r.Erreur)
	}
	for n, x := range fichiers {
		y, err := os.ReadFile(filepath.Join(dst, "jeu", n))
		if err != nil || !bytes.Equal(x, y) {
			t.Error(n, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dst, "jeu", "a", "vide")); err != nil {
		t.Error(err)
	}
	if estWindows {
		if z, err := os.ReadFile(filepath.Join(dst, "jeu", "gros.bin") + ":Zone.Identifier"); err != nil || !bytes.Contains(z, []byte("ZoneId=3")) {
			t.Error("marque du Web absente :", err)
		}
	}
	if i, err := os.Stat(filepath.Join(dst, "jeu", "gros.bin")); err != nil || i.ModTime().Unix() != func() int64 { j, _ := os.Stat(filepath.Join(src, "gros.bin")); return j.ModTime().Unix() }() {
		t.Error("date du fichier perdue")
	}
	a.actionPartage(p.ID, "supprimer")
	if _, err := b.apercu(context.Background(), lien); err == nil {
		t.Error("lien encore valable après suppression")
	}
}

func TestDepot(t *testing.T) {
	if estWindows {
		t.Skip("les dossiers ouverts ne se simulent que hors de Windows")
	}
	d := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("TENNO_ESSAI_EXPLORATEUR", d)
	os.MkdirAll(filepath.Join(d, "jeu", "sous"), 0o755)
	os.WriteFile(filepath.Join(d, "a.zip"), []byte("abc"), 0o644)
	os.WriteFile(filepath.Join(d, "secret"), []byte("non"), 0o644)
	i, _ := os.Stat(filepath.Join(d, "a.zip"))
	m, err := nouveauMoteur(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if m.deposer([]depot{{Nom: "a.zip", Taille: 4, Modifie: i.ModTime().UnixMilli()}}) == nil ||
		m.deposer([]depot{{Nom: "jeu", Dossier: true, Enfants: []string{"autre"}}}) == nil {
		t.Error("mauvais élément accepté")
	}
	if err := m.deposer([]depot{{Nom: "jeu", Dossier: true, Enfants: []string{"sous"}}}); err != nil || m.partages[0].Nom != "jeu" {
		t.Error(err)
	}
	if err := m.deposer([]depot{{Nom: "a.zip", Taille: 3, Modifie: i.ModTime().UnixMilli()}}); err != nil {
		t.Fatal(err)
	}
	p := m.partages[0]
	l, _, err := scanner(p.Chemin, p.Nom, p.Elements)
	if err != nil || p.Nom != "a" || len(l.Fichiers) != 1 || l.Fichiers[0].Chemin != "a.zip" || len(l.Dossiers) != 0 {
		t.Error("contenu inattendu", l, err)
	}
}

// Un dossier déjà pris par le navigateur, sans ses .dll : l'application ne prend que le reste.
func TestCompleterNavigateur(t *testing.T) {
	src, dst := filepath.Join(t.TempDir(), "jeu"), t.TempDir()
	os.MkdirAll(src, 0o755)
	os.MkdirAll(filepath.Join(dst, "jeu"), 0o755)
	os.WriteFile(filepath.Join(src, "gros.pak"), make([]byte, 5e6), 0o644)
	os.WriteFile(filepath.Join(src, "vieux.txt"), []byte("neuf"), 0o644)
	os.WriteFile(filepath.Join(src, "a.dll"), []byte("dll"), 0o644)
	hier := time.Now().Add(-24 * time.Hour)
	for _, n := range []string{"gros.pak", "vieux.txt", "a.dll"} {
		os.Chtimes(filepath.Join(src, n), hier, hier)
	}
	os.WriteFile(filepath.Join(dst, "jeu", "gros.pak"), make([]byte, 5e6), 0o644)
	os.WriteFile(filepath.Join(dst, "jeu", "vieux.txt"), []byte("test"), 0o644)
	os.Chtimes(filepath.Join(dst, "jeu", "vieux.txt"), hier.Add(-time.Hour), hier.Add(-time.Hour))
	a, _ := nouveauMoteur(t.TempDir())
	b, _ := nouveauMoteur(t.TempDir())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer servirDouble(ln, a.choisirCertificat(func() tls.Certificate { return a.cert }), a, a)()
	p, err := a.partager(src, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	r, err := b.recevoir(context.Background(), a.lienVers(p, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port), dst, true)
	if err != nil {
		t.Fatal(err)
	}
	<-r.fini
	if n := r.octets.total.Load(); r.Etat != termine || n != 7 {
		t.Fatal(r.Etat, r.Erreur, n, "octets reçus au lieu de 7")
	}
	if x, _ := os.ReadFile(filepath.Join(dst, "jeu", "vieux.txt")); string(x) != "neuf" {
		t.Error("ancienne version gardée")
	}
}
