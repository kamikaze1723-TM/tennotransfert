//go:build !windows

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const estWindows = false

var pasIci = errors.New("disponible seulement sous Windows")

func demarrageAuto(bool) error        { return pasIci }
func enregistrerProtocole(bool) error { return nil }
func oublierAncienNom()               {}
func fenetresExplorateur() []string   { return filepath.SplitList(os.Getenv("TENNO_ESSAI_EXPLORATEUR")) }
func antiVeille(bool)                 {}
func notifier(_, _ string)            {}
func marquerWeb(string)               {}
func boucleIcone(_, _ func())         {}
func fermerIcone()                    {}
func erreurFatale(s string)           { fmt.Fprintln(os.Stderr, "ERREUR :", s) }
func ouvrirDossier(p string) error    { return exec.Command("xdg-open", p).Start() }
func lecteurs() []string              { return []string{"/"} }

func ouvrirFenetre(url, _ string) error {
	fmt.Println("Interface :", url)
	return nil
}

func espaceLibre(p string) (int64, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(p, &s); err != nil {
		return 0, err
	}
	return int64(s.Bavail) * int64(s.Bsize), nil
}

func vitesseCarte(ip net.IP) int {
	i := interfaceDe(ip)
	if i == nil {
		return 0
	}
	b, _ := os.ReadFile("/sys/class/net/" + i.Name + "/speed")
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return max(0, n)
}
