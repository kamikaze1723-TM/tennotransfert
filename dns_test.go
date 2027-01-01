//go:build !windows

package main

import (
	"bytes"
	"math/rand"
	"testing"
)

func TestDNS(t *testing.T) {
	d := &dns{zone: "p2p.ex.fr", maitre: "ex.fr", connu: func(i string) bool { return i == "abc" }, textes: func(string) []string { return []string{"preuve"} }}
	q := func(n string, typ byte) []byte {
		b := append([]byte{1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, nomDNS(n)...)
		return d.repondre(append(b, 0, typ, 0, 1), 512)
	}
	for _, c := range []struct {
		n    string
		t    byte
		code byte
		fin  []byte
	}{
		{"1-2-3-4.abc.P2P.ex.fr", tA, 0, []byte{0, 4, 1, 2, 3, 4}},
		{"1-2-3-4.autre.p2p.ex.fr", tA, 3, nil},
		{"999-2-3-4.abc.p2p.ex.fr", tA, 3, nil},
		{"_acme-challenge.abc.p2p.ex.fr", tTXT, 0, []byte("\x06preuve")},
		{"google.com", tA, 5, nil},
		{"p2p.ex.fr", tNS, 0, nomDNS("ex.fr")},
	} {
		r := q(c.n, c.t)
		if r == nil || r[3]&15 != c.code || !bytes.HasSuffix(r, c.fin) {
			t.Errorf("%s : %x", c.n, r)
		}
	}
	bon := append([]byte{1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, append(nomDNS("1-2-3-4.abc.p2p.ex.fr"), 0, 1, 0, 1)...)
	for range 200000 { // aucune entrée ne doit faire planter le serveur
		b := bytes.Clone(bon[:rand.Intn(len(bon)+1)])
		for range rand.Intn(4) {
			if len(b) > 0 {
				b[rand.Intn(len(b))] = byte(rand.Int())
			}
		}
		d.repondre(b, 512)
	}
}
