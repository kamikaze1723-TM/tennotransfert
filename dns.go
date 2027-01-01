//go:build !windows

package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

// Petit serveur DNS, seul maître de la zone. Il répond à :
//
//	1-2-3-4.<pc>.zone       A    1.2.3.4, si ce PC est connu
//	_acme-challenge.<pc>.zone TXT  preuve pour le certificat, le temps de la demande
type dns struct {
	zone   string // sans point final
	maitre string // nom du serveur, pour NS et SOA
	connu  func(id string) bool
	textes func(id string) []string
}

const (
	tA, tNS, tSOA, tTXT, tTOUT = 1, 2, 6, 16, 255
)

func nomDNS(n string) []byte {
	b := []byte{}
	for _, l := range strings.Split(n, ".") {
		b = append(append(b, byte(len(l))), l...)
	}
	return append(b, 0)
}

func ipDuNom(l string) net.IP {
	ip := net.ParseIP(strings.ReplaceAll(l, "-", "."))
	if ip == nil || strings.Contains(l, ".") {
		return nil
	}
	return ip.To4()
}

// repondre rend nil si la question est illisible.
func (d *dns) repondre(q []byte, max int) []byte {
	if len(q) < 12 || q[2]&0x80 != 0 || binary.BigEndian.Uint16(q[4:]) != 1 {
		return nil
	}
	var labels []string
	i := 12
	for {
		if i >= len(q) {
			return nil
		}
		n := int(q[i])
		i++
		if n == 0 {
			break
		}
		if n > 63 || i+n > len(q) || i > 12+255 {
			return nil
		}
		labels = append(labels, strings.ToLower(string(q[i:i+n])))
		i += n
	}
	if i+4 > len(q) {
		return nil
	}
	typ := binary.BigEndian.Uint16(q[i:])
	question := q[12 : i+4]
	entete := func(code byte, na, nn uint16) []byte {
		r := make([]byte, 12, 512)
		copy(r, q[:2])
		r[2] = 0x80 | q[2]&0x79 | 0x04 // réponse faisant autorité
		r[3] = code
		binary.BigEndian.PutUint16(r[4:], 1)
		binary.BigEndian.PutUint16(r[6:], na)
		binary.BigEndian.PutUint16(r[8:], nn)
		return append(r, question...)
	}
	if q[2]&0x78 != 0 {
		return entete(4, 0, 0) // opération inconnue
	}
	nom := strings.Join(labels, ".")
	if nom != d.zone && !strings.HasSuffix(nom, "."+d.zone) {
		r := entete(5, 0, 0) // hors zone
		r[2] &^= 0x04
		return r
	}
	ajouter := func(r, proprio []byte, t uint16, ttl uint32, data []byte) []byte {
		r = append(r, proprio...)
		r = binary.BigEndian.AppendUint16(r, t)
		r = binary.BigEndian.AppendUint16(r, 1)
		r = binary.BigEndian.AppendUint32(r, ttl)
		r = binary.BigEndian.AppendUint16(r, uint16(len(data)))
		return append(r, data...)
	}
	soa := append(nomDNS(d.maitre), nomDNS("hostmaster."+d.maitre)...)
	for _, v := range []uint32{1, 3600, 600, 86400, 30} {
		soa = binary.BigEndian.AppendUint32(soa, v)
	}
	soi := []byte{0xc0, 12} // renvoi au nom de la question
	rien := func(code byte) []byte { return ajouter(entete(code, 0, 1), nomDNS(d.zone), tSOA, 30, soa) }

	var sous []string
	if nom != d.zone {
		sous = strings.Split(strings.TrimSuffix(nom, "."+d.zone), ".")
	}
	if len(sous) == 0 {
		switch typ {
		case tNS, tTOUT:
			return ajouter(entete(0, 1, 0), soi, tNS, 3600, nomDNS(d.maitre))
		case tSOA:
			return ajouter(entete(0, 1, 0), soi, tSOA, 3600, soa)
		}
		return rien(0)
	}
	id := sous[len(sous)-1]
	if len(sous) > 2 || !d.connu(id) {
		return rien(3)
	}
	if len(sous) == 1 {
		return rien(0)
	}
	if sous[0] == "_acme-challenge" {
		ts := d.textes(id)
		if len(ts) == 0 || (typ != tTXT && typ != tTOUT) {
			return rien(0)
		}
		r := entete(0, uint16(len(ts)), 0)
		for _, t := range ts {
			r = ajouter(r, soi, tTXT, 1, append([]byte{byte(len(t))}, t...))
		}
		if len(r) > max {
			r = entete(0, 0, 0)
			r[2] |= 0x02 // trop long : redemander en TCP
		}
		return r
	}
	ip := ipDuNom(sous[0])
	if ip == nil {
		return rien(3)
	}
	if typ != tA && typ != tTOUT {
		return rien(0)
	}
	return ajouter(entete(0, 1, 0), soi, tA, 3600, ip)
}

func (d *dns) servir(adresse string) error {
	pc, err := net.ListenPacket("udp", adresse)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", adresse)
	if err != nil {
		pc.Close()
		return err
	}
	go func() {
		b := make([]byte, 4096)
		for {
			n, a, err := pc.ReadFrom(b)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				continue
			}
			if r := d.repondre(b[:n], 512); r != nil {
				pc.WriteTo(r, a)
			}
		}
	}()
	place := make(chan struct{}, 100)
	go func() {
		for {
			c, err := ln.Accept()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			select {
			case place <- struct{}{}:
			default:
				c.Close()
				continue
			}
			go func() {
				defer func() { c.Close(); <-place }()
				for range 10 {
					c.SetDeadline(time.Now().Add(5 * time.Second))
					var t [2]byte
					if _, err := io.ReadFull(c, t[:]); err != nil {
						return
					}
					q := make([]byte, min(int(binary.BigEndian.Uint16(t[:])), 4096))
					if _, err := io.ReadFull(c, q); err != nil {
						return
					}
					r := d.repondre(q, 65535)
					if r == nil {
						return
					}
					c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r))), r...))
				}
			}()
		}
	}()
	return nil
}
