package main

import "net"

func interfaceDe(ip net.IP) *net.Interface {
	is, _ := net.Interfaces()
	for _, i := range is {
		as, _ := i.Addrs()
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
				return &i
			}
		}
	}
	return nil
}
