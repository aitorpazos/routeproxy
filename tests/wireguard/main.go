// Independent WireGuard peers with overlapping IP space. No host interfaces or routes.
package main

import (
	"bufio"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
)

func must(err error) {
	if err != nil {
		panic("fixture setup failed")
	}
}
func answer(q []byte) []byte {
	if len(q) < 17 {
		return nil
	}
	i := 12
	for i < len(q) && q[i] != 0 {
		i += int(q[i]) + 1
	}
	if i+5 > len(q) {
		return nil
	}
	a := append([]byte(nil), q[:i+5]...)
	a[2] = 129
	a[3] = 128
	a[11] = 0
	if q[i+2] == 1 {
		a[7] = 1
		a = append(a, 192, 12, 0, 1, 0, 1, 0, 0, 0, 20, 0, 4, 10, 88, 0, 1)
	}
	return a
}
func peer(tag string, f *os.File) *device.Device {
	ip := netip.MustParseAddr("10.88.0.1")
	tun, n, err := netstack.CreateNetTUN([]netip.Addr{ip}, nil, 1380)
	must(err)
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	server, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(err)
	client, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(err)
	psk := make([]byte, 32)
	_, err = rand.Read(psk)
	must(err)
	must(dev.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=0\npublic_key=%x\npreshared_key=%x\nallowed_ip=10.88.0.2/32\n", server.Bytes(), client.PublicKey().Bytes(), psk)))
	must(dev.Up())
	info, err := dev.IpcGet()
	must(err)
	port := ""
	for _, line := range strings.Split(info, "\n") {
		if strings.HasPrefix(line, "listen_port=") {
			port = strings.TrimPrefix(line, "listen_port=")
		}
	}
	if port == "" || port == "0" {
		panic("no peer port")
	}
	enc := base64.StdEncoding.EncodeToString
	mode := "udp"
	if tag == "blue" {
		mode = "tcp"
	}
	fmt.Fprintf(f, `[exits.%s]
kind="wireguard"
dns="%s://10.88.0.1:53"
addresses=["10.88.0.2/32"]
endpoint="127.0.0.1:%s"
allowed_ips=["10.88.0.0/24"]
private_key="%s"
public_key="%s"
preshared_key="%s"
persistent_keepalive=25
mtu=1380
[[rules]]
suffix="%s.test"
exit="%s"
`, tag, mode, port, enc(client.Bytes()), enc(server.PublicKey().Bytes()), enc(psk), tag, tag)
	httpL, err := n.ListenTCPAddrPort(netip.AddrPortFrom(ip, 8080))
	must(err)
	go http.Serve(httpL, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, tag) }))
	dns, err := n.ListenTCPAddrPort(netip.AddrPortFrom(ip, 53))
	must(err)
	go func() {
		for {
			c, err := dns.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var length uint16
				if binary.Read(c, binary.BigEndian, &length) != nil {
					return
				}
				q := make([]byte, length)
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				reply := answer(q)
				binary.Write(c, binary.BigEndian, uint16(len(reply)))
				c.Write(reply)
			}(c)
		}
	}()
	for _, port := range []uint16{53, 4242} {
		u, err := n.ListenUDPAddrPort(netip.AddrPortFrom(ip, port))
		must(err)
		go func() {
			b := make([]byte, 4096)
			for {
				size, from, err := u.ReadFrom(b)
				if err != nil {
					return
				}
				resp := []byte(tag)
				if port == 53 {
					resp = answer(b[:size])
				}
				u.WriteTo(resp, from)
			}
		}()
	}
	return dev
}
func main() {
	f, err := os.OpenFile(os.Args[1], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(err)
	red := peer("red", f)
	blue := peer("blue", f)
	must(f.Close())
	fmt.Println("ready")
	in := bufio.NewScanner(os.Stdin)
	if in.Scan() {
		red.Close()
		fmt.Println("red stopped")
	}
	in.Scan()
	blue.Close()
}
