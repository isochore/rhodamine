// Command e2e runs in the pods of the end-to-end tests. Without arguments it is a
// server. Arguments are steps with "--" between them. One process does all steps,
// and the first step that fails ends it.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

const timeout = 5 * time.Second

func main() {
	if err := run(os.Stdout, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run does one step and then the steps after it. The steps of loop and fork are
// their arguments.
func run(out io.Writer, args []string) error {
	if len(args) == 0 {
		return serve()
	}
	name, rest := args[0], args[1:]
	switch name {
	case "loop":
		return loop(rest)
	case "fork":
		c := exec.Command("/proc/self/exe", rest...)
		c.Stdout, c.Stderr = out, os.Stderr
		return c.Run()
	case "collector":
		return collect()
	}
	next := []string(nil)
	if i := slices.Index(rest, "--"); i >= 0 {
		rest, next = rest[:i], rest[i+1:]
	}
	steps := map[string]func(io.Writer, []string) error{
		"http": request, "tcp": converse, "udp": datagram, "dns": query, "ping": ping,
		"mapped": connectMapped, "read": read, "write": write, "list": list, "cgroup": enterChild, "kill": kill,
	}
	step, ok := steps[name]
	if !ok {
		return fmt.Errorf("the step %q does not exist", name)
	}
	if err := step(out, rest); err != nil || next == nil {
		return err
	}
	return run(out, next)
}

// loop does the steps again and again until the end of the standard input, and
// writes how many times it saw each result.
func loop(steps []string) error {
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		close(done)
	}()
	results := map[string]int{}
	for {
		select {
		case <-done:
			return json.NewEncoder(os.Stdout).Encode(results)
		case <-time.After(20 * time.Millisecond):
		}
		var out bytes.Buffer
		if err := run(&out, steps); err != nil {
			results[err.Error()]++
		} else {
			results[strings.TrimSpace(out.String())]++
		}
	}
}

// request: http [-H "name: value"] METHOD URL [BODY]. It writes the status and the
// body.
func request(out io.Writer, args []string) error {
	header := http.Header{}
	for len(args) > 2 && args[0] == "-H" {
		name, value, _ := strings.Cut(args[1], ": ")
		header.Add(name, value)
		args = args[2:]
	}
	if len(args) < 2 {
		return errors.New("usage: http [-H HEADER] METHOD URL [BODY]")
	}
	req, err := http.NewRequest(args[0], args[1], strings.NewReader(strings.Join(args[2:], " ")))
	if err != nil {
		return err
	}
	req.Header = header
	c := http.Client{Timeout: timeout, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%d %s\n", resp.StatusCode, body)
	return err
}

// converse: tcp ADDRESS. It sends each line of the standard input on one connection
// and writes the line that comes back, or the error.
func converse(out io.Writer, args []string) error {
	conn, err := net.DialTimeout("tcp", args[0], timeout)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	replies := bufio.NewReader(conn)
	lines := bufio.NewScanner(os.Stdin)
	for lines.Scan() {
		_ = conn.SetDeadline(time.Now().Add(timeout))
		reply := ""
		_, err := fmt.Fprintln(conn, lines.Text())
		if err == nil {
			reply, err = replies.ReadString('\n')
		}
		if err != nil {
			reply = "error: " + err.Error() + "\n"
		}
		if _, err := io.WriteString(out, reply); err != nil {
			return err
		}
	}
	return lines.Err()
}

// datagram: udp ADDRESS TEXT. It writes the reply.
func datagram(out io.Writer, args []string) error {
	conn, err := net.Dial("udp", args[0])
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, args[1]); err != nil {
		return err
	}
	b := make([]byte, 1<<16)
	_ = conn.SetDeadline(time.Now().Add(timeout))
	n, err := conn.Read(b)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%s\n", b[:n])
	return err
}

// query: dns NAME. It writes the response code and the addresses.
func query(out io.Writer, args []string) error {
	config, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return err
	}
	server := ""
	for line := range strings.Lines(string(config)) {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "nameserver" {
			server = f[1]
			break
		}
	}
	name, err := dnsmessage.NewName(args[0] + ".")
	if err != nil {
		return err
	}
	b, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: uint16(os.Getpid()), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}).Pack()
	if err != nil {
		return err
	}
	conn, err := net.Dial("udp", net.JoinHostPort(server, "53"))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(b); err != nil {
		return err
	}
	b = make([]byte, 4096)
	n, err := conn.Read(b)
	if err != nil {
		return err
	}
	var answer dnsmessage.Message
	if err := answer.Unpack(b[:n]); err != nil {
		return err
	}
	result := []string{strings.TrimPrefix(answer.RCode.String(), "RCode")}
	for _, a := range answer.Answers {
		if a, ok := a.Body.(*dnsmessage.AResource); ok {
			result = append(result, net.IP(a.A[:]).String())
		}
	}
	_, err = fmt.Fprintln(out, strings.Join(result, " "))
	return err
}

// ping: ping ADDRESS. It uses a raw socket.
func ping(out io.Writer, args []string) error {
	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	id := os.Getpid() & 0xffff
	b, err := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: id, Data: []byte("e2e")}}).Marshal(nil)
	if err != nil {
		return err
	}
	if _, err := conn.WriteTo(b, &net.IPAddr{IP: net.ParseIP(args[0])}); err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	for {
		b = make([]byte, 1500)
		n, _, err := conn.ReadFrom(b)
		if err != nil {
			return err
		}
		m, err := icmp.ParseMessage(ipv4.ICMPTypeEchoReply.Protocol(), b[:n])
		if err != nil {
			return err
		}
		if reply, ok := m.Body.(*icmp.Echo); ok && m.Type == ipv4.ICMPTypeEchoReply && reply.ID == id {
			_, err = fmt.Fprintln(out, "reply")
			return err
		}
	}
}

// connectMapped: mapped ADDRESS PORT. It connects an IPv6 socket to the IPv4 address.
// The package net does not do this, because it changes the family of the socket.
func connectMapped(out io.Writer, args []string) error {
	port, err := strconv.Atoi(args[1])
	if err != nil {
		return err
	}
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_STREAM, 0)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(fd) }()
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 0); err != nil {
		return err
	}
	if err := syscall.Connect(fd, &syscall.SockaddrInet6{Port: port, Addr: [16]byte(net.ParseIP(args[0]).To16())}); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "connected")
	return err
}

// read: read FILE.
func read(out io.Writer, args []string) error {
	b, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%s\n", b)
	return err
}

// write: write FILE TEXT.
func write(_ io.Writer, args []string) error {
	return os.WriteFile(args[0], []byte(args[1]), 0o600)
}

// list: list DIRECTORY.
func list(out io.Writer, args []string) error {
	entries, err := os.ReadDir(args[0])
	for _, e := range entries {
		_, _ = fmt.Fprintln(out, e.Name())
	}
	return err
}

// enterChild: cgroup. It moves the process to a new child of its cgroup.
func enterChild(io.Writer, []string) error {
	own, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return err
	}
	// A privileged container sees the path from the root of the node.
	dir, err := os.MkdirTemp("/sys/fs/cgroup"+strings.TrimSpace(strings.TrimPrefix(string(own), "0::")), "child")
	if err != nil {
		return err
	}
	return os.WriteFile(dir+"/cgroup.procs", []byte(strconv.Itoa(os.Getpid())), 0)
}

// kill: kill PROGRAM COUNT. It kills the next COUNT processes of the program on the
// node, or all of them until it ends if COUNT is 0.
func kill(out io.Writer, args []string) error {
	count, err := strconv.Atoi(args[1])
	if err != nil {
		return err
	}
	for killed := 0; count == 0 || killed < count; time.Sleep(20 * time.Millisecond) {
		processes, err := os.ReadDir("/proc")
		if err != nil {
			return err
		}
		for _, p := range processes {
			pid, err := strconv.Atoi(p.Name())
			if err != nil {
				continue
			}
			command, err := os.ReadFile("/proc/" + p.Name() + "/cmdline")
			if program, _, _ := strings.Cut(string(command), "\x00"); err != nil || program != args[0] {
				continue
			}
			if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
				return err
			}
			killed++
			_, _ = fmt.Fprintln(out, "killed", pid)
		}
	}
	return nil
}
