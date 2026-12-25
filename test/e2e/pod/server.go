package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	logs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"golang.org/x/net/dns/dnsmessage"
	"google.golang.org/grpc"
)

const leaseHeader = "x-rhodamine-lease"

// received is the answer of the server to a request.
type received struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Body   string `json:"body"`
	// Header has only Authorization and the headers with the prefix X-.
	Header map[string]string `json:"header"`
}

// serve answers HTTP on the port 8080, and TCP and UDP on the port 9000 with the
// same data. With a certificate in /data, it also answers HTTPS on the port 8443. With
// NAME and ADDRESS in its environment, it is also a DNS server for this name.
func serve() error {
	tcp, err := net.Listen("tcp", ":9000")
	if err != nil {
		return err
	}
	udp, err := net.ListenPacket("udp", ":9000")
	if err != nil {
		return err
	}
	failed := make(chan error)
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				failed <- err
				return
			}
			go func() {
				_, _ = io.Copy(conn, conn)
				_ = conn.Close()
			}()
		}
	}()
	go func() {
		b := make([]byte, 1<<16)
		for {
			n, from, err := udp.ReadFrom(b)
			if err != nil {
				failed <- err
				return
			}
			// A guard can refuse the reply.
			_, _ = udp.WriteTo(b[:n], from)
		}
	}()
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/forward", forward)
	mux.HandleFunc("/", echo)
	server := &http.Server{Addr: ":8080", Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { failed <- server.ListenAndServe() }()
	if _, err := os.Stat("/data/tls.crt"); err == nil {
		server := &http.Server{Addr: ":8443", Handler: mux, ReadHeaderTimeout: 10 * time.Second}
		go func() { failed <- server.ListenAndServeTLS("/data/tls.crt", "/data/tls.key") }()
	}
	if name := os.Getenv("NAME"); name != "" {
		go func() { failed <- serveNames(name+".", net.ParseIP(os.Getenv("ADDRESS")).To4()) }()
	}
	return <-failed
}

// serveNames answers each DNS query. Only the name has an address.
func serveNames(name string, address net.IP) error {
	conn, err := net.ListenPacket("udp", ":53")
	if err != nil {
		return err
	}
	b := make([]byte, 1<<16)
	for {
		n, from, err := conn.ReadFrom(b)
		if err != nil {
			return err
		}
		var m dnsmessage.Message
		if err := m.Unpack(b[:n]); err != nil || len(m.Questions) != 1 {
			continue
		}
		q := m.Questions[0]
		m = dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true, RecursionAvailable: true}, Questions: m.Questions}
		if strings.EqualFold(q.Name.String(), name) && q.Type == dnsmessage.TypeA {
			m.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte(address)},
			}}
		}
		answer, err := m.Pack()
		if err != nil {
			return err
		}
		if _, err := conn.WriteTo(answer, from); err != nil {
			return err
		}
	}
}

// echo refuses a body that starts with "refuse", as a declassifier does.
func echo(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if strings.HasPrefix(string(body), "refuse") {
		http.Error(w, "refused", http.StatusUnprocessableEntity)
		return
	}
	answer := received{Method: r.Method, Path: r.URL.Path, Body: string(body), Header: map[string]string{}}
	for name := range r.Header {
		if name == "Authorization" || strings.HasPrefix(name, "X-") {
			answer.Header[name] = r.Header.Get(name)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(answer)
}

// forward sends a request to each parameter url in the lease of its own request, and
// answers with the last response.
func forward(w http.ResponseWriter, r *http.Request) {
	var answer *http.Response
	for _, url := range r.URL.Query()["url"] {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, url, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		req.Header.Set(leaseHeader, r.Header.Get(leaseHeader))
		if answer, err = http.DefaultClient.Do(req); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = answer.Body.Close() }()
	}
	w.WriteHeader(answer.StatusCode)
	_, _ = io.Copy(w, answer.Body)
}

type collector struct {
	logs.UnimplementedLogsServiceServer
}

// collect receives OpenTelemetry log records and writes the receipts.
func collect() error {
	l, err := net.Listen("tcp", ":4317")
	if err != nil {
		return err
	}
	s := grpc.NewServer()
	logs.RegisterLogsServiceServer(s, collector{})
	return s.Serve(l)
}

func (collector) Export(_ context.Context, req *logs.ExportLogsServiceRequest) (*logs.ExportLogsServiceResponse, error) {
	for _, resource := range req.ResourceLogs {
		for _, scope := range resource.ScopeLogs {
			for _, record := range scope.LogRecords {
				if record.EventName == "rhodamine.declassification.receipt" {
					_, _ = fmt.Fprintln(os.Stdout, record.Body.GetStringValue())
				}
			}
		}
	}
	return &logs.ExportLogsServiceResponse{}, nil
}
