// Real gRPC against the gateway: a server with all four kinds of call, and a client that tries them.
//
//	interop server ADDRESS [CERT KEY]
//	interop client ADDRESS [CA NAME]
//	interop web ADDRESS
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type msg = wrapperspb.BytesValue

var gone atomic.Int64

func fail(e error) {
	if e != nil {
		log.Fatal(e)
	}
}

func once(_ any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
	in := new(msg)
	if e := dec(in); e != nil {
		return nil, e
	}
	switch text := string(in.Value); {
	case text == "bad":
		return nil, status.Error(codes.FailedPrecondition, "not today: ä/%")
	case text == "slow":
		<-ctx.Done()
		gone.Add(1)
		return nil, ctx.Err()
	case text == "gone":
		return &msg{Value: []byte(fmt.Sprint(gone.Load()))}, nil
	}
	md, _ := metadata.FromIncomingContext(ctx)
	grpc.SetHeader(ctx, metadata.Pairs("got", strings.Join(md.Get("give"), ","), "raw-bin", "\x00\xff\x01"))
	grpc.SetTrailer(ctx, metadata.Pairs("behind", "yes"))
	return in, nil
}

// Sends every message back, or as many as the first byte says, or only counts them.
func stream(_ any, s grpc.ServerStream) error {
	method, _ := grpc.MethodFromServerStream(s)
	total := 0
	for {
		in := new(msg)
		e := s.RecvMsg(in)
		if e == io.EOF {
			break
		}
		if e != nil {
			gone.Add(1)
			return e
		}
		total += len(in.Value)
		switch method {
		case "/t.T/Both":
			if e := s.SendMsg(in); e != nil {
				return e
			}
		case "/t.T/Down":
			for i := 0; i < int(in.Value[0]); i++ {
				if e := s.SendMsg(&msg{Value: bytes.Repeat([]byte{byte(i)}, len(in.Value))}); e != nil {
					return e
				}
			}
		case "/t.T/Watch":
			s.SendHeader(nil)
			<-s.Context().Done()
			gone.Add(1)
			return s.Context().Err()
		}
	}
	if method == "/t.T/Up" {
		return s.SendMsg(&msg{Value: []byte(fmt.Sprint(total))})
	}
	return nil
}

func server(args []string) {
	var o []grpc.ServerOption
	if len(args) > 1 {
		c, e := credentials.NewServerTLSFromFile(args[1], args[2])
		fail(e)
		o = append(o, grpc.Creds(c))
	}
	s := grpc.NewServer(append(o, grpc.MaxRecvMsgSize(64<<20), grpc.MaxConcurrentStreams(50))...)
	s.RegisterService(&grpc.ServiceDesc{ServiceName: "t.T", HandlerType: (*any)(nil), Methods: []grpc.MethodDesc{{MethodName: "Once", Handler: once}},
		Streams: []grpc.StreamDesc{{StreamName: "Up", Handler: stream, ClientStreams: true}, {StreamName: "Down", Handler: stream, ServerStreams: true},
			{StreamName: "Watch", Handler: stream, ServerStreams: true}, {StreamName: "Both", Handler: stream, ClientStreams: true, ServerStreams: true}}}, nil)
	l, e := net.Listen("tcp", args[0])
	fail(e)
	fail(s.Serve(l))
}

func client(args []string) {
	creds := insecure.NewCredentials()
	if len(args) > 1 {
		pem, e := os.ReadFile(args[1])
		fail(e)
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		creds = credentials.NewTLS(&tls.Config{RootCAs: pool, ServerName: args[2]})
	}
	c, e := grpc.NewClient("passthrough:///"+args[0], grpc.WithTransportCredentials(creds), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(64<<20)))
	fail(e)
	bg, stop := context.WithTimeout(context.Background(), 60*time.Second)
	defer stop()
	ask := func(ctx context.Context, text string, o ...grpc.CallOption) (string, error) {
		out := new(msg)
		e := c.Invoke(ctx, "/t.T/Once", &msg{Value: []byte(text)}, out, o...)
		return string(out.Value), e
	}
	open := func(ctx context.Context, name string) grpc.ClientStream {
		s, e := c.NewStream(ctx, &grpc.StreamDesc{ClientStreams: true, ServerStreams: true}, "/t.T/"+name)
		fail(e)
		return s
	}
	step := func(name string, good bool, what ...any) {
		if !good {
			log.Fatalln(append([]any{"FAIL", name}, what...)...)
		}
		fmt.Println("ok  ", name)
	}

	var head, tail metadata.MD
	got, e := ask(metadata.AppendToOutgoingContext(bg, "give", "a", "give", "b"), "hello", grpc.Header(&head), grpc.Trailer(&tail))
	step("one call", e == nil && got == "hello" && head.Get("got")[0] == "a,b" && head.Get("raw-bin")[0] == "\x00\xff\x01" && tail.Get("behind")[0] == "yes", got, e, head, tail)
	_, e = ask(bg, "bad")
	step("an error", status.Code(e) == codes.FailedPrecondition && status.Convert(e).Message() == "not today: ä/%", e)
	e = c.Invoke(bg, "/t.T/Nothing", &msg{}, new(msg))
	step("an unknown method", status.Code(e) == codes.Unimplemented, e)
	big := strings.Repeat("x", 20<<20)
	got, e = ask(bg, big)
	step("20 MB there and back", e == nil && got == big, len(got), e)

	s := open(bg, "Up")
	for i := 0; i < 3000; i++ {
		fail(s.SendMsg(&msg{Value: make([]byte, i)}))
	}
	s.CloseSend()
	out := new(msg)
	e = s.RecvMsg(out)
	step("many messages up", e == nil && string(out.Value) == "4498500", string(out.Value), e)

	s = open(bg, "Down")
	fail(s.SendMsg(&msg{Value: append([]byte{200}, make([]byte, 50000)...)}))
	s.CloseSend()
	n := 0
	for ; ; n++ {
		if e = s.RecvMsg(out); e != nil {
			break
		}
		if len(out.Value) != 50001 || out.Value[7] != byte(n) {
			step("many messages down", false, n, len(out.Value))
		}
	}
	step("many messages down", e == io.EOF && n == 200, n, e)

	// Each answer has to come before the next question: nothing may be held back.
	s = open(bg, "Both")
	for i := 0; i < 200; i++ {
		fail(s.SendMsg(&msg{Value: []byte(fmt.Sprint(i))}))
		if e = s.RecvMsg(out); e != nil || string(out.Value) != fmt.Sprint(i) {
			step("back and forth", false, i, e)
		}
	}
	time.Sleep(3 * time.Second)
	fail(s.SendMsg(&msg{Value: []byte("late")}))
	e = s.RecvMsg(out)
	step("back and forth", e == nil && string(out.Value) == "late", e)
	s.CloseSend()
	step("a proper end", s.RecvMsg(out) == io.EOF)

	// Those who give up have to be noticed at the other end.
	before, _ := ask(bg, "gone")
	short, cancel := context.WithTimeout(bg, 300*time.Millisecond)
	_, e = ask(short, "slow")
	cancel()
	step("a deadline", status.Code(e) == codes.DeadlineExceeded, e)
	ctx, cancel := context.WithCancel(bg)
	s = open(ctx, "Watch")
	fail(s.SendMsg(&msg{}))
	s.Header()
	cancel()
	ctx, cancel = context.WithCancel(bg)
	t := open(ctx, "Both")
	fail(t.SendMsg(&msg{Value: []byte("x")}))
	fail(t.RecvMsg(out))
	cancel()
	want, now := 0, ""
	fmt.Sscan(before, &want)
	for i := 0; i < 50; i++ {
		if now, _ = ask(bg, "gone"); now == fmt.Sprint(want+3) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	step("three cancelled calls end at the server", now == fmt.Sprint(want+3), before, now)

	var wait sync.WaitGroup
	var bad atomic.Int64
	for i := 0; i < 200; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for k := 0; k < 50; k++ {
				text := strings.Repeat(fmt.Sprint(i, ".", k, " "), 1+i*k%2000)
				if got, e := ask(bg, text); e != nil || got != text {
					if bad.Add(1) == 1 {
						log.Println(e, len(got), len(text))
					}
				}
			}
		}()
	}
	wait.Wait()
	step("10,000 calls from 200 at once", bad.Load() == 0, bad.Load())
}

// An ordinary web server with HTTP/2 only, without TLS.
func web(args []string) {
	var made atomic.Int64
	h := http.NewServeMux()
	h.HandleFunc("/bytes", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.RawQuery)
		w.Header().Set("Proto", r.Proto)
		if n < 100000 {
			w.Header().Set("Content-Length", fmt.Sprint(n))
		}
		w.Write(bytes.Repeat([]byte("x"), n))
	})
	h.HandleFunc("/hash", func(w http.ResponseWriter, r *http.Request) {
		s := sha256.New()
		io.Copy(s, r.Body)
		fmt.Fprintf(w, "%x", s.Sum(nil))
	})
	h.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.RawQuery)
		w.WriteHeader(n)
	})
	h.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {})
	h.HandleFunc("/connections", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, made.Load()) })
	l, e := net.Listen("tcp", args[0])
	fail(e)
	s := &http2.Server{MaxConcurrentStreams: 100}
	for {
		c, e := l.Accept()
		fail(e)
		made.Add(1)
		go s.ServeConn(c, &http2.ServeConnOpts{Handler: h})
	}
}

func main() {
	map[string]func([]string){"server": server, "client": client, "web": web}[os.Args[1]](os.Args[2:])
}
