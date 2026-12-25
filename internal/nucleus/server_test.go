package nucleus

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
)

// startServer serves NewGRPCServer on an in-memory listener with the
// production options and returns a client for it.
func startServer(t *testing.T, store *Store, directive func() *autonomav1.NucleusDirective) autonomav1.NucleusIngressClient {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer(ServerOptions()...)
	autonomav1.RegisterNucleusIngressServer(srv, NewGRPCServer(store, directive))
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return autonomav1.NewNucleusIngressClient(conn)
}

func flushDirective(ms uint32) func() *autonomav1.NucleusDirective {
	return func() *autonomav1.NucleusDirective { return &autonomav1.NucleusDirective{FlushIntervalMs: ms} }
}

func TestGRPCAck(t *testing.T) {
	store := NewStore(time.Now)
	client := startServer(t, store, flushDirective(500))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := client.StreamTelemetry(ctx)
	if err != nil {
		t.Fatal(err)
	}

	d, err := stream.Recv()
	if err != nil {
		t.Fatalf("first message: %v", err)
	}
	if d.GetFlushIntervalMs() != 500 || d.GetAckSequenceNo() != 0 {
		t.Errorf("first directive = %v, want flush_interval_ms 500 and no ack", d)
	}

	for _, seq := range []uint64{1, 2} {
		f := egressTCP(cloudflare, 443)
		f.TxBytes = 100
		if err := stream.Send(batch("node-a", seq, snapshot(1, "e2e", "e2e-client", "client", f))); err != nil {
			t.Fatalf("send %d: %v", seq, err)
		}
		ack, err := stream.Recv()
		if err != nil {
			t.Fatalf("ack %d: %v", seq, err)
		}
		if ack.GetAckSequenceNo() != seq || ack.GetFlushIntervalMs() != 0 {
			t.Errorf("answer to batch %d = %v, want only ack_sequence_no %d", seq, ack, seq)
		}
	}

	// The ack follows the ingest, so both batches are in the store by now.
	ws := store.Workloads(WorkloadFilter{Namespace: "e2e"})
	if len(ws) != 1 || len(ws[0].Endpoints) != 1 || ws[0].Endpoints[0].TxBytes != 200 {
		t.Errorf("store holds %+v, want both batches summed", ws)
	}

	if err := stream.CloseSend(); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
		t.Errorf("after CloseSend: %v, want io.EOF (the handler returns cleanly)", err)
	}
}

func TestGRPCNoDirective(t *testing.T) {
	client := startServer(t, NewStore(time.Now), nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := client.StreamTelemetry(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(batch("n", 9)); err != nil {
		t.Fatal(err)
	}
	ack, err := stream.Recv()
	if err != nil || ack.GetAckSequenceNo() != 9 {
		t.Errorf("first message = %v, %v; want the ack of batch 9", ack, err)
	}
}

// fakeStream is a server stream scripted for the handler.
type fakeStream struct {
	grpc.ServerStream // unused methods panic

	in      []*autonomav1.ReceptorTelemetryBatch
	failAt  int // the Send call (1-based) that fails; 0 = none
	sent    []*autonomav1.NucleusDirective
	recvEnd error // returned once in is drained
}

func (f *fakeStream) Context() context.Context { return context.Background() }

func (f *fakeStream) Send(d *autonomav1.NucleusDirective) error {
	f.sent = append(f.sent, d)
	if len(f.sent) == f.failAt {
		return errors.New("transport closing")
	}
	return nil
}

func (f *fakeStream) Recv() (*autonomav1.ReceptorTelemetryBatch, error) {
	if len(f.in) == 0 {
		return nil, f.recvEnd
	}
	b := f.in[0]
	f.in = f.in[1:]
	return b, nil
}

func TestGRPCSendErrorEndsHandlerCleanly(t *testing.T) {
	for _, tc := range []struct {
		name       string
		failAt     int
		wantSent   int
		wantStored int // batches ingested before the failure
	}{
		{"directive", 1, 1, 0},
		{"ack", 2, 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := NewStore(time.Now)
			st := &fakeStream{
				in:      []*autonomav1.ReceptorTelemetryBatch{batch("n", 1), batch("n", 2)},
				failAt:  tc.failAt,
				recvEnd: errors.New("Recv must not be called after a failed Send"),
			}
			srv := NewGRPCServer(store, flushDirective(500))
			if err := srv.StreamTelemetry(st); err != nil {
				t.Errorf("handler returned %v, want nil", err)
			}
			if len(st.sent) != tc.wantSent {
				t.Errorf("sent %d messages, want %d", len(st.sent), tc.wantSent)
			}
			var batches uint64
			for _, n := range store.Nodes() {
				batches += n.Batches
			}
			if int(batches) != tc.wantStored {
				t.Errorf("ingested %d batches, want %d", batches, tc.wantStored)
			}
		})
	}
}

func TestGRPCRecvErrorIsReturned(t *testing.T) {
	boom := errors.New("stream reset")
	st := &fakeStream{recvEnd: boom}
	if err := NewGRPCServer(NewStore(time.Now), nil).StreamTelemetry(st); !errors.Is(err, boom) {
		t.Errorf("handler returned %v, want the Recv error", err)
	}
}
