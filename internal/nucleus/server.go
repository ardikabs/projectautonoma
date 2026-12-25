package nucleus

import (
	"errors"
	"io"
	"log/slog"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
)

// ServerOptions are the gRPC server options nucleusd needs. receptord pings
// every 30 s, also while no stream is open (PermitWithoutStream), so the
// enforcement policy must accept pings that often. The server pings an idle
// connection every minute and drops it 20 s after an unanswered ping. The
// options carry no transport credentials: the caller adds grpc.Creds, with
// NewServerCredentials for mTLS.
func ServerOptions() []grpc.ServerOption {
	return []grpc.ServerOption{
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             20 * time.Second,
			PermitWithoutStream: true,
		}),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:    60 * time.Second,
			Timeout: 20 * time.Second,
		}),
	}
}

type ingestServer struct {
	autonomav1.UnimplementedNucleusIngressServer
	store     *Store
	directive func() *autonomav1.NucleusDirective
}

// NewGRPCServer returns the NucleusIngress service. Every batch goes into
// store. When a stream opens it sends the directive that directive returns
// (none if directive is nil or returns nil), and it answers each batch with
// {ack_sequence_no}.
//
// Acks carry only ack_sequence_no with flush_interval_ms == 0. receptord
// treats flush_interval_ms == 0 as an ack-only directive and leaves its active
// flush interval and FR-4.2 workload filters untouched, so per-batch acks never
// clear settings applied by the initial directive.
func NewGRPCServer(store *Store, directive func() *autonomav1.NucleusDirective) autonomav1.NucleusIngressServer {
	return &ingestServer{store: store, directive: directive}
}

// StreamTelemetry serves one receptord until it closes the stream. A failed
// Send means the stream is already gone, so the handler just ends.
func (s *ingestServer) StreamTelemetry(stream autonomav1.NucleusIngress_StreamTelemetryServer) error {
	log := slog.Default().With("peer", peerAddr(stream))
	log.Info("receptord stream opened")
	defer log.Info("receptord stream closed")

	if s.directive != nil {
		if d := s.directive(); d != nil {
			if err := stream.Send(d); err != nil {
				return nil
			}
		}
	}
	for {
		b, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		s.store.Ingest(b)
		if err := stream.Send(&autonomav1.NucleusDirective{AckSequenceNo: b.GetSequenceNo()}); err != nil {
			return nil
		}
	}
}

func peerAddr(stream autonomav1.NucleusIngress_StreamTelemetryServer) string {
	if p, ok := peer.FromContext(stream.Context()); ok && p.Addr != nil {
		return p.Addr.String()
	}
	return ""
}
