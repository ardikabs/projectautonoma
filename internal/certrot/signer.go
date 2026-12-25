package certrot

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
)

var oidBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}

type basicConstraintsASN1 struct {
	IsCA       bool `asn1:"optional"`
	MaxPathLen int  `asn1:"optional,default:-1"`
}

// SignerConfig configures a CSRSigner.
type SignerConfig struct {
	// SignerName filters which CSRs are processed (default DefaultSignerName).
	SignerName string
	// AllowedUsername restricts which Kubernetes username may request
	// certificates. If empty, spec.username is not checked.
	AllowedUsername string
	// LeafTTL is the maximum lifetime of issued client certificates (default
	// DefaultLeafTTL).
	LeafTTL time.Duration
	// Logger receives approval, denial, signing, and watch-loop events (default
	// slog.Default).
	Logger *slog.Logger
	// Now returns the current time for signing and condition timestamps
	// (default time.Now).
	Now func() time.Time
}

// CSRSigner watches Kubernetes certificates.k8s.io/v1 CSRs matching its
// SignerName, validates and approves or denies them, and signs approved CSRs
// with the Autonoma CA.
type CSRSigner struct {
	client          kubernetes.Interface
	ca              *CA
	signerName      string
	allowedUsername string
	leafTTL         time.Duration
	logger          *slog.Logger
	now             func() time.Time
}

// NewCSRSigner constructs a CSRSigner backed by client and ca.
func NewCSRSigner(client kubernetes.Interface, ca *CA, cfg SignerConfig) *CSRSigner {
	if cfg.SignerName == "" {
		cfg.SignerName = DefaultSignerName
	}
	if cfg.LeafTTL <= 0 {
		cfg.LeafTTL = DefaultLeafTTL
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &CSRSigner{
		client:          client,
		ca:              ca,
		signerName:      cfg.SignerName,
		allowedUsername: cfg.AllowedUsername,
		leafTTL:         cfg.LeafTTL,
		logger:          cfg.Logger,
		now:             cfg.Now,
	}
}

// Run lists and watches CertificateSigningRequests until ctx is canceled.
// Watch errors and disconnects trigger automatic relist/reconnect with backoff.
func (s *CSRSigner) Run(ctx context.Context) error {
	if s.client == nil {
		return errors.New("certrot: signer client must not be nil")
	}
	if s.ca == nil {
		return errors.New("certrot: signer CA must not be nil")
	}

	backoff := initialBackoff
	for {
		if ctx.Err() != nil {
			return nil
		}
		if err := s.watchOnce(ctx, &backoff); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			s.logger.Warn("csr signer watch error, retrying", "err", err, "backoff", backoff)
			if !sleepContext(ctx, backoff) {
				return nil
			}
			backoff = nextBackoff(backoff, maxBackoff)
		}
	}
}

func (s *CSRSigner) watchOnce(ctx context.Context, backoff *time.Duration) error {
	csrAPI := s.client.CertificatesV1().CertificateSigningRequests()

	list, err := csrAPI.List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list CSRs: %w", err)
	}
	for i := range list.Items {
		csr := &list.Items[i]
		if csr.Spec.SignerName != s.signerName {
			continue
		}
		if err := s.processCSR(ctx, csr); err != nil && ctx.Err() == nil {
			s.logger.Warn("failed to process CSR", "csr", csr.Name, "err", err)
		}
	}

	watcher, err := csrAPI.Watch(ctx, metav1.ListOptions{ResourceVersion: list.ResourceVersion})
	if err != nil {
		return fmt.Errorf("watch CSRs: %w", err)
	}
	defer watcher.Stop()
	*backoff = initialBackoff

	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-watcher.ResultChan():
			if !ok {
				return nil
			}
			switch ev.Type {
			case watch.Added, watch.Modified:
				csr, ok := ev.Object.(*certificatesv1.CertificateSigningRequest)
				if !ok || csr.Spec.SignerName != s.signerName {
					continue
				}
				if err := s.processCSR(ctx, csr); err != nil && ctx.Err() == nil {
					s.logger.Warn("failed to process CSR", "csr", csr.Name, "err", err)
				}
			case watch.Error:
				return fmt.Errorf("watch stream error: %v", ev.Object)
			}
		}
	}
}

func (s *CSRSigner) processCSR(ctx context.Context, csr *certificatesv1.CertificateSigningRequest) error {
	if hasCondition(csr, certificatesv1.CertificateDenied) || len(csr.Status.Certificate) > 0 {
		return nil
	}

	csrDER, denyReason, denyMsg := validateCSR(csr, s.allowedUsername)
	csrAPI := s.client.CertificatesV1().CertificateSigningRequests()
	now := s.now()

	if denyReason != "" {
		updated := csr.DeepCopy()
		updated.Status.Conditions = append(updated.Status.Conditions, certificatesv1.CertificateSigningRequestCondition{
			Type:               certificatesv1.CertificateDenied,
			Status:             corev1.ConditionTrue,
			Reason:             denyReason,
			Message:            denyMsg,
			LastUpdateTime:     metav1.NewTime(now),
			LastTransitionTime: metav1.NewTime(now),
		})
		if _, err := csrAPI.UpdateApproval(ctx, csr.Name, updated, metav1.UpdateOptions{}); err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return fmt.Errorf("deny CSR %s (%s): %w", csr.Name, denyReason, err)
		}
		s.logger.Warn("denied CSR", "csr", csr.Name, "reason", denyReason, "message", denyMsg)
		return nil
	}

	current := csr
	if hasCondition(current, certificatesv1.CertificateApproved) {
		// Re-read before signing so a stale watch.Modified event emitted by our
		// own UpdateApproval call does not re-sign an already-issued CSR.
		latest, err := csrAPI.Get(ctx, csr.Name, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return fmt.Errorf("get CSR %s: %w", csr.Name, err)
		}
		if hasCondition(latest, certificatesv1.CertificateDenied) || len(latest.Status.Certificate) > 0 {
			return nil
		}
		current = latest
	} else {
		updated := current.DeepCopy()
		updated.Status.Conditions = append(updated.Status.Conditions, certificatesv1.CertificateSigningRequestCondition{
			Type:               certificatesv1.CertificateApproved,
			Status:             corev1.ConditionTrue,
			Reason:             "AutonomaApproved",
			Message:            "Auto-approved by nucleusd for receptord mTLS",
			LastUpdateTime:     metav1.NewTime(now),
			LastTransitionTime: metav1.NewTime(now),
		})
		var err error
		current, err = csrAPI.UpdateApproval(ctx, csr.Name, updated, metav1.UpdateOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return fmt.Errorf("approve CSR %s: %w", csr.Name, err)
		}
		s.logger.Info("approved CSR", "csr", csr.Name, "username", csr.Spec.Username)
	}

	ttl := s.effectiveTTL(current.Spec.ExpirationSeconds)
	certPEM, err := s.ca.SignClientCSR(csrDER, ttl, now)
	if err != nil {
		return fmt.Errorf("sign CSR %s: %w", csr.Name, err)
	}

	signed := current.DeepCopy()
	signed.Status.Certificate = certPEM
	if _, err := csrAPI.UpdateStatus(ctx, signed, metav1.UpdateOptions{}); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("update status for CSR %s: %w", csr.Name, err)
	}
	s.logger.Info("signed CSR", "csr", csr.Name, "ttl", ttl)
	return nil
}

func (s *CSRSigner) effectiveTTL(expirationSeconds *int32) time.Duration {
	ttl := s.leafTTL
	if expirationSeconds != nil {
		reqTTL := time.Duration(*expirationSeconds) * time.Second
		if reqTTL < MinCSRTTL {
			reqTTL = MinCSRTTL
		}
		if reqTTL < ttl {
			ttl = reqTTL
		}
	}
	return ttl
}

func validateCSR(csr *certificatesv1.CertificateSigningRequest, allowedUsername string) (csrDER []byte, denyReason, denyMsg string) {
	if allowedUsername != "" && csr.Spec.Username != allowedUsername {
		return nil, "UnauthorizedUsername", fmt.Sprintf("username %q is not authorized to request certificates", csr.Spec.Username)
	}

	if !validClientUsages(csr.Spec.Usages) {
		return nil, "InvalidUsages", fmt.Sprintf("usages %v must include only client auth (and optionally digital signature)", csr.Spec.Usages)
	}

	block, rest := pem.Decode(csr.Spec.Request)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, "InvalidCSR", "request is not a single valid PEM CERTIFICATE REQUEST"
	}
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, "InvalidCSR", fmt.Sprintf("failed to parse PKCS#10 CSR: %v", err)
	}
	if err := req.CheckSignature(); err != nil {
		return nil, "InvalidCSR", fmt.Sprintf("invalid CSR signature: %v", err)
	}
	if csrRequestsCA(req) {
		return nil, "InvalidCSR", "CSR must not request CA basic constraints"
	}
	if len(req.DNSNames) > 0 || len(req.IPAddresses) > 0 || len(req.EmailAddresses) > 0 || len(req.URIs) > 0 {
		return nil, "InvalidCSR", "CSR must not request SANs"
	}

	if !strings.HasPrefix(req.Subject.CommonName, ClientCNPrefix) {
		return nil, "InvalidCommonName", fmt.Sprintf("common name %q must start with %q", req.Subject.CommonName, ClientCNPrefix)
	}
	nodeSuffix := strings.TrimPrefix(req.Subject.CommonName, ClientCNPrefix)
	if nodeSuffix == "" || strings.TrimSpace(nodeSuffix) != nodeSuffix {
		return nil, "InvalidCommonName", fmt.Sprintf("common name %q must include a non-empty node name", req.Subject.CommonName)
	}

	if extra := csr.Spec.Extra[NodeNameExtraKey]; len(extra) > 0 {
		if len(extra) != 1 || extra[0] != nodeSuffix {
			return nil, "NodeNameMismatch", fmt.Sprintf("CSR node %q does not match %s claim %v", nodeSuffix, NodeNameExtraKey, extra)
		}
	}

	return block.Bytes, "", ""
}

func validClientUsages(usages []certificatesv1.KeyUsage) bool {
	if len(usages) == 0 {
		return false
	}
	hasClientAuth := false
	for _, u := range usages {
		switch u {
		case certificatesv1.UsageClientAuth:
			hasClientAuth = true
		case certificatesv1.UsageDigitalSignature:
		default:
			return false
		}
	}
	return hasClientAuth
}

func csrRequestsCA(req *x509.CertificateRequest) bool {
	for _, ext := range req.Extensions {
		if !ext.Id.Equal(oidBasicConstraints) {
			continue
		}
		var bc basicConstraintsASN1
		if _, err := asn1.Unmarshal(ext.Value, &bc); err != nil {
			return true
		}
		if bc.IsCA {
			return true
		}
	}
	return false
}

func hasCondition(csr *certificatesv1.CertificateSigningRequest, condType certificatesv1.RequestConditionType) bool {
	for _, c := range csr.Status.Conditions {
		if c.Type == condType && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}
