package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// errAlreadyExists is returned by Store.Create when the target secret or file
// already exists, without modifying it.
var errAlreadyExists = errors.New("secret already exists")

// Store reads and writes named certificate bundles, backed either by
// Kubernetes Secrets (in-cluster/kubeconfig mode) or PEM files (--out-dir).
type Store interface {
	Get(ctx context.Context, name string) (map[string][]byte, bool, error)
	Create(ctx context.Context, name string, secretType corev1.SecretType, data map[string][]byte) error
	Put(ctx context.Context, name string, secretType corev1.SecretType, data map[string][]byte) error
}

var managedLabels = map[string]string{
	"app.kubernetes.io/part-of":    "autonoma",
	"app.kubernetes.io/managed-by": "autonoma-certgen",
}

// kubeStore persists Secrets in a single Kubernetes namespace using only get,
// create and update verbs.
type kubeStore struct {
	client    kubernetes.Interface
	namespace string
}

func newKubeStore(client kubernetes.Interface, namespace string) *kubeStore {
	return &kubeStore{client: client, namespace: namespace}
}

func (s *kubeStore) Get(ctx context.Context, name string) (map[string][]byte, bool, error) {
	sec, err := s.client.CoreV1().Secrets(s.namespace).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("get secret %s/%s: %w", s.namespace, name, err)
	}
	return sec.Data, true, nil
}

func (s *kubeStore) Create(ctx context.Context, name string, secretType corev1.SecretType, data map[string][]byte) error {
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: s.namespace,
			Labels:    copyLabels(nil),
		},
		Type: secretType,
		Data: data,
	}
	if _, err := s.client.CoreV1().Secrets(s.namespace).Create(ctx, sec, metav1.CreateOptions{}); err != nil {
		if apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("create secret %s/%s: %w", s.namespace, name, errAlreadyExists)
		}
		return fmt.Errorf("create secret %s/%s: %w", s.namespace, name, err)
	}
	return nil
}

func (s *kubeStore) Put(ctx context.Context, name string, secretType corev1.SecretType, data map[string][]byte) error {
	secrets := s.client.CoreV1().Secrets(s.namespace)
	existing, err := secrets.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if !apierrors.IsNotFound(err) {
			return fmt.Errorf("get secret %s/%s: %w", s.namespace, name, err)
		}
		sec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      name,
				Namespace: s.namespace,
				Labels:    copyLabels(nil),
			},
			Type: secretType,
			Data: data,
		}
		_, err = secrets.Create(ctx, sec, metav1.CreateOptions{})
		if err == nil {
			return nil
		}
		if !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("create secret %s/%s: %w", s.namespace, name, err)
		}
		// Another instance created the Secret between Get and Create; fall
		// through to Get + Update.
		existing, err = secrets.Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return fmt.Errorf("re-get secret %s/%s after conflict: %w", s.namespace, name, err)
		}
	}

	if existing.Type != "" && existing.Type != secretType {
		return fmt.Errorf("secret %s/%s has type %q, want %q (delete the Secret and rerun)", s.namespace, name, existing.Type, secretType)
	}
	updated := existing.DeepCopy()
	updated.Labels = copyLabels(updated.Labels)
	updated.Data = data
	if _, err := secrets.Update(ctx, updated, metav1.UpdateOptions{}); err != nil {
		return fmt.Errorf("update secret %s/%s: %w", s.namespace, name, err)
	}
	return nil
}

func copyLabels(in map[string]string) map[string]string {
	out := make(map[string]string, len(in)+len(managedLabels))
	for k, v := range in {
		out[k] = v
	}
	for k, v := range managedLabels {
		out[k] = v
	}
	return out
}

type fileSpec struct {
	filename string
	mode     os.FileMode
}

// dirStore persists the same logical Secrets as PEM files in a local directory,
// for offline testing and local development without a cluster.
type dirStore struct {
	dir     string
	mapping map[string]map[string]fileSpec
}

func newDirStore(dir string, caSecret, caKeySecret, serverSecret, clientSecret string) *dirStore {
	return &dirStore{
		dir: dir,
		mapping: map[string]map[string]fileSpec{
			caSecret: {
				"ca.crt": {filename: "ca.crt", mode: 0o644},
			},
			caKeySecret: {
				"ca.key": {filename: "ca.key", mode: 0o600},
			},
			serverSecret: {
				"tls.crt": {filename: "nucleusd.crt", mode: 0o644},
				"tls.key": {filename: "nucleusd.key", mode: 0o600},
			},
			clientSecret: {
				"tls.crt": {filename: "receptord.crt", mode: 0o644},
				"tls.key": {filename: "receptord.key", mode: 0o600},
			},
		},
	}
}

func (s *dirStore) Get(_ context.Context, name string) (map[string][]byte, bool, error) {
	specs, ok := s.mapping[name]
	if !ok {
		return nil, false, fmt.Errorf("unknown secret %q", name)
	}
	data := make(map[string][]byte, len(specs))
	for key, spec := range specs {
		b, err := os.ReadFile(filepath.Join(s.dir, spec.filename))
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, fmt.Errorf("read %s: %w", spec.filename, err)
		}
		data[key] = b
	}
	return data, true, nil
}

func (s *dirStore) Create(_ context.Context, name string, _ corev1.SecretType, data map[string][]byte) error {
	specs, ok := s.mapping[name]
	if !ok {
		return fmt.Errorf("unknown secret %q", name)
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("create output directory %s: %w", s.dir, err)
	}
	var created []string
	rollback := func() {
		for _, p := range created {
			_ = os.Remove(p)
		}
	}
	for key, spec := range specs {
		val, ok := data[key]
		if !ok {
			rollback()
			return fmt.Errorf("secret %q missing key %q", name, key)
		}
		path := filepath.Join(s.dir, spec.filename)
		if err := createFileExclusive(path, val, spec.mode); err != nil {
			rollback()
			return err
		}
		created = append(created, path)
	}
	return nil
}

func createFileExclusive(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create %s: %w", path, errAlreadyExists)
	}
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("close %s: %w", path, err)
	}
	return nil
}

func (s *dirStore) Put(_ context.Context, name string, _ corev1.SecretType, data map[string][]byte) error {
	specs, ok := s.mapping[name]
	if !ok {
		return fmt.Errorf("unknown secret %q", name)
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("create output directory %s: %w", s.dir, err)
	}
	for key, spec := range specs {
		val, ok := data[key]
		if !ok {
			return fmt.Errorf("secret %q missing key %q", name, key)
		}
		if err := writeFileAtomic(filepath.Join(s.dir, spec.filename), val, spec.mode); err != nil {
			return err
		}
	}
	return nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".certgen-*")
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", path, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename %s: %w", path, err)
	}
	cleanup = false
	return nil
}
