// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package pqbtc

import (
	"crypto/rand"
	"fmt"
	"io"

	"lux.network/magnetar/ref/go/pkg/magnetar"
	"lux.network/pulsar/pkg/pulsar"
)

// DomainContext returns the FIPS 204 / FIPS 205 domain-separation context
// string bound to a specific Bitcoin network so signatures cannot be replayed
// across mainnet, testnet, regtest, or non-Bitcoin contexts.
func DomainContext(net Network) ([]byte, error) {
	hrp, err := net.HRP()
	if err != nil {
		return nil, err
	}
	return []byte(DomainContextPrefix + ":" + hrp), nil
}

// Signer abstracts a strict post-quantum Bitcoin custody signer (single-party
// FIPS 204/205 key, threshold Pulsar-65/87 MPC ceremony, or Magnetar SLH-DSA
// signer).
type Signer interface {
	Scheme() Scheme
	PublicKey() []byte
	Sign(sighash [32]byte, net Network) ([]byte, error)
}

// ExternalSignerFunc adapts an asynchronous or remote threshold custody signer
// (for example, an MPC cluster running pulsar-m-65 / pulsar-m-87 or magnetar)
// to the Signer interface.
type ExternalSignerFunc struct {
	scheme Scheme
	pubKey []byte
	signFn func(sighash [32]byte, net Network) ([]byte, error)
}

// NewExternalSigner wraps a remote threshold signing callback after validating
// that scheme is strict-PQ and pubKey matches its FIPS 204 / FIPS 205 length.
func NewExternalSigner(scheme Scheme, pubKey []byte, fn func(sighash [32]byte, net Network) ([]byte, error)) (*ExternalSignerFunc, error) {
	if err := scheme.Validate(); err != nil {
		return nil, err
	}
	if len(pubKey) != scheme.PublicKeySize() {
		return nil, fmt.Errorf("%w: scheme %s expects %d bytes, got %d",
			ErrInvalidPublicKey, scheme, scheme.PublicKeySize(), len(pubKey))
	}
	if fn == nil {
		return nil, fmt.Errorf("%w: nil sign callback", ErrInvalidSignature)
	}
	pkCopy := make([]byte, len(pubKey))
	copy(pkCopy, pubKey)
	return &ExternalSignerFunc{
		scheme: scheme,
		pubKey: pkCopy,
		signFn: fn,
	}, nil
}

func (e *ExternalSignerFunc) Scheme() Scheme { return e.scheme }
func (e *ExternalSignerFunc) PublicKey() []byte {
	out := make([]byte, len(e.pubKey))
	copy(out, e.pubKey)
	return out
}
func (e *ExternalSignerFunc) Sign(sighash [32]byte, net Network) ([]byte, error) {
	return e.signFn(sighash, net)
}

// PulsarSigner signs BIP-360 PQ Bitcoin sighashes with FIPS 204 ML-DSA-65 or
// ML-DSA-87 via github.com/luxfi/pulsar/pkg/pulsar. Because Pulsar satisfies
// NIST MPTC Class N1 output interchangeability, signatures produced by a t-of-n
// Pulsar threshold MPC quorum verify identically through VerifySignature.
type PulsarSigner struct {
	scheme Scheme
	params *pulsar.Params
	sk     *pulsar.PrivateKey
}

func pulsarParamsFor(scheme Scheme) (*pulsar.Params, error) {
	switch scheme {
	case SchemePulsarMLDSA65:
		return pulsar.ParamsP65, nil
	case SchemePulsarMLDSA87:
		return pulsar.ParamsP87, nil
	default:
		return nil, fmt.Errorf("%w: %s is not a Pulsar ML-DSA scheme", ErrForbiddenScheme, scheme)
	}
}

// GeneratePulsarSigner generates a fresh Pulsar ML-DSA-65 or ML-DSA-87 keypair.
func GeneratePulsarSigner(scheme Scheme, rng io.Reader) (*PulsarSigner, error) {
	params, err := pulsarParamsFor(scheme)
	if err != nil {
		return nil, err
	}
	if rng == nil {
		rng = rand.Reader
	}
	sk, err := pulsar.GenerateKey(params, rng)
	if err != nil {
		return nil, fmt.Errorf("pqbtc: pulsar keygen (%s): %w", scheme, err)
	}
	return &PulsarSigner{scheme: scheme, params: params, sk: sk}, nil
}

// PulsarSignerFromSeed deterministically derives a Pulsar ML-DSA signer from a
// 32-byte FIPS 204 seed (matching Pulsar DKG/KAT derivation).
func PulsarSignerFromSeed(scheme Scheme, seed [pulsar.SeedSize]byte) (*PulsarSigner, error) {
	params, err := pulsarParamsFor(scheme)
	if err != nil {
		return nil, err
	}
	sk, err := pulsar.KeyFromSeed(params, seed)
	if err != nil {
		return nil, fmt.Errorf("pqbtc: pulsar key from seed (%s): %w", scheme, err)
	}
	return &PulsarSigner{scheme: scheme, params: params, sk: sk}, nil
}

func (s *PulsarSigner) Scheme() Scheme { return s.scheme }

func (s *PulsarSigner) PublicKey() []byte {
	out := make([]byte, len(s.sk.Pub.Bytes))
	copy(out, s.sk.Pub.Bytes)
	return out
}

// Sign produces a deterministic FIPS 204 ML-DSA signature bound to the network
// domain context.
func (s *PulsarSigner) Sign(sighash [32]byte, net Network) ([]byte, error) {
	ctx, err := DomainContext(net)
	if err != nil {
		return nil, err
	}
	sig, err := pulsar.Sign(s.params, s.sk, sighash[:], ctx, false, nil)
	if err != nil {
		return nil, fmt.Errorf("pqbtc: pulsar sign (%s): %w", s.scheme, err)
	}
	return sig.Bytes, nil
}

// MagnetarSigner signs BIP-360 PQ Bitcoin sighashes with FIPS 205 SLH-DSA
// (SHAKE-192s / SHAKE-192f / SHAKE-256s) via github.com/luxfi/magnetar.
type MagnetarSigner struct {
	scheme Scheme
	params *magnetar.Params
	sk     *magnetar.PrivateKey
}

func magnetarParamsFor(scheme Scheme) (*magnetar.Params, error) {
	switch scheme {
	case SchemeMagnetarSLHDSA192s:
		return magnetar.ParamsM192s, nil
	case SchemeMagnetarSLHDSA192f:
		return magnetar.ParamsM192f, nil
	case SchemeMagnetarSLHDSA256s:
		return magnetar.ParamsM256s, nil
	default:
		return nil, fmt.Errorf("%w: %s is not a Magnetar SLH-DSA scheme", ErrForbiddenScheme, scheme)
	}
}

// GenerateMagnetarSigner generates a fresh Magnetar SLH-DSA keypair.
func GenerateMagnetarSigner(scheme Scheme, rng io.Reader) (*MagnetarSigner, error) {
	params, err := magnetarParamsFor(scheme)
	if err != nil {
		return nil, err
	}
	if rng == nil {
		rng = rand.Reader
	}
	sk, _, err := magnetar.PerValidatorKeypair(params, rng)
	if err != nil {
		return nil, fmt.Errorf("pqbtc: magnetar keygen (%s): %w", scheme, err)
	}
	return &MagnetarSigner{scheme: scheme, params: params, sk: sk}, nil
}

// MagnetarSignerFromSeed deterministically derives a Magnetar SLH-DSA signer
// from a params.SeedSize-byte FIPS 205 seed.
func MagnetarSignerFromSeed(scheme Scheme, seed []byte) (*MagnetarSigner, error) {
	params, err := magnetarParamsFor(scheme)
	if err != nil {
		return nil, err
	}
	sk, err := magnetar.KeyFromSeed(params, seed)
	if err != nil {
		return nil, fmt.Errorf("pqbtc: magnetar key from seed (%s): %w", scheme, err)
	}
	return &MagnetarSigner{scheme: scheme, params: params, sk: sk}, nil
}

func (s *MagnetarSigner) Scheme() Scheme { return s.scheme }

func (s *MagnetarSigner) PublicKey() []byte {
	out := make([]byte, len(s.sk.Pub.Bytes))
	copy(out, s.sk.Pub.Bytes)
	return out
}

// Sign produces a deterministic FIPS 205 SLH-DSA signature bound to the network
// domain context.
func (s *MagnetarSigner) Sign(sighash [32]byte, net Network) ([]byte, error) {
	ctx, err := DomainContext(net)
	if err != nil {
		return nil, err
	}
	sig, err := magnetar.SignCtx(s.params, s.sk, sighash[:], ctx, false, nil)
	if err != nil {
		return nil, fmt.Errorf("pqbtc: magnetar sign (%s): %w", s.scheme, err)
	}
	return sig.Bytes, nil
}

// VerifySignature verifies a FIPS 204 (Pulsar ML-DSA) or FIPS 205 (Magnetar
// SLH-DSA) signature over a 32-byte BIP-360 PQ sighash using the network domain
// context. Any non-PQ or unknown scheme is rejected.
func VerifySignature(scheme Scheme, pubKey []byte, sighash [32]byte, net Network, sigBytes []byte) error {
	if err := scheme.Validate(); err != nil {
		return err
	}
	if len(pubKey) != scheme.PublicKeySize() {
		return fmt.Errorf("%w: scheme %s expects %d bytes, got %d",
			ErrInvalidPublicKey, scheme, scheme.PublicKeySize(), len(pubKey))
	}
	if len(sigBytes) != scheme.SignatureSize() {
		return fmt.Errorf("%w: scheme %s expects %d bytes, got %d",
			ErrInvalidSignatureLength, scheme, scheme.SignatureSize(), len(sigBytes))
	}
	ctx, err := DomainContext(net)
	if err != nil {
		return err
	}

	switch {
	case scheme.IsPulsar():
		params, err := pulsarParamsFor(scheme)
		if err != nil {
			return err
		}
		pk := &pulsar.PublicKey{Mode: params.Mode, Bytes: pubKey}
		sig := &pulsar.Signature{Mode: params.Mode, Bytes: sigBytes}
		if err := pulsar.VerifyCtx(params, pk, sighash[:], ctx, sig); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
		}
		return nil

	case scheme.IsMagnetar():
		params, err := magnetarParamsFor(scheme)
		if err != nil {
			return err
		}
		pk := &magnetar.PublicKey{Mode: params.Mode, Bytes: pubKey}
		sig := &magnetar.Signature{Mode: params.Mode, Bytes: sigBytes}
		if err := magnetar.VerifyCtx(params, pk, sighash[:], ctx, sig); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
		}
		return nil

	default:
		return fmt.Errorf("%w: %s", ErrForbiddenScheme, scheme)
	}
}
