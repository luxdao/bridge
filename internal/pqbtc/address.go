// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package pqbtc

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/btcutil/bech32"
)

// TaggedHash computes BIP-340/341-style domain-separated SHA-256:
//
//	SHA256(SHA256(tag) || SHA256(tag) || parts...)
func TaggedHash(tag string, parts ...[]byte) [32]byte {
	tagSum := sha256.Sum256([]byte(tag))
	h := sha256.New()
	h.Write(tagSum[:])
	h.Write(tagSum[:])
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Leaf represents one post-quantum spend condition in a BIP-360 P2QRH Merkle
// script tree. Every leaf binds an explicit leaf version (0xC4), a strict-PQ
// signature scheme ID, and the raw FIPS 204 / FIPS 205 public key.
type Leaf struct {
	Version byte
	Scheme  Scheme
	PubKey  []byte
}

// NewLeaf constructs a validated P2QRH spend leaf for a strict-PQ public key.
func NewLeaf(scheme Scheme, pubKey []byte) (Leaf, error) {
	if err := scheme.Validate(); err != nil {
		return Leaf{}, err
	}
	if len(pubKey) != scheme.PublicKeySize() {
		return Leaf{}, fmt.Errorf("%w: scheme %s expects %d bytes, got %d",
			ErrInvalidPublicKey, scheme, scheme.PublicKeySize(), len(pubKey))
	}
	pkCopy := make([]byte, len(pubKey))
	copy(pkCopy, pubKey)
	return Leaf{
		Version: P2QRHLeafVersion,
		Scheme:  scheme,
		PubKey:  pkCopy,
	}, nil
}

// Validate checks that the leaf carries the canonical P2QRH leaf version, a
// strict-PQ scheme, and an exact-length public key.
func (l Leaf) Validate() error {
	if l.Version != P2QRHLeafVersion {
		return fmt.Errorf("%w: unsupported leaf version 0x%02x (expected 0x%02x)",
			ErrInvalidLeaf, l.Version, P2QRHLeafVersion)
	}
	if err := l.Scheme.Validate(); err != nil {
		return err
	}
	if len(l.PubKey) != l.Scheme.PublicKeySize() {
		return fmt.Errorf("%w: scheme %s expects %d bytes, got %d",
			ErrInvalidPublicKey, l.Scheme, l.Scheme.PublicKeySize(), len(l.PubKey))
	}
	return nil
}

// Descriptor encodes the canonical 2-byte leaf descriptor committed on the
// witness stack: [leaf_version || scheme_id].
func (l Leaf) Descriptor() ([]byte, error) {
	if err := l.Validate(); err != nil {
		return nil, err
	}
	return []byte{l.Version, byte(l.Scheme)}, nil
}

// ParseLeafDescriptor decodes a witness leaf descriptor and validates that it
// identifies a strict-PQ P2QRH leaf.
func ParseLeafDescriptor(desc []byte) (byte, Scheme, error) {
	if len(desc) != 2 {
		return 0, SchemeUnspecified, fmt.Errorf("%w: descriptor len=%d, expected 2", ErrInvalidLeaf, len(desc))
	}
	ver := desc[0]
	if ver != P2QRHLeafVersion {
		return 0, SchemeUnspecified, fmt.Errorf("%w: leaf version 0x%02x (expected 0x%02x)",
			ErrInvalidLeaf, ver, P2QRHLeafVersion)
	}
	scheme := Scheme(desc[1])
	if err := scheme.Validate(); err != nil {
		return 0, SchemeUnspecified, err
	}
	return ver, scheme, nil
}

// Hash computes the 32-byte BIP-360 P2QRH leaf digest:
//
//	TaggedHash("BIP360/P2QRHLeaf", version || scheme || compactSize(len(pk)) || pk)
func (l Leaf) Hash() ([32]byte, error) {
	if err := l.Validate(); err != nil {
		return [32]byte{}, err
	}
	var cs [9]byte
	csLen := encodeCompactSize(cs[:], uint64(len(l.PubKey)))
	return TaggedHash(
		TagP2QRHLeaf,
		[]byte{l.Version, byte(l.Scheme)},
		cs[:csLen],
		l.PubKey,
	), nil
}

// MerkleTree is a BIP-360 P2QRH key-pathless Merkle tree of PQ spend leaves.
// Unlike BIP-341 Taproot, there is NO internal secp256k1 public key and NO
// key-path spend: the 32-byte witness program IS the Merkle root directly.
type MerkleTree struct {
	leaves []Leaf
	hashes [][32]byte
	root   [32]byte
}

// BuildMerkleTree builds a deterministic balanced binary Merkle tree over one
// or more P2QRH spend leaves.
func BuildMerkleTree(leaves ...Leaf) (*MerkleTree, error) {
	if len(leaves) == 0 {
		return nil, fmt.Errorf("%w: at least one PQ leaf is required", ErrInvalidLeaf)
	}
	copied := make([]Leaf, len(leaves))
	hashes := make([][32]byte, len(leaves))
	for i, lf := range leaves {
		h, err := lf.Hash()
		if err != nil {
			return nil, fmt.Errorf("leaf[%d]: %w", i, err)
		}
		pkCopy := make([]byte, len(lf.PubKey))
		copy(pkCopy, lf.PubKey)
		copied[i] = Leaf{Version: lf.Version, Scheme: lf.Scheme, PubKey: pkCopy}
		hashes[i] = h
	}
	root := computeMerkleRoot(hashes)
	return &MerkleTree{
		leaves: copied,
		hashes: hashes,
		root:   root,
	}, nil
}

// Root returns the 32-byte P2QRH witness program commitment.
func (t *MerkleTree) Root() [32]byte {
	return t.root
}

// Leaves returns a copy of the tree's PQ spend leaves.
func (t *MerkleTree) Leaves() []Leaf {
	out := make([]Leaf, len(t.leaves))
	for i, lf := range t.leaves {
		pkCopy := make([]byte, len(lf.PubKey))
		copy(pkCopy, lf.PubKey)
		out[i] = Leaf{Version: lf.Version, Scheme: lf.Scheme, PubKey: pkCopy}
	}
	return out
}

// ControlBlock builds the P2QRH witness control block for leaves[leafIndex]:
//
//	control_block = [leaf_version(1B) || sibling_0(32B) || ... || sibling_{d-1}(32B)]
//
// Notice that there is ZERO 32-byte classical internal pubkey in the control
// block (unlike BIP-341 Taproot's 33+32*d byte control block).
func (t *MerkleTree) ControlBlock(leafIndex int) ([]byte, error) {
	if t == nil || leafIndex < 0 || leafIndex >= len(t.leaves) {
		return nil, fmt.Errorf("%w: leaf index %d out of range", ErrInvalidControlBlock, leafIndex)
	}
	proof := computeMerkleProof(t.hashes, leafIndex)
	if len(proof) > MaxMerkleDepth {
		return nil, fmt.Errorf("%w: merkle depth %d exceeds max %d", ErrInvalidControlBlock, len(proof), MaxMerkleDepth)
	}
	cb := make([]byte, 1+len(proof)*32)
	cb[0] = t.leaves[leafIndex].Version
	for i, sib := range proof {
		copy(cb[1+i*32:1+(i+1)*32], sib[:])
	}
	return cb, nil
}

// SingleLeafControlBlock returns the canonical 1-byte control block for a
// single-leaf P2QRH commitment (zero Merkle siblings).
func SingleLeafControlBlock() []byte {
	return []byte{P2QRHLeafVersion}
}

// VerifyControlBlock recomputes the P2QRH Merkle root from leafHash and
// controlBlock and verifies constant-time equality with expectedProgram.
func VerifyControlBlock(leafHash [32]byte, controlBlock []byte, expectedProgram [32]byte) error {
	if len(controlBlock) < 1 {
		return fmt.Errorf("%w: empty control block", ErrInvalidControlBlock)
	}
	if controlBlock[0] != P2QRHLeafVersion {
		return fmt.Errorf("%w: control version 0x%02x (expected 0x%02x)",
			ErrInvalidControlBlock, controlBlock[0], P2QRHLeafVersion)
	}
	rem := len(controlBlock) - 1
	if rem%32 != 0 {
		return fmt.Errorf("%w: invalid control block length %d (must be 1 + 32*k)",
			ErrInvalidControlBlock, len(controlBlock))
	}
	depth := rem / 32
	if depth > MaxMerkleDepth {
		return fmt.Errorf("%w: merkle depth %d exceeds max %d", ErrInvalidControlBlock, depth, MaxMerkleDepth)
	}
	cur := leafHash
	for i := 0; i < depth; i++ {
		var sib [32]byte
		copy(sib[:], controlBlock[1+i*32:1+(i+1)*32])
		cur = hashMerkleBranch(cur, sib)
	}
	if subtle.ConstantTimeCompare(cur[:], expectedProgram[:]) != 1 {
		return ErrMerkleProofMismatch
	}
	return nil
}

func hashMerkleBranch(a, b [32]byte) [32]byte {
	// Lexicographically sorted pair prevents second-preimage / left-right ambiguity
	// (matching BIP-341 TapBranch canonical ordering).
	if bytes.Compare(a[:], b[:]) <= 0 {
		return TaggedHash(TagP2QRHBranch, a[:], b[:])
	}
	return TaggedHash(TagP2QRHBranch, b[:], a[:])
}

func computeMerkleRoot(level [][32]byte) [32]byte {
	if len(level) == 1 {
		return level[0]
	}
	cur := make([][32]byte, len(level))
	copy(cur, level)
	for len(cur) > 1 {
		next := make([][32]byte, 0, (len(cur)+1)/2)
		for i := 0; i < len(cur); i += 2 {
			if i+1 < len(cur) {
				next = append(next, hashMerkleBranch(cur[i], cur[i+1]))
			} else {
				// Promote odd node directly (no duplicate-leaf malleability).
				next = append(next, cur[i])
			}
		}
		cur = next
	}
	return cur[0]
}

func computeMerkleProof(level [][32]byte, index int) [][32]byte {
	if len(level) <= 1 {
		return nil
	}
	cur := make([][32]byte, len(level))
	copy(cur, level)
	idx := index
	var proof [][32]byte
	for len(cur) > 1 {
		next := make([][32]byte, 0, (len(cur)+1)/2)
		for i := 0; i < len(cur); i += 2 {
			if i+1 < len(cur) {
				if idx == i {
					proof = append(proof, cur[i+1])
				} else if idx == i+1 {
					proof = append(proof, cur[i])
				}
				next = append(next, hashMerkleBranch(cur[i], cur[i+1]))
			} else {
				next = append(next, cur[i])
			}
		}
		idx /= 2
		cur = next
	}
	return proof
}

// Address represents a canonical BIP-360 P2QRH Bech32m witness v3 address
// (`bc1r...` mainnet, `tb1r...` testnet/signet, `bcrt1r...` regtest).
type Address struct {
	Network Network
	Version byte
	Program [P2QRHProgramSize]byte
}

// NewP2QRHAddress creates a BIP-360 witness v3 P2QRH address for a 32-byte
// witness commitment program.
func NewP2QRHAddress(net Network, program [P2QRHProgramSize]byte) (*Address, error) {
	if _, err := net.HRP(); err != nil {
		return nil, err
	}
	return &Address{
		Network: net,
		Version: P2QRHWitnessVersion,
		Program: program,
	}, nil
}

// AddressFromPubKey derives a single-leaf BIP-360 P2QRH address from a strict-PQ
// public key (Pulsar ML-DSA-65/87 or Magnetar SLH-DSA-192s/192f/256s).
func AddressFromPubKey(net Network, scheme Scheme, pubKey []byte) (*Address, error) {
	leaf, err := NewLeaf(scheme, pubKey)
	if err != nil {
		return nil, err
	}
	h, err := leaf.Hash()
	if err != nil {
		return nil, err
	}
	return NewP2QRHAddress(net, h)
}

// AddressFromTree derives a multi-leaf BIP-360 P2QRH address committing to a
// Merkle tree of PQ spend conditions (e.g. Pulsar primary + Magnetar recovery).
func AddressFromTree(net Network, tree *MerkleTree) (*Address, error) {
	if tree == nil {
		return nil, fmt.Errorf("%w: nil Merkle tree", ErrInvalidLeaf)
	}
	return NewP2QRHAddress(net, tree.Root())
}

// Encode serializes the P2QRH address using BIP-350 Bech32m with witness
// version 3 (`bc1r...` / `tb1r...` / `bcrt1r...`).
func (a *Address) Encode() (string, error) {
	if a == nil {
		return "", fmt.Errorf("%w: nil address", ErrInvalidBech32Encoding)
	}
	if a.Version != P2QRHWitnessVersion {
		return "", fmt.Errorf("%w: got v%d", ErrInvalidWitnessVersion, a.Version)
	}
	hrp, err := a.Network.HRP()
	if err != nil {
		return "", err
	}
	conv, err := bech32.ConvertBits(a.Program[:], 8, 5, true)
	if err != nil {
		return "", fmt.Errorf("%w: convert 8->5 bits: %v", ErrInvalidBech32Encoding, err)
	}
	data := make([]byte, 0, 1+len(conv))
	data = append(data, a.Version)
	data = append(data, conv...)
	encoded, err := bech32.EncodeM(hrp, data)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidBech32Encoding, err)
	}
	return encoded, nil
}

// ScriptPubKey returns the canonical 34-byte BIP-360 P2QRH locking script:
//
//	OP_3 (0x53) || OP_DATA_32 (0x20) || program[32]
func (a *Address) ScriptPubKey() []byte {
	return BuildP2QRHScriptPubKey(a.Program)
}

// BuildP2QRHScriptPubKey encodes a 32-byte witness commitment as the 34-byte
// witness v3 ScriptPubKey: OP_3 (0x53) || OP_DATA_32 (0x20) || program[32].
func BuildP2QRHScriptPubKey(program [P2QRHProgramSize]byte) []byte {
	script := make([]byte, P2QRHScriptPubKeySize)
	script[0] = P2QRHOpVersion
	script[1] = P2QRHProgramSize
	copy(script[2:], program[:])
	return script
}

// DecodeAddress parses and strictly validates a BIP-360 P2QRH Bech32m address.
// Classical legacy Base58, SegWit v0 (Bech32 `bc1q...`), and Taproot v1
// (`bc1p...`, which exposes a classical secp256k1 key-path spend) are rejected
// with typed errors.
func DecodeAddress(addr string) (*Address, error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty address", ErrInvalidBech32Encoding)
	}
	// Reject legacy Base58Check P2PKH / P2SH explicitly before Bech32 decode.
	if strings.HasPrefix(trimmed, "1") || strings.HasPrefix(trimmed, "3") ||
		strings.HasPrefix(trimmed, "m") || strings.HasPrefix(trimmed, "n") || strings.HasPrefix(trimmed, "2") {
		return nil, fmt.Errorf("%w: legacy Base58 address %q", ErrClassicalScriptRejected, trimmed)
	}

	hrp, data, encVer, err := bech32.DecodeGeneric(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidBech32Encoding, err)
	}
	net, err := NetworkFromHRP(hrp)
	if err != nil {
		return nil, err
	}
	if len(data) < 1 {
		return nil, fmt.Errorf("%w: missing witness version", ErrInvalidBech32Encoding)
	}

	witVer := data[0]
	switch witVer {
	case 0:
		return nil, fmt.Errorf("%w: SegWit v0 (P2WPKH/P2WSH) address rejected", ErrClassicalScriptRejected)
	case 1:
		return nil, fmt.Errorf("%w: Taproot v1 (P2TR) has classical secp256k1 key-path spend", ErrClassicalKeyPathForbidden)
	case P2QRHWitnessVersion:
		// Witness v3 MUST use BIP-350 Bech32m checksum.
		if encVer != bech32.VersionM {
			return nil, fmt.Errorf("%w: witness v3 MUST use Bech32m checksum", ErrInvalidBech32Encoding)
		}
	default:
		return nil, fmt.Errorf("%w: witness version %d", ErrInvalidWitnessVersion, witVer)
	}

	progBytes, err := bech32.ConvertBits(data[1:], 5, 8, false)
	if err != nil {
		return nil, fmt.Errorf("%w: convert 5->8 bits: %v", ErrInvalidBech32Encoding, err)
	}
	if len(progBytes) != P2QRHProgramSize {
		return nil, fmt.Errorf("%w: got %d bytes", ErrInvalidProgramLength, len(progBytes))
	}
	var prog [P2QRHProgramSize]byte
	copy(prog[:], progBytes)
	return &Address{
		Network: net,
		Version: witVer,
		Program: prog,
	}, nil
}

// DecodeAddressForNetwork decodes addr and asserts that it belongs to expectedNet.
func DecodeAddressForNetwork(addr string, expectedNet Network) (*Address, error) {
	parsed, err := DecodeAddress(addr)
	if err != nil {
		return nil, err
	}
	if parsed.Network != expectedNet {
		return nil, fmt.Errorf("%w: address is %s, expected %s", ErrNetworkMismatch, parsed.Network, expectedNet)
	}
	return parsed, nil
}

// ParseP2QRHScriptPubKey validates that pkScript is a strict BIP-360 P2QRH
// witness v3 locking script (`OP_3 OP_DATA_32 <32B>`) and extracts the 32-byte
// witness program. Classical scripts (P2TR, P2WPKH, P2WSH, P2PKH, P2SH) are
// explicitly identified and rejected.
func ParseP2QRHScriptPubKey(pkScript []byte) ([P2QRHProgramSize]byte, error) {
	var zero [P2QRHProgramSize]byte
	if len(pkScript) == 0 {
		return zero, fmt.Errorf("%w: empty scriptPubKey", ErrClassicalScriptRejected)
	}
	// Detect and reject Taproot P2TR (OP_1 0x20 <32B>) specifically for its
	// quantum-vulnerable secp256k1 key-path spend.
	if len(pkScript) == 34 && pkScript[0] == 0x51 && pkScript[1] == 0x20 {
		return zero, fmt.Errorf("%w: P2TR scriptPubKey (OP_1) exposes classical secp256k1 key-path", ErrClassicalKeyPathForbidden)
	}
	// Detect classical SegWit v0 (P2WPKH / P2WSH), P2PKH, P2SH.
	if IsClassicalScript(pkScript) {
		return zero, fmt.Errorf("%w: classical scriptPubKey (len=%d, op0=0x%02x)",
			ErrClassicalScriptRejected, len(pkScript), pkScript[0])
	}
	if len(pkScript) != P2QRHScriptPubKeySize || pkScript[0] != P2QRHOpVersion || pkScript[1] != P2QRHProgramSize {
		return zero, fmt.Errorf("%w: expected OP_3 OP_DATA_32 <32B>, got len=%d op0=0x%02x",
			ErrInvalidWitnessVersion, len(pkScript), pkScript[0])
	}
	var prog [P2QRHProgramSize]byte
	copy(prog[:], pkScript[2:])
	return prog, nil
}

// IsClassicalScript reports whether pkScript matches any classical (non-PQ)
// standard Bitcoin script template: P2WPKH, P2WSH, P2TR, P2PKH, or P2SH.
func IsClassicalScript(pkScript []byte) bool {
	switch {
	// P2WPKH: OP_0 OP_DATA_20 <20B>
	case len(pkScript) == 22 && pkScript[0] == 0x00 && pkScript[1] == 0x14:
		return true
	// P2WSH: OP_0 OP_DATA_32 <32B>
	case len(pkScript) == 34 && pkScript[0] == 0x00 && pkScript[1] == 0x20:
		return true
	// P2TR: OP_1 OP_DATA_32 <32B>
	case len(pkScript) == 34 && pkScript[0] == 0x51 && pkScript[1] == 0x20:
		return true
	// P2PKH: OP_DUP OP_HASH160 OP_DATA_20 <20B> OP_EQUALVERIFY OP_CHECKSIG
	case len(pkScript) == 25 && pkScript[0] == 0x76 && pkScript[1] == 0xa9 && pkScript[2] == 0x14 && pkScript[23] == 0x88 && pkScript[24] == 0xac:
		return true
	// P2SH: OP_HASH160 OP_DATA_20 <20B> OP_EQUAL
	case len(pkScript) == 23 && pkScript[0] == 0xa9 && pkScript[1] == 0x14 && pkScript[22] == 0x87:
		return true
	default:
		return false
	}
}

func encodeCompactSize(dst []byte, v uint64) int {
	switch {
	case v < 0xfd:
		dst[0] = byte(v)
		return 1
	case v <= 0xffff:
		dst[0] = 0xfd
		binary.LittleEndian.PutUint16(dst[1:3], uint16(v))
		return 3
	case v <= 0xffffffff:
		dst[0] = 0xfe
		binary.LittleEndian.PutUint32(dst[1:5], uint32(v))
		return 5
	default:
		dst[0] = 0xff
		binary.LittleEndian.PutUint64(dst[1:9], v)
		return 9
	}
}
