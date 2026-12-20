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

// TaggedHash computes the BIP-340 tagged hash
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

// Leaf is one spend condition of a BIP-360 script tree: a leaf version and
// the script it commits to (the BIP-341 tapleaf).
type Leaf struct {
	Version byte
	Script  []byte
}

// NewTapscriptLeaf returns a BIP-342 tapscript leaf for script.
func NewTapscriptLeaf(script []byte) Leaf {
	return Leaf{Version: TapscriptLeafVersion, Script: append([]byte(nil), script...)}
}

// NewLeaf returns the PQ signature leaf for a strict-PQ public key. Its
// script is scheme_id || public_key under leaf version PQLeafVersion.
func NewLeaf(scheme Scheme, pubKey []byte) (Leaf, error) {
	if err := scheme.Validate(); err != nil {
		return Leaf{}, err
	}
	if len(pubKey) != scheme.PublicKeySize() {
		return Leaf{}, fmt.Errorf("%w: scheme %s expects %d bytes, got %d",
			ErrInvalidPublicKey, scheme, scheme.PublicKeySize(), len(pubKey))
	}
	script := make([]byte, 0, 1+len(pubKey))
	script = append(script, byte(scheme))
	script = append(script, pubKey...)
	return Leaf{Version: PQLeafVersion, Script: script}, nil
}

// Validate checks the leaf version is one a control block can encode: even,
// because the low bit of the control byte is fixed, and not the annex tag
// (BIP-341).
func (l Leaf) Validate() error {
	if l.Version&0x01 != 0 || l.Version == AnnexTag {
		return fmt.Errorf("%w: leaf version 0x%02x is not encodable", ErrInvalidLeaf, l.Version)
	}
	if l.Version == PQLeafVersion {
		_, _, err := l.PQ()
		return err
	}
	return nil
}

// PQ decodes a PQ signature leaf into its scheme and public key.
func (l Leaf) PQ() (Scheme, []byte, error) {
	if l.Version != PQLeafVersion {
		return SchemeUnspecified, nil, fmt.Errorf("%w: leaf version 0x%02x is not a PQ signature leaf (0x%02x)",
			ErrInvalidLeaf, l.Version, PQLeafVersion)
	}
	if len(l.Script) < 1 {
		return SchemeUnspecified, nil, fmt.Errorf("%w: empty PQ leaf script", ErrInvalidLeaf)
	}
	scheme := Scheme(l.Script[0])
	if err := scheme.Validate(); err != nil {
		return SchemeUnspecified, nil, err
	}
	pubKey := l.Script[1:]
	if len(pubKey) != scheme.PublicKeySize() {
		return SchemeUnspecified, nil, fmt.Errorf("%w: scheme %s expects %d bytes, got %d",
			ErrInvalidPublicKey, scheme, scheme.PublicKeySize(), len(pubKey))
	}
	return scheme, append([]byte(nil), pubKey...), nil
}

// ControlByte is the first byte of this leaf's control block. BIP-360 fixes
// the low bit to 1 (§Script Validation).
func (l Leaf) ControlByte() byte {
	return l.Version | 0x01
}

// Hash computes the tapleaf hash
//
//	hash_TapLeaf(version || compact_size(len(script)) || script)
func (l Leaf) Hash() ([32]byte, error) {
	if err := l.Validate(); err != nil {
		return [32]byte{}, err
	}
	return tapLeafHash(l.Version, l.Script), nil
}

func tapLeafHash(version byte, script []byte) [32]byte {
	var cs [9]byte
	n := encodeCompactSize(cs[:], uint64(len(script)))
	return TaggedHash(TagTapLeaf, []byte{version}, cs[:n], script)
}

// tapBranchHash is hash_TapBranch over the two children in lexicographic
// order, as in BIP-341.
func tapBranchHash(a, b [32]byte) [32]byte {
	if bytes.Compare(a[:], b[:]) <= 0 {
		return TaggedHash(TagTapBranch, a[:], b[:])
	}
	return TaggedHash(TagTapBranch, b[:], a[:])
}

// Node is a script tree node: a leaf, or a branch over two subtrees.
type Node struct {
	leaf        *Leaf
	left, right *Node
	hash        [32]byte
}

// LeafNode wraps a leaf as a tree node.
func LeafNode(l Leaf) (*Node, error) {
	h, err := l.Hash()
	if err != nil {
		return nil, err
	}
	c := Leaf{Version: l.Version, Script: append([]byte(nil), l.Script...)}
	return &Node{leaf: &c, hash: h}, nil
}

// Branch joins two subtrees.
func Branch(left, right *Node) (*Node, error) {
	if left == nil || right == nil {
		return nil, fmt.Errorf("%w: branch needs two subtrees", ErrInvalidLeaf)
	}
	return &Node{left: left, right: right, hash: tapBranchHash(left.hash, right.hash)}, nil
}

// Hash returns the node's tapleaf or tapbranch hash.
func (n *Node) Hash() [32]byte { return n.hash }

// MerkleTree is a BIP-360 script tree. The witness program of the output is
// the tree's Merkle root itself: there is no internal key and no tap tweak.
type MerkleTree struct {
	leaves []Leaf
	paths  [][][32]byte // paths[i]: sibling hashes from leaf i up to the root
	root   [32]byte
}

// NewMerkleTree indexes the tree under root. Leaves are numbered left to
// right, depth first.
func NewMerkleTree(root *Node) (*MerkleTree, error) {
	if root == nil {
		return nil, fmt.Errorf("%w: P2MR requires a script tree with at least one leaf", ErrInvalidLeaf)
	}
	t := &MerkleTree{root: root.hash}
	var walk func(n *Node, above [][32]byte) error
	walk = func(n *Node, above [][32]byte) error {
		if n.leaf != nil {
			if len(above) > MaxMerkleDepth {
				return fmt.Errorf("%w: merkle depth %d exceeds max %d",
					ErrInvalidControlBlock, len(above), MaxMerkleDepth)
			}
			path := make([][32]byte, len(above))
			for i := range above {
				path[i] = above[len(above)-1-i]
			}
			t.leaves = append(t.leaves, Leaf{Version: n.leaf.Version, Script: append([]byte(nil), n.leaf.Script...)})
			t.paths = append(t.paths, path)
			return nil
		}
		if n.left == nil || n.right == nil {
			return fmt.Errorf("%w: malformed tree node", ErrInvalidLeaf)
		}
		l := append(append([][32]byte(nil), above...), n.right.hash)
		if err := walk(n.left, l); err != nil {
			return err
		}
		r := append(append([][32]byte(nil), above...), n.left.hash)
		return walk(n.right, r)
	}
	if err := walk(root, nil); err != nil {
		return nil, err
	}
	return t, nil
}

// BuildMerkleTree builds a balanced tree over leaves: adjacent nodes are
// paired level by level and an odd node is carried up unchanged.
func BuildMerkleTree(leaves ...Leaf) (*MerkleTree, error) {
	if len(leaves) == 0 {
		return nil, fmt.Errorf("%w: P2MR requires a script tree with at least one leaf", ErrInvalidLeaf)
	}
	level := make([]*Node, len(leaves))
	for i, lf := range leaves {
		n, err := LeafNode(lf)
		if err != nil {
			return nil, fmt.Errorf("leaf[%d]: %w", i, err)
		}
		level[i] = n
	}
	for len(level) > 1 {
		next := make([]*Node, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				next = append(next, level[i])
				continue
			}
			b, err := Branch(level[i], level[i+1])
			if err != nil {
				return nil, err
			}
			next = append(next, b)
		}
		level = next
	}
	return NewMerkleTree(level[0])
}

// Root returns the 32-byte Merkle root, the P2MR witness program.
func (t *MerkleTree) Root() [32]byte {
	return t.root
}

// Leaves returns a copy of the tree's leaves in index order.
func (t *MerkleTree) Leaves() []Leaf {
	out := make([]Leaf, len(t.leaves))
	for i, lf := range t.leaves {
		out[i] = Leaf{Version: lf.Version, Script: append([]byte(nil), lf.Script...)}
	}
	return out
}

// ControlBlock builds the control block for leaves[leafIndex]:
//
//	control_byte(1B) || e_0(32B) || ... || e_{m-1}(32B)
//
// It is 1 + 32*m bytes, against BIP-341's 33 + 32*m, because P2MR has no
// internal key (§Script Validation).
func (t *MerkleTree) ControlBlock(leafIndex int) ([]byte, error) {
	if t == nil || leafIndex < 0 || leafIndex >= len(t.leaves) {
		return nil, fmt.Errorf("%w: leaf index %d out of range", ErrInvalidControlBlock, leafIndex)
	}
	path := t.paths[leafIndex]
	cb := make([]byte, 1+len(path)*32)
	cb[0] = t.leaves[leafIndex].ControlByte()
	for i, sib := range path {
		copy(cb[1+i*32:], sib[:])
	}
	return cb, nil
}

// SingleLeafControlBlock returns the one-byte control block of a tree whose
// only leaf is l (m = 0).
func SingleLeafControlBlock(l Leaf) []byte {
	return []byte{l.ControlByte()}
}

// VerifyScriptPath runs the BIP-360 commitment check of a script-path spend.
// It parses controlBlock, takes the leaf version from its first byte,
// recomputes the Merkle root from script and the path, and compares the
// result with program. It returns the leaf and its tapleaf hash.
func VerifyScriptPath(program [P2MRProgramSize]byte, script, controlBlock []byte) (Leaf, [32]byte, error) {
	var zero [32]byte
	if len(controlBlock) < 1 || (len(controlBlock)-1)%32 != 0 {
		return Leaf{}, zero, fmt.Errorf("%w: length %d is not 1 + 32*m", ErrInvalidControlBlock, len(controlBlock))
	}
	m := (len(controlBlock) - 1) / 32
	if m > MaxMerkleDepth {
		return Leaf{}, zero, fmt.Errorf("%w: merkle depth %d exceeds max %d", ErrInvalidControlBlock, m, MaxMerkleDepth)
	}
	if controlBlock[0]&0x01 != 1 {
		return Leaf{}, zero, fmt.Errorf("%w: low bit of control byte 0x%02x must be 1", ErrInvalidControlBlock, controlBlock[0])
	}
	leaf := Leaf{Version: controlBlock[0] & 0xfe, Script: append([]byte(nil), script...)}
	if leaf.Version == AnnexTag {
		return Leaf{}, zero, fmt.Errorf("%w: leaf version 0x%02x is the annex tag", ErrInvalidControlBlock, leaf.Version)
	}
	leafHash := tapLeafHash(leaf.Version, leaf.Script)
	k := leafHash
	for j := 0; j < m; j++ {
		var e [32]byte
		copy(e[:], controlBlock[1+32*j:33+32*j])
		k = tapBranchHash(k, e)
	}
	if subtle.ConstantTimeCompare(k[:], program[:]) != 1 {
		return Leaf{}, zero, ErrMerkleProofMismatch
	}
	return leaf, leafHash, nil
}

// VerifyControlBlock checks that controlBlock commits leaf into program.
func VerifyControlBlock(leaf Leaf, controlBlock []byte, program [P2MRProgramSize]byte) error {
	if err := leaf.Validate(); err != nil {
		return err
	}
	got, _, err := VerifyScriptPath(program, leaf.Script, controlBlock)
	if err != nil {
		return err
	}
	if got.Version != leaf.Version {
		return fmt.Errorf("%w: control byte 0x%02x does not encode leaf version 0x%02x",
			ErrInvalidControlBlock, controlBlock[0], leaf.Version)
	}
	return nil
}

// Address is a BIP-360 P2MR address: Bech32m, witness version 2
// (`bc1z...` mainnet, `tb1z...` testnet and signet, `bcrt1z...` regtest).
type Address struct {
	Network Network
	Version byte
	Program [P2MRProgramSize]byte
}

// NewP2MRAddress creates the P2MR address of a script tree Merkle root.
func NewP2MRAddress(net Network, program [P2MRProgramSize]byte) (*Address, error) {
	if _, err := net.HRP(); err != nil {
		return nil, err
	}
	return &Address{
		Network: net,
		Version: P2MRWitnessVersion,
		Program: program,
	}, nil
}

// AddressFromPubKey derives the P2MR address whose tree is the single PQ
// signature leaf of pubKey.
func AddressFromPubKey(net Network, scheme Scheme, pubKey []byte) (*Address, error) {
	leaf, err := NewLeaf(scheme, pubKey)
	if err != nil {
		return nil, err
	}
	h, err := leaf.Hash()
	if err != nil {
		return nil, err
	}
	return NewP2MRAddress(net, h)
}

// AddressFromTree derives the P2MR address committing to tree.
func AddressFromTree(net Network, tree *MerkleTree) (*Address, error) {
	if tree == nil {
		return nil, fmt.Errorf("%w: nil Merkle tree", ErrInvalidLeaf)
	}
	return NewP2MRAddress(net, tree.Root())
}

// Encode serializes the address as BIP-350 Bech32m with witness version 2.
func (a *Address) Encode() (string, error) {
	if a == nil {
		return "", fmt.Errorf("%w: nil address", ErrInvalidBech32Encoding)
	}
	if a.Version != P2MRWitnessVersion {
		return "", fmt.Errorf("%w: got v%d", ErrInvalidWitnessVersion, a.Version)
	}
	hrp, err := a.Network.HRP()
	if err != nil {
		return "", err
	}
	return encodeSegwit(hrp, a.Version, a.Program[:])
}

func encodeSegwit(hrp string, version byte, program []byte) (string, error) {
	conv, err := bech32.ConvertBits(program, 8, 5, true)
	if err != nil {
		return "", fmt.Errorf("%w: convert 8->5 bits: %v", ErrInvalidBech32Encoding, err)
	}
	data := make([]byte, 0, 1+len(conv))
	data = append(data, version)
	data = append(data, conv...)
	var encoded string
	if version == 0 {
		encoded, err = bech32.Encode(hrp, data)
	} else {
		encoded, err = bech32.EncodeM(hrp, data)
	}
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidBech32Encoding, err)
	}
	return encoded, nil
}

// ScriptPubKey returns the 34-byte P2MR locking script
//
//	OP_2 OP_PUSHBYTES_32 <root>
func (a *Address) ScriptPubKey() []byte {
	return BuildP2MRScriptPubKey(a.Program)
}

// BuildP2MRScriptPubKey encodes a Merkle root as a P2MR scriptPubKey.
func BuildP2MRScriptPubKey(program [P2MRProgramSize]byte) []byte {
	script := make([]byte, P2MRScriptPubKeySize)
	script[0] = P2MROpVersion
	script[1] = P2MRProgramSize
	copy(script[2:], program[:])
	return script
}

// DecodeAddress parses a P2MR address and nothing else. Legacy Base58,
// SegWit v0 and Taproot addresses are rejected with typed errors; use
// DecodeDestination to accept every output type a release may pay.
func DecodeAddress(addr string) (*Address, error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty address", ErrInvalidBech32Encoding)
	}
	if !strings.Contains(trimmed, "1") || isBase58Address(trimmed) {
		return nil, fmt.Errorf("%w: legacy Base58 address %q", ErrClassicalScriptRejected, trimmed)
	}
	hrp, version, program, err := decodeSegwit(trimmed)
	if err != nil {
		return nil, err
	}
	net, err := NetworkFromHRP(hrp)
	if err != nil {
		return nil, err
	}
	switch version {
	case 0:
		return nil, fmt.Errorf("%w: SegWit v0 (P2WPKH/P2WSH) address rejected", ErrClassicalScriptRejected)
	case 1:
		return nil, fmt.Errorf("%w: Taproot v1 (P2TR) has classical secp256k1 key-path spend", ErrClassicalKeyPathForbidden)
	case P2MRWitnessVersion:
	default:
		return nil, fmt.Errorf("%w: witness version %d", ErrInvalidWitnessVersion, version)
	}
	// BIP-360 applies only to 32-byte version 2 programs; any other length is
	// not P2MR.
	if len(program) != P2MRProgramSize {
		return nil, fmt.Errorf("%w: got %d bytes", ErrInvalidProgramLength, len(program))
	}
	var prog [P2MRProgramSize]byte
	copy(prog[:], program)
	return &Address{Network: net, Version: version, Program: prog}, nil
}

// isBase58Address reports whether s can only be a Base58Check address: it has
// no Bech32 separator after a known HRP.
func isBase58Address(s string) bool {
	low := strings.ToLower(s)
	for _, hrp := range []string{"bcrt1", "bc1", "tb1"} {
		if strings.HasPrefix(low, hrp) {
			return false
		}
	}
	return true
}

// decodeSegwit decodes a BIP-173 / BIP-350 SegWit address into its HRP,
// witness version and program. It enforces the checksum each version
// requires (Bech32 for v0, Bech32m for v1+) and the BIP-141 program bounds.
func decodeSegwit(addr string) (hrp string, version byte, program []byte, err error) {
	hrp, data, enc, err := bech32.DecodeGeneric(addr)
	if err != nil {
		return "", 0, nil, fmt.Errorf("%w: %v", ErrInvalidBech32Encoding, err)
	}
	if len(data) < 1 {
		return "", 0, nil, fmt.Errorf("%w: missing witness version", ErrInvalidBech32Encoding)
	}
	version = data[0]
	if version > 16 {
		return "", 0, nil, fmt.Errorf("%w: witness version %d", ErrInvalidWitnessVersion, version)
	}
	if version == 0 && enc != bech32.Version0 {
		return "", 0, nil, fmt.Errorf("%w: witness v0 must use the Bech32 checksum", ErrInvalidBech32Encoding)
	}
	if version != 0 && enc != bech32.VersionM {
		return "", 0, nil, fmt.Errorf("%w: witness v%d must use the Bech32m checksum", ErrInvalidBech32Encoding, version)
	}
	program, err = bech32.ConvertBits(data[1:], 5, 8, false)
	if err != nil {
		return "", 0, nil, fmt.Errorf("%w: convert 5->8 bits: %v", ErrInvalidBech32Encoding, err)
	}
	if len(program) < 2 || len(program) > 40 {
		return "", 0, nil, fmt.Errorf("%w: got %d bytes", ErrInvalidProgramLength, len(program))
	}
	return strings.ToLower(hrp), version, program, nil
}

// DecodeAddressForNetwork decodes a P2MR address and asserts its network.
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

// ParseP2MRScriptPubKey extracts the Merkle root from a P2MR scriptPubKey
// (`OP_2 OP_PUSHBYTES_32 <32B>`). Classical scripts are identified and
// rejected with typed errors.
func ParseP2MRScriptPubKey(pkScript []byte) ([P2MRProgramSize]byte, error) {
	var zero [P2MRProgramSize]byte
	switch ClassifyScript(pkScript) {
	case KindP2MR:
		var prog [P2MRProgramSize]byte
		copy(prog[:], pkScript[2:])
		return prog, nil
	case KindP2TR:
		return zero, fmt.Errorf("%w: P2TR scriptPubKey (OP_1) exposes classical secp256k1 key-path", ErrClassicalKeyPathForbidden)
	case KindP2PK, KindP2PKH, KindP2SH, KindP2WPKH, KindP2WSH:
		return zero, fmt.Errorf("%w: classical scriptPubKey (len=%d)", ErrClassicalScriptRejected, len(pkScript))
	default:
		if len(pkScript) == 0 {
			return zero, fmt.Errorf("%w: empty scriptPubKey", ErrClassicalScriptRejected)
		}
		return zero, fmt.Errorf("%w: expected OP_2 OP_PUSHBYTES_32 <32B>, got len=%d op0=0x%02x",
			ErrInvalidWitnessVersion, len(pkScript), pkScript[0])
	}
}

// IsClassicalScript reports whether pkScript is a standard output secured by
// a classical signature: P2PK, P2PKH, P2SH, P2WPKH, P2WSH or P2TR.
func IsClassicalScript(pkScript []byte) bool {
	switch ClassifyScript(pkScript) {
	case KindP2PK, KindP2PKH, KindP2SH, KindP2WPKH, KindP2WSH, KindP2TR:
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
