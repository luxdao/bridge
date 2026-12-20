// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package pqbtc

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
)

// Kind is a Bitcoin output type.
type Kind uint8

const (
	KindNonStandard Kind = iota
	KindP2PK
	KindP2PKH
	KindP2SH
	KindP2WPKH
	KindP2WSH
	KindP2TR
	KindP2MR
	// KindWitness is a BIP-141 witness program this package has no rule for:
	// a future soft fork's output type, or pay-to-anchor.
	KindWitness
)

func (k Kind) String() string {
	switch k {
	case KindP2PK:
		return "p2pk"
	case KindP2PKH:
		return "p2pkh"
	case KindP2SH:
		return "p2sh"
	case KindP2WPKH:
		return "p2wpkh"
	case KindP2WSH:
		return "p2wsh"
	case KindP2TR:
		return "p2tr"
	case KindP2MR:
		return "p2mr"
	case KindWitness:
		return "witness"
	default:
		return "nonstandard"
	}
}

// KeyAtRest reports whether an unspent output of this kind already publishes
// the public key that spends it. Such an output is open to a BIP-360 "long
// exposure" attack for as long as it sits on chain. Hashed kinds reveal the
// key only when spent.
func (k Kind) KeyAtRest() bool {
	return k == KindP2PK || k == KindP2TR
}

// Legacy reports whether the kind is one BIP-361 sunsets: an output secured
// only by ECDSA or Schnorr under pre-P2MR rules.
func (k Kind) Legacy() bool {
	switch k {
	case KindP2PK, KindP2PKH, KindP2SH, KindP2WPKH, KindP2WSH, KindP2TR:
		return true
	}
	return false
}

// WitnessProgram returns the version and program of a BIP-141 witness
// program scriptPubKey: a version opcode (OP_0, OP_1..OP_16) followed by one
// direct push of 2 to 40 bytes.
func WitnessProgram(pkScript []byte) (version byte, program []byte, ok bool) {
	if len(pkScript) < 4 || len(pkScript) > 42 {
		return 0, nil, false
	}
	switch op := pkScript[0]; {
	case op == txscript.OP_0:
		version = 0
	case op >= txscript.OP_1 && op <= txscript.OP_16:
		version = op - txscript.OP_1 + 1
	default:
		return 0, nil, false
	}
	if int(pkScript[1]) != len(pkScript)-2 {
		return 0, nil, false
	}
	return version, pkScript[2:], true
}

// ClassifyScript identifies the output type of pkScript.
func ClassifyScript(pkScript []byte) Kind {
	if version, program, ok := WitnessProgram(pkScript); ok {
		switch {
		case version == 0 && len(program) == 20:
			return KindP2WPKH
		case version == 0 && len(program) == 32:
			return KindP2WSH
		case version == 0:
			return KindNonStandard // BIP-141: any other v0 length fails
		case version == 1 && len(program) == 32:
			return KindP2TR
		case version == P2MRWitnessVersion && len(program) == P2MRProgramSize:
			return KindP2MR
		}
		return KindWitness
	}
	n := len(pkScript)
	switch {
	case n == 25 && pkScript[0] == txscript.OP_DUP && pkScript[1] == txscript.OP_HASH160 &&
		pkScript[2] == 0x14 && pkScript[23] == txscript.OP_EQUALVERIFY && pkScript[24] == txscript.OP_CHECKSIG:
		return KindP2PKH
	case n == 23 && pkScript[0] == txscript.OP_HASH160 && pkScript[1] == 0x14 && pkScript[22] == txscript.OP_EQUAL:
		return KindP2SH
	case n == 35 && pkScript[0] == 0x21 && pkScript[34] == txscript.OP_CHECKSIG &&
		(pkScript[1] == 0x02 || pkScript[1] == 0x03):
		return KindP2PK
	case n == 67 && pkScript[0] == 0x41 && pkScript[66] == txscript.OP_CHECKSIG && pkScript[1] == 0x04:
		return KindP2PK
	}
	return KindNonStandard
}

// Phase is a stage of the BIP-361 legacy signature sunset.
type Phase uint8

const (
	// PhaseNone: no sunset rule is active.
	PhaseNone Phase = iota
	// PhaseA: a transaction may no longer create a legacy output.
	PhaseA
	// PhaseB: a legacy output may no longer be spent with ECDSA or Schnorr.
	PhaseB
)

// Program names a witness program form by version and length.
type Program struct {
	Version byte
	Size    int
}

// Rules records what the consensus of one chain enforces beyond SegWit v0 and
// Taproot. Bitcoin validates a witness program it has no rule for as
// anyone-can-spend, so the bridge never pays or holds an output type that
// Rules does not mark enforced. The zero value enforces nothing new: it is
// Bitcoin mainnet today.
type Rules struct {
	// P2MR: BIP-360 is active. Version 2, 32-byte programs are validated as
	// script trees.
	P2MR bool
	// PQLeaf: leaves of PQLeafVersion are signature-checked. No Bitcoin BIP
	// defines them; this holds only on chains that adopt this package's
	// leaf, such as Lux PQ-BTC networks.
	PQLeaf bool
	// Sunset is the active BIP-361 phase.
	Sunset Phase
	// Programs lists further witness program forms consensus enforces: an
	// output type from a soft fork newer than this package. Listing one
	// lets a release pay it; custody of it still needs code here.
	Programs []Program
}

// ParseRules reads a `+`-separated feature list:
//
//	p2mr       BIP-360 P2MR is active
//	pqleaf     PQ signature leaves are enforced (requires p2mr)
//	sunset-a   BIP-361 Phase A is active
//	sunset-b   BIP-361 Phase B is active
//	vN/LEN     witness version N programs of LEN bytes are enforced
//
// The empty string is the zero Rules.
func ParseRules(s string) (Rules, error) {
	var r Rules
	for _, f := range strings.Split(s, "+") {
		f = strings.ToLower(strings.TrimSpace(f))
		switch {
		case f == "":
		case f == "p2mr":
			r.P2MR = true
		case f == "pqleaf":
			r.PQLeaf = true
		case f == "sunset-a":
			r.Sunset = max(r.Sunset, PhaseA)
		case f == "sunset-b":
			r.Sunset = max(r.Sunset, PhaseB)
		case strings.HasPrefix(f, "v"):
			ver, size, ok := strings.Cut(f[1:], "/")
			v, errV := strconv.Atoi(ver)
			n, errN := strconv.Atoi(size)
			if !ok || errV != nil || errN != nil || v < 2 || v > 16 || n < 2 || n > 40 {
				return Rules{}, fmt.Errorf("pqbtc: rule %q: want vN/LEN with N in 2..16 and LEN in 2..40", f)
			}
			if v == int(P2MRWitnessVersion) && n == P2MRProgramSize {
				return Rules{}, fmt.Errorf("pqbtc: rule %q is P2MR: use p2mr", f)
			}
			r.Programs = append(r.Programs, Program{Version: byte(v), Size: n})
		default:
			return Rules{}, fmt.Errorf("pqbtc: unknown rule %q", f)
		}
	}
	if r.PQLeaf && !r.P2MR {
		return Rules{}, fmt.Errorf("pqbtc: pqleaf requires p2mr")
	}
	return r, nil
}

func (r Rules) enforces(pkScript []byte) bool {
	version, program, ok := WitnessProgram(pkScript)
	if !ok {
		return false
	}
	for _, p := range r.Programs {
		if p.Version == version && p.Size == len(program) {
			return true
		}
	}
	return false
}

// CheckDestination reports whether a release may pay pkScript. It refuses
// what would lose the recipient's funds: an output consensus does not
// enforce, a legacy output after Phase A, and bare public keys.
func (r Rules) CheckDestination(pkScript []byte) error {
	switch k := ClassifyScript(pkScript); k {
	case KindP2PKH, KindP2SH, KindP2WPKH, KindP2WSH, KindP2TR:
		if r.Sunset >= PhaseA {
			return fmt.Errorf("%w: BIP-361 Phase A forbids new %s outputs", ErrStrictPQPolicyViolation, k)
		}
		return nil
	case KindP2MR:
		if !r.P2MR {
			return fmt.Errorf("%w: BIP-360 P2MR is not active, a witness v2 output is anyone-can-spend", ErrNotEnforced)
		}
		return nil
	case KindWitness:
		if !r.enforces(pkScript) {
			version, program, _ := WitnessProgram(pkScript)
			return fmt.Errorf("%w: witness v%d %d-byte program is anyone-can-spend", ErrNotEnforced, version, len(program))
		}
		return nil
	case KindP2PK:
		return fmt.Errorf("%w: bare public key output", ErrClassicalScriptRejected)
	default:
		return fmt.Errorf("%w: nonstandard scriptPubKey", ErrInvalidAddress)
	}
}

// CheckCustody reports whether the bridge may receive and hold funds at
// pkScript: deposit addresses, release wallets and change. Custody requires
// an enforced output whose key stays hidden until spent, so Taproot and bare
// keys are refused; P2WPKH and P2WSH serve until P2MR is active.
func (r Rules) CheckCustody(pkScript []byte) error {
	switch k := ClassifyScript(pkScript); k {
	case KindP2WPKH, KindP2WSH:
		if r.Sunset >= PhaseA {
			return fmt.Errorf("%w: BIP-361 Phase A forbids new %s outputs", ErrStrictPQPolicyViolation, k)
		}
		return nil
	case KindP2MR:
		if !r.P2MR {
			return fmt.Errorf("%w: BIP-360 P2MR is not active, a witness v2 output is anyone-can-spend", ErrNotEnforced)
		}
		return nil
	case KindP2TR, KindP2PK:
		return fmt.Errorf("%w: %s publishes its key while unspent", ErrClassicalKeyPathForbidden, k)
	default:
		return fmt.Errorf("%w: %s is not a custody output type", ErrStrictPQPolicyViolation, k)
	}
}

// CheckSpend reports whether an existing custody output at pkScript can still
// be spent. Legacy outputs stop being spendable at Phase B, so funds must
// leave them before it activates.
func (r Rules) CheckSpend(pkScript []byte) error {
	switch k := ClassifyScript(pkScript); k {
	case KindP2WPKH, KindP2WSH:
		if r.Sunset >= PhaseB {
			return fmt.Errorf("%w: BIP-361 Phase B forbids spending %s with ECDSA", ErrStrictPQPolicyViolation, k)
		}
		return nil
	case KindP2MR:
		if !r.P2MR {
			return fmt.Errorf("%w: BIP-360 P2MR is not active", ErrNotEnforced)
		}
		return nil
	default:
		return fmt.Errorf("%w: %s is not a custody output type", ErrStrictPQPolicyViolation, k)
	}
}

// CheckTree reports whether every leaf of a custody script tree is a spend
// condition consensus enforces. A single leaf that consensus executes as
// success makes the whole output anyone-can-spend, so the tree is refused
// unless each leaf is a `<key> OP_CHECKSIG` tapscript or, where PQLeaf holds,
// a PQ signature leaf.
func (r Rules) CheckTree(tree *MerkleTree) error {
	if tree == nil {
		return fmt.Errorf("%w: nil script tree", ErrInvalidLeaf)
	}
	if !r.P2MR {
		return fmt.Errorf("%w: BIP-360 P2MR is not active", ErrNotEnforced)
	}
	for i, leaf := range tree.leaves {
		if _, ok := leaf.ChecksigKey(); ok {
			continue
		}
		if leaf.Version != PQLeafVersion {
			return fmt.Errorf("%w: leaf %d (version 0x%02x) is not a signature leaf", ErrInvalidLeaf, i, leaf.Version)
		}
		if err := leaf.Validate(); err != nil {
			return fmt.Errorf("leaf %d: %w", i, err)
		}
		if !r.PQLeaf {
			return fmt.Errorf("%w: leaf %d is a PQ signature leaf, which this chain executes as success", ErrNotEnforced, i)
		}
	}
	return nil
}

func (n Network) params() (*chaincfg.Params, error) {
	switch n {
	case NetworkMainnet:
		return &chaincfg.MainNetParams, nil
	case NetworkTestnet:
		return &chaincfg.TestNet3Params, nil
	case NetworkRegtest:
		return &chaincfg.RegressionNetParams, nil
	}
	return nil, fmt.Errorf("%w: %q", ErrUnsupportedNetwork, n)
}

// DecodeDestination parses any Bitcoin address for net into its
// scriptPubKey: Base58Check P2PKH and P2SH, and every SegWit witness version
// 0 through 16. It decides nothing about whether paying the script is safe;
// Rules.CheckDestination does.
func DecodeDestination(addr string, net Network) ([]byte, error) {
	addr = strings.TrimSpace(addr)
	params, err := net.params()
	if err != nil {
		return nil, err
	}
	hrp, _ := net.HRP()
	if !strings.HasPrefix(strings.ToLower(addr), hrp+"1") {
		a, err := btcutil.DecodeAddress(addr, params)
		if err != nil {
			return nil, fmt.Errorf("%w: %q: %v", ErrInvalidAddress, addr, err)
		}
		if !a.IsForNet(params) {
			return nil, fmt.Errorf("%w: %q is not a %s address", ErrNetworkMismatch, addr, net)
		}
		switch a.(type) {
		case *btcutil.AddressPubKeyHash, *btcutil.AddressScriptHash:
			return txscript.PayToAddrScript(a)
		}
		return nil, fmt.Errorf("%w: %q", ErrInvalidAddress, addr)
	}
	gotHRP, version, program, err := decodeSegwit(addr)
	if err != nil {
		return nil, err
	}
	if gotHRP != hrp {
		return nil, fmt.Errorf("%w: %q is not a %s address", ErrNetworkMismatch, addr, net)
	}
	if version == 0 && len(program) != 20 && len(program) != 32 {
		return nil, fmt.Errorf("%w: witness v0 program of %d bytes", ErrInvalidProgramLength, len(program))
	}
	script := make([]byte, 0, 2+len(program))
	if version == 0 {
		script = append(script, txscript.OP_0)
	} else {
		script = append(script, txscript.OP_1+version-1)
	}
	script = append(script, byte(len(program)))
	return append(script, program...), nil
}
