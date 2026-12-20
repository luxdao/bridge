package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"lux.network/bridge/internal/txassembler"
)

// signing_driver_btc.go: BTC-specific signOne path.
//
// Why this is separate: BTC's signing ceremony requires one MPC sign
// call PER input — N sighashes, N (r, s) pairs, N witness stacks —
// while EVM uses a single sighash for the whole tx. Threading the
// BTC loop through the EVM path would tangle two unrelated concerns;
// keeping them as sibling functions in a sibling file keeps each
// readable.
//
// Concurrency: methods here run inside the per-swap goroutine the
// driver's tick spawns; the per-tick lock comes from the upstream
// store.Patch call (status claim).

// isBTCNetwork reports whether the given network internal name refers
// to a Bitcoin network. The signing driver dispatches BTC swaps to
// signOneBTC instead of the EVM signOne path.
func isBTCNetwork(network string) bool {
	up := strings.ToUpper(network)
	return strings.HasPrefix(up, "BITCOIN_")
}

// btcNetworkFromInternalName maps internal_name → BTCNetwork. Defaults
// to mainnet when the name is unrecognized (so testnet calls only get
// the testnet path when explicitly named).
func btcNetworkFromInternalName(network string) txassembler.BTCNetwork {
	if strings.EqualFold(network, "BITCOIN_TESTNET") ||
		strings.EqualFold(network, "BITCOIN_TESTNET3") ||
		strings.EqualFold(network, "BITCOIN_SIGNET") {
		return txassembler.BTCTestnet
	}
	return txassembler.BTCMainnet
}

// signOneBTC mirrors signOne for the BTC release flow.
//
// Pipeline:
//  1. Pick a BTC release wallet from the BTC pool (no fallback to
//     deposit-as-release — BTC deposit watching isn't implemented in
//     the bridge today and pool-only mode is the only safe path).
//  2. Claim the swap (status → signing).
//  3. PreSign the BTC tx: pulls UTXOs, picks a set, builds wire tx,
//     emits per-input sighashes.
//  4. Gas pre-check: query the release wallet's confirmed BTC balance;
//     short-circuit on insufficient funds (value + fee).
//  5. For each sighash, call SignForWallet on the MPC cluster. The
//     dashboard's /v1/mpc/sign accepts a 32-byte hex digest, signs it
//     with the wallet's ECDSA share, returns {r, s}.
//  6. Parse all (r, s) pairs, call Finalize → raw tx + canonical txid.
//  7. Persist DestRawTx + advance to broadcasting.
//
// Failure modes:
//   - assembler PreSign fails → roll back to bridge_transfer_pending
//     (transient: probably a mempool.space hiccup), unless the release
//     can never be built (refused destination, dust) → failed.
//   - any failure once an earlier attempt is on the network → back to the
//     confirmation watcher; such a swap is never failed (btcParkOrFail).
//   - gas pre-check fails → SwapStatusFailedInsufficientReleaseGas.
//   - any sign call fails → roll back to bridge_transfer_pending;
//     don't try to use the partial signatures.
//   - Finalize fails → roll back. Finalize verifies every signature
//     against the transaction, so a bad MPC result stops here.
func (d *SigningDriver) signOneBTC(ctx context.Context, sw *Swap) {
	if d.btcAssembler == nil {
		// No BTC assembler configured — stall silently (mirror what
		// the EVM path does when the assembler is missing).
		if d.logger != nil {
			d.logger.Debug("signing driver: BTC assembler not configured, skipping",
				"swap_id", sw.ID,
				"network", sw.DestinationNetwork,
			)
		}
		return
	}
	if d.btcPool == nil || d.btcPool.Size() == 0 {
		if d.logger != nil {
			d.logger.Warn("signing driver: BTC release pool empty — cannot sign",
				"swap_id", sw.ID,
				"network", sw.DestinationNetwork,
			)
		}
		return
	}

	// Step 1 — pick a BTC release wallet. Once an attempt is on the
	// network, a rebuild stays on its wallet and inputs.
	entry, perr := d.btcReleaseEntry(ctx, sw)
	if perr != nil || entry == nil {
		if d.logger != nil {
			d.logger.Warn("BTC release pool acquire failed",
				"swap_id", sw.ID,
				"err", perr,
			)
		}
		if perr != nil && btcSigned(sw) {
			// The earlier release cannot be replaced. Signing anything
			// else could pay twice, so the swap waits on that release.
			_, _ = d.store.Patch(ctx, sw.ID, func(s *Swap) {
				if s.Status == SwapStatusBridgeTransferPending {
					btcParkOrFail(s, SwapStatusFailed, "Bitcoin release cannot be rebuilt safely: "+perr.Error()+
						". An earlier release may still confirm: do not refund. Operator action needed.")
				}
			})
		}
		return
	}
	if len(entry.Pubkey) == 0 {
		if d.logger != nil {
			d.logger.Warn("BTC release wallet has no pubkey — cannot sign",
				"swap_id", sw.ID,
				"wallet_id", entry.WalletID,
			)
		}
		return
	}

	d.attempts.Add(1)

	// Step 2 — claim the swap.
	claimed, err := d.store.Patch(ctx, sw.ID, func(s *Swap) {
		if s.Status != SwapStatusBridgeTransferPending {
			return
		}
		s.Status = SwapStatusSigning
		s.ReleaseWalletID = entry.WalletID
		s.ReleaseAddress = entry.Address
	})
	if err != nil || claimed == nil || claimed.Status != SwapStatusSigning {
		return
	}

	// Step 3 — PreSign. Convert the quoted BTC amount to sats: 1 BTC ==
	// 1e8 sat. The conversion goes through the decimal form of the amount,
	// because float multiplication truncates (0.29 * 1e8 is 28999999).
	valueSat, ok := btcSats(releaseAmount(sw))
	if !ok {
		d.failures.Add(1)
		if d.logger != nil {
			d.logger.Warn("BTC swap amount converts to ≤ 0 sat",
				"swap_id", sw.ID,
				"amount", sw.Amount,
			)
		}
		_, _ = d.store.Patch(ctx, sw.ID, func(s *Swap) {
			if s.Status == SwapStatusSigning {
				s.Status = SwapStatusBridgeTransferPending
			}
			s.LastError = "BTC swap amount converts to 0 sat — increase amount"
		})
		return
	}

	reserved, rerr := d.btcReservedInputs(ctx, sw.ID)
	if rerr != nil {
		d.failures.Add(1)
		if d.logger != nil {
			d.logger.Warn("BTC reserved-input lookup failed", "swap_id", sw.ID, "err", rerr)
		}
		_, _ = d.store.Patch(ctx, sw.ID, func(s *Swap) {
			if s.Status == SwapStatusSigning {
				s.Status = SwapStatusBridgeTransferPending
			}
		})
		return
	}

	spec := txassembler.BTCSpec{
		Network:     btcNetworkFromInternalName(sw.DestinationNetwork),
		FromAddress: entry.Address,
		FromPubKey:  entry.Pubkey,
		ToAddress:   sw.DestinationAddress,
		ValueSat:    valueSat,
		Inputs:      btcPinnedInputs(sw),
		Reserved:    reserved,
		// On a rebuild (a recorded LastFeeRate from a prior attempt),
		// floor the new tx strictly above the stuck one so it's a valid
		// BIP-125 replacement. Zero on the first attempt → PreSign uses
		// the live estimate.
		MinFeeRateSatPerVB: bumpBTCFeeRate(sw.LastFeeRate),
	}
	sighashes, unsigned, aerr := d.btcAssembler.PreSign(ctx, spec)
	if aerr != nil {
		d.failures.Add(1)
		if d.logger != nil {
			d.logger.Warn("BTC PreSign failed",
				"swap_id", sw.ID,
				"err", aerr,
			)
		}
		isInsufficient := errors.Is(aerr, txassembler.ErrBTCInsufficientFunds)
		isInvalid := errors.Is(aerr, txassembler.ErrBTCInvalidRelease)
		_, _ = d.store.Patch(ctx, sw.ID, func(s *Swap) {
			if s.Status != SwapStatusSigning {
				return
			}
			switch {
			case isInsufficient:
				btcParkOrFail(s, SwapStatusFailedInsufficientReleaseGas, fmt.Sprintf(
					"BTC release wallet %s has insufficient funds for %d sat (value) + fee. Fund and trigger a retry.",
					entry.Address, valueSat,
				))
			case isInvalid:
				// Retrying cannot fix an unpayable destination or amount.
				btcParkOrFail(s, SwapStatusFailed, "Bitcoin release cannot be built: "+aerr.Error())
			default:
				s.Status = SwapStatusBridgeTransferPending
				s.LastError = "BTC mempool/UTXO source unreachable while building tx — retrying"
			}
		})
		if isInsufficient {
			d.shortCircuited.Add(1)
		}
		return
	}

	// Step 4 — gas pre-check (BTC-specific). The assembler's PreSign
	// already short-circuits insufficient funds (we mapped that above
	// to SwapStatusFailedInsufficientReleaseGas), but we also want a
	// secondary balance check against the live confirmed balance —
	// catches the case where mempool.space's UTXO endpoint and its
	// /address endpoint disagree under network partition.
	if d.btcBalanceProbe != nil {
		probeCtx, cancel := context.WithTimeout(ctx, d.perBalanceTimeout)
		balance, berr := d.btcBalanceProbe.BalanceSat(probeCtx, spec.Network, entry.Address)
		cancel()
		if berr == nil {
			required := valueSat + unsigned.FeeSat
			if balance < required {
				d.shortCircuited.Add(1)
				reason := fmt.Sprintf(
					"BTC release wallet %s confirmed balance %d sat < required %d sat (value=%d + fee=%d). Fund wallet and trigger retry.",
					entry.Address, balance, required, valueSat, unsigned.FeeSat,
				)
				_, _ = d.store.Patch(ctx, sw.ID, func(s *Swap) {
					if s.Status == SwapStatusSigning {
						btcParkOrFail(s, SwapStatusFailedInsufficientReleaseGas, reason)
					}
				})
				if d.logger != nil {
					d.logger.Warn("BTC gas pre-check failed",
						"swap_id", sw.ID,
						"wallet_id", entry.WalletID,
						"address", entry.Address,
						"reason", reason,
					)
				}
				return
			}
		} else if d.logger != nil {
			// Probe failure is best-effort; log and continue.
			d.logger.Debug("BTC balance probe failed (non-fatal)",
				"swap_id", sw.ID,
				"address", entry.Address,
				"err", berr,
			)
		}
	}

	// Step 5 — sign each input.
	sigs := make([]txassembler.BTCECDSASig, len(sighashes))
	for i, digest := range sighashes {
		if _, ok := d.checkFence(ctx); !ok {
			return
		}
		sigCtx, cancel := context.WithTimeout(ctx, d.perSignTimeout)
		msgHex := "0x" + hex.EncodeToString(digest)
		res, signErr := d.signer.SignForWallet(sigCtx, entry.WalletID, msgHex)
		cancel()
		if signErr != nil {
			d.failures.Add(1)
			if d.logger != nil {
				d.logger.Warn("BTC signing ceremony failed",
					"swap_id", sw.ID,
					"wallet_id", entry.WalletID,
					"input_idx", i,
					"err", signErr,
				)
			}
			_, _ = d.store.Patch(ctx, sw.ID, func(s *Swap) {
				if s.Status == SwapStatusSigning {
					s.Status = SwapStatusBridgeTransferPending
				}
				s.LastError = "BTC MPC signing failed — retrying"
			})
			return
		}
		// Parse the dashboard's signature. The dashboard typically
		// returns r+s as separate hex fields; SignResult assembles
		// them into a 65-byte hex blob via parseDashboardSignResponse.
		// We split it back into (r, s) here.
		sig, parseErr := parseBTCSig(res.Signature)
		if parseErr != nil {
			d.failures.Add(1)
			if d.logger != nil {
				d.logger.Warn("BTC parse MPC signature failed",
					"swap_id", sw.ID,
					"input_idx", i,
					"err", parseErr,
				)
			}
			_, _ = d.store.Patch(ctx, sw.ID, func(s *Swap) {
				if s.Status == SwapStatusSigning {
					s.Status = SwapStatusBridgeTransferPending
				}
			})
			return
		}
		sigs[i] = *sig
	}

	// Step 6 — Finalize.
	rawTx, txid, ferr := d.btcAssembler.Finalize(unsigned, sigs)
	if ferr != nil {
		d.failures.Add(1)
		if d.logger != nil {
			d.logger.Warn("BTC Finalize failed",
				"swap_id", sw.ID,
				"err", ferr,
			)
		}
		_, _ = d.store.Patch(ctx, sw.ID, func(s *Swap) {
			if s.Status == SwapStatusSigning {
				s.Status = SwapStatusBridgeTransferPending
			}
			s.LastError = "BTC release signatures failed verification — retrying"
		})
		return
	}
	rawTxHex := hex.EncodeToString(rawTx)

	// Step 7 — persist + advance.
	_, err = d.store.Patch(ctx, sw.ID, func(s *Swap) {
		if s.Status != SwapStatusSigning {
			return
		}
		s.DestRawTx = rawTxHex
		s.ReleaseInputs = btcReleaseInputs(unsigned)
		// Listed with the bytes, before anything is posted: from here on
		// this transaction may be on the network.
		s.DestTxHashes = appendTxHash(s.DestTxHashes, txid)
		s.Status = SwapStatusBroadcasting
		// Persist the feerate this attempt pays so the broadcast
		// driver's confirmation watcher (and the submit-reject handler)
		// can bump strictly above it on a later RBF rebuild.
		s.LastFeeRate = unsigned.FeeRateSatPerVB
		s.LastError = ""
		s.LastErrorAt = time.Time{}
	})
	if err != nil {
		d.failures.Add(1)
		if d.logger != nil {
			d.logger.Warn("BTC persist DestRawTx",
				"swap_id", sw.ID,
				"err", err,
			)
		}
		return
	}
	d.successes.Add(1)
	if d.logger != nil {
		d.logger.Info("BTC signature received → advanced to broadcasting",
			"swap_id", sw.ID,
			"wallet_id", entry.WalletID,
			"txid", txid,
			"inputs", len(sighashes),
			"fee_sat", unsigned.FeeSat,
		)
	}
}

// parseBTCSig converts the MPC dashboard's signature surface into
// the (r, s) shape Finalize expects.
//
// The dashboard returns r+s either as a 65-byte concatenation that
// the upstream parseDashboardSignResponse already assembled into a
// hex string of length 130 (62 r-hex + 64 s-hex + 2 v-hex, padded),
// OR as a 130-char string that ParseRSV in txassembler/assembler.go
// already canonicalizes to low-s. We re-use ParseRSV to ride the
// existing low-s canonicalization logic, then re-pack into BTCECDSASig.
func parseBTCSig(signature string) (*txassembler.BTCECDSASig, error) {
	if signature == "" {
		return nil, errors.New("empty signature")
	}
	r, s, _, err := txassembler.ParseRSV(signature)
	if err != nil {
		return nil, fmt.Errorf("parse RSV: %w", err)
	}
	return &txassembler.BTCECDSASig{R: r, S: s}, nil
}

// btcSigned reports whether a release transaction was ever signed for the
// swap. Such a transaction may be on the network even if no broadcast was
// seen to succeed. LastFeeRate and DestTxHash identify swaps signed before
// DestTxHashes existed.
func btcSigned(sw *Swap) bool {
	return len(sw.DestTxHashes) > 0 || sw.DestTxHash != "" || sw.LastFeeRate > 0
}

// btcReleaseEntry returns the pool wallet a BTC release spends from. A first
// release takes the next wallet in rotation. A rebuild must use the wallet
// and inputs of the release it replaces: anything else would not conflict
// with the earlier transaction, and both could confirm. When those are not
// known the swap cannot be re-signed.
func (d *SigningDriver) btcReleaseEntry(ctx context.Context, sw *Swap) (*ReleasePoolEntry, error) {
	if !btcSigned(sw) {
		return d.btcPool.Acquire(ctx, sw.DestinationNetwork)
	}
	if len(sw.ReleaseInputs) == 0 {
		return nil, errors.New("an earlier release was signed and its inputs are not recorded")
	}
	for _, e := range d.btcPool.Entries() {
		if e.WalletID == sw.ReleaseWalletID {
			return &e, nil
		}
	}
	return nil, fmt.Errorf("release wallet %q of the earlier release is not in the BTC pool", sw.ReleaseWalletID)
}

// btcSats converts a BTC amount to satoshis. ok is false when the amount is
// not a positive number of satoshis that fits the 21M BTC supply.
func btcSats(amount float64) (sats int64, ok bool) {
	v, err := txassembler.FloatToBaseUnits(amount, 8)
	if err != nil || !v.IsInt64() || v.Sign() <= 0 || v.Int64() > 21_000_000*100_000_000 {
		return 0, false
	}
	return v.Int64(), true
}

// btcPinnedInputs returns the inputs a rebuild of sw must spend: those of its
// latest signed release. Every release of a swap then contains the inputs of
// its first one, so no two can confirm.
func btcPinnedInputs(sw *Swap) []txassembler.BTCUTXO {
	if !btcSigned(sw) {
		return nil
	}
	return btcUTXOs(sw.ReleaseInputs)
}

func btcUTXOs(in []ReleaseInput) []txassembler.BTCUTXO {
	out := make([]txassembler.BTCUTXO, len(in))
	for i, u := range in {
		out[i] = txassembler.BTCUTXO{TxID: u.TxID, Vout: u.Vout, Value: u.ValueSat}
	}
	return out
}

// btcInFlight are the states in which a swap's signed release may still be
// broadcast or confirm, so its inputs belong to it.
var btcInFlight = []SwapStatus{
	SwapStatusBridgeTransferPending,
	SwapStatusSigning,
	SwapStatusBroadcasting,
	SwapStatusAwaitingConfirmation,
}

// btcReservedInputs returns the inputs of every in-flight BTC release other
// than swapID. The UTXO source keeps listing an output until a transaction
// spending it reaches the mempool, so without this two releases signed in
// the same window pick the same output.
func (d *SigningDriver) btcReservedInputs(ctx context.Context, swapID string) ([]txassembler.BTCUTXO, error) {
	var reserved []txassembler.BTCUTXO
	for _, status := range btcInFlight {
		swaps, err := d.store.List(ctx, SwapFilter{Status: status})
		if err != nil {
			return nil, err
		}
		for _, other := range swaps {
			if other.ID != swapID {
				reserved = append(reserved, btcUTXOs(other.ReleaseInputs)...)
			}
		}
	}
	return reserved, nil
}

func btcReleaseInputs(unsigned *txassembler.BTCUnsigned) []ReleaseInput {
	out := make([]ReleaseInput, len(unsigned.Inputs))
	for i, in := range unsigned.Inputs {
		out[i] = ReleaseInput{TxID: in.TxID, Vout: in.Vout, ValueSat: in.PrevValue}
	}
	return out
}

// btcParkOrFail ends a BTC release step that cannot proceed. If a release was
// ever signed for the swap a payment may still confirm, so the swap goes to
// the confirmation watcher instead of failing; otherwise it takes failStatus.
func btcParkOrFail(s *Swap, failStatus SwapStatus, reason string) {
	now := time.Now().UTC()
	s.LastError = reason
	s.LastErrorAt = now
	if !btcSigned(s) {
		s.Status = failStatus
		return
	}
	s.Status = SwapStatusAwaitingConfirmation
	s.BroadcastAt = now
	if n := len(s.DestTxHashes); n > 0 {
		s.DestTxHash = s.DestTxHashes[n-1]
	}
}
