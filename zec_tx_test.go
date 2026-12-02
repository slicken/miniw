package main

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
)

func TestZcashAmountUsesSharedParser(t *testing.T) {
	got, err := zcashAmountZatoshis("228.22685712")
	if err != nil || got != 22822685712 {
		t.Fatalf("amount = %d, %v", got, err)
	}
	got, err = zcashAmountZatoshis("0.00000000")
	if err != nil || got != 0 {
		t.Fatalf("zero balance = %d, %v", got, err)
	}
	if _, err := parseAmountToInt64("0.01", 8); err != nil {
		t.Fatal(err)
	}
	_, err = SendZcash("L1invalid", "t1", "t1", "0.000000001", "")
	if err == nil || !strings.Contains(err.Error(), "decimal") {
		t.Fatalf("send amount error = %v", err)
	}
}

func TestZcashTransparentAddressScript(t *testing.T) {
	script, paid, err := zcashPaymentScript("t1KfwsnwJeNRVjQGBDZhwKskpQbih2qx5Ua")
	if err != nil {
		t.Fatal(err)
	}
	if paid != "t1KfwsnwJeNRVjQGBDZhwKskpQbih2qx5Ua" {
		t.Fatal(paid)
	}
	want, _ := hex.DecodeString("76a91413bbd8bc8df03a5a9cda88103f583aa8bc043e2488ac")
	if !bytes.Equal(script, want) {
		t.Fatalf("script %x", script)
	}
}

func TestZcashUnifiedTransparentRoundTrip(t *testing.T) {
	p2pkh := bytes.Repeat([]byte{0x11}, 20)
	sapling := bytes.Repeat([]byte{0x22}, 43)
	orchard := bytes.Repeat([]byte{0x33}, 43)
	encoded, err := encodeUnifiedAddress(p2pkh, sapling, orchard)
	if err != nil {
		t.Fatal(err)
	}
	recv, err := zcashDecodeUnified(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(recv.p2pkh, p2pkh) || !bytes.Equal(recv.sapling, sapling) || !bytes.Equal(recv.orchard, orchard) {
		t.Fatal("unified receivers changed")
	}

	const ua = "u1vu0zkreyef83369fn3dr94zkg2djqlcgtghxf2jmdcdmxp2z4l70dlh6yfdf5v33cteezva2c528syqtmu7uxgzss6fumh3tzjumnqh45z3yewkqplrfdz4f68aahg8x35yknyf7vjh4wy5sn4cc8edkxlef2p4q8ez6e0xuzrmr4rzff54m5t5whyzdgfg2cujtjdjlx2zqu46h7ty"
	recv, err = zcashDecodeUnified(ua)
	if err != nil {
		t.Fatal(err)
	}
	again, err := encodeUnifiedAddress(recv.p2pkh, recv.sapling, recv.orchard)
	if err != nil {
		t.Fatal(err)
	}
	if again != ua {
		t.Fatalf("unified re-encode mismatch")
	}
	if _, paid, err := zcashPaymentScript(ua); err != nil || !strings.HasPrefix(paid, "t1") {
		t.Fatalf("transparent receiver %s %v", paid, err)
	}
}

func TestZcashV6TransparentTransaction(t *testing.T) {
	const rawHex = "0600008098b684d85b16a53700000000c6ab350001a0b2a9a1a398b954a7c02731235f5985425eec9552a9889943530c46d659890b290000006a47304402201d17bd9f2ffc9b1bd266d6b63a8f0b7f519f514c42c33f8481d1b2dd17835f21022003e04cdb055ce8992467cd5875e0f8088260f75998a8a60a391546f57925929b0121023e4287ee37bc75d13ff3ef485a2d8fdf47b90a82f29f6c1ee6e353035ad327b1ffffffff02c2f60200000000001976a914a032a5217cb332add6295dc5ed319b0b62c3b04f88ac3e6e5350050000001976a91413bbd8bc8df03a5a9cda88103f583aa8bc043e2488ac00000000"
	want, err := hex.DecodeString(rawHex)
	if err != nil {
		t.Fatal(err)
	}
	prev, err := zcashHashFromDisplay("0b8959d6460c53439988a95295ec5e4285595f233127c0a754b998a3a1a9b2a0")
	if err != nil {
		t.Fatal(err)
	}
	scriptSig, _ := hex.DecodeString("47304402201d17bd9f2ffc9b1bd266d6b63a8f0b7f519f514c42c33f8481d1b2dd17835f21022003e04cdb055ce8992467cd5875e0f8088260f75998a8a60a391546f57925929b0121023e4287ee37bc75d13ff3ef485a2d8fdf47b90a82f29f6c1ee6e353035ad327b1")
	payee, _ := hex.DecodeString("76a914a032a5217cb332add6295dc5ed319b0b62c3b04f88ac")
	change, _ := hex.DecodeString("76a91413bbd8bc8df03a5a9cda88103f583aa8bc043e2488ac")
	tx := zcashTx{
		branchID: 0x37a5165b,
		expiry:   3517382,
		ins: []zcashTxIn{{
			prev:      prev,
			index:     41,
			script:    scriptSig,
			sequence:  0xffffffff,
			value:     22822685712,
			scriptKey: change,
		}},
		outs: []zcashTxOut{
			{value: 194242, script: payee},
			{value: 22822481470, script: change},
		},
	}
	if got := tx.bytes(); !bytes.Equal(got, want) {
		t.Fatalf("serialization mismatch\n got %x\nwant %x", got, want)
	}
	const txid = "343ea1c810d9f12fb585a219b6b9d67416208900e4eb7433e8e5393ae1a764ea"
	if tx.txid() != txid {
		t.Fatalf("txid = %s", tx.txid())
	}
	if scriptSig[0] != 0x47 || scriptSig[72] != 0x21 {
		t.Fatalf("unexpected scriptSig shape %x", scriptSig[:2])
	}
	der := scriptSig[1:72]
	if der[len(der)-1] != zcashSigHashAll {
		t.Fatal("sighash byte")
	}
	sig, err := ecdsa.ParseDERSignature(der[:len(der)-1])
	if err != nil {
		t.Fatal(err)
	}
	pub, err := btcec.ParsePubKey(scriptSig[73:])
	if err != nil {
		t.Fatal(err)
	}
	if !sig.Verify(tx.signatureHash(0), pub) {
		t.Fatal("transparent signature hash does not verify")
	}
}

func TestZcashConventionalFee(t *testing.T) {
	chain := zcashChain{marginal: 1000, grace: 2, height: 100, branchID: 1}
	fee, change, ok := zcashFeeAndChange(10_000, 5_000, 1, chain)
	if !ok || fee != 2_000 || change != 3_000 {
		t.Fatalf("fee=%d change=%d ok=%v", fee, change, ok)
	}
	fee, change, ok = zcashFeeAndChange(7_000, 5_000, 1, chain)
	if !ok || change != 0 || fee != 2_000 {
		t.Fatalf("exact fee=%d change=%d ok=%v", fee, change, ok)
	}
	if _, _, ok = zcashFeeAndChange(6_000, 5_000, 1, chain); ok {
		t.Fatal("fee should not fit")
	}
}

func TestZcashLightwalletdInfo(t *testing.T) {
	height, branch, err := zcashLightdInfo(zcashLightwalletd[0])
	if err != nil {
		t.Fatal(err)
	}
	if height < 3_000_000 || branch == 0 {
		t.Fatalf("height %d branch %x", height, branch)
	}
}
