package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/base58"
	"github.com/btcsuite/btcd/txscript"
	"github.com/gtank/zech32"
)

const (
	zcashP2SHPrefix0    = 0x1C
	zcashP2SHPrefix1    = 0xBD
	zcashTxHeader       = 0x80000006
	zcashTxVersionGroup = 0xD884B698
	zcashSigHashAll     = 0x01
	zcashExpiryDelta    = 40
	zcashDefaultFee     = 1000
	zcashDefaultGrace   = 2
	zcashMaxUTXOPages   = 50
	sochainZcashBase    = "https://sochain.com/api/v3"
	zcashLightdService  = "cash.z.wallet.sdk.rpc.CompactTxStreamer"
)

var (
	zcashHTTP         = &http.Client{Timeout: 20 * time.Second}
	zcashLightwalletd = []string{
		"na.zec.rocks:443",
		"eu.zec.rocks:443",
		"us.zec.stardust.rest:443",
		"eu.zec.stardust.rest:443",
	}
)

type ZcashUTXO struct {
	TxID   string
	Vout   uint32
	Value  int64
	Script string
}

type ZcashBalance struct {
	Address     string
	Transparent string
	Zatoshis    int64
	Unconfirmed int64
	UTXOs       []ZcashUTXO
	MoreUTXOs   bool
}

type zcashReceivers struct {
	p2pkh   []byte
	p2sh    []byte
	sapling []byte
	orchard []byte
}

type zcashTxIn struct {
	prev      [32]byte
	index     uint32
	script    []byte
	sequence  uint32
	value     int64
	scriptKey []byte
}

type zcashTxOut struct {
	value  int64
	script []byte
}

type zcashTx struct {
	branchID uint32
	lockTime uint32
	expiry   uint32
	ins      []zcashTxIn
	outs     []zcashTxOut
}

type zcashChain struct {
	height   uint32
	branchID uint32
	marginal int64
	grace    int64
	lightd   string
	rpcURL   string
}

func GetZcashBalance(address, customRPC string) (*ZcashBalance, error) {
	query, transparent, err := zcashBalanceAddress(address)
	if err != nil {
		return nil, err
	}
	if zcashRPCIsHTTP(customRPC) {
		return zcashBalanceRPC(address, query, transparent, customRPC)
	}

	confirmed, unconfirmed, err := zcashSoChainBalance(query)
	if err != nil {
		return nil, err
	}
	utxos, last, err := zcashSoChainUTXOPage(query, 1)
	if err != nil {
		return nil, err
	}
	return &ZcashBalance{
		Address:     address,
		Transparent: transparent,
		Zatoshis:    confirmed,
		Unconfirmed: unconfirmed,
		UTXOs:       utxos,
		MoreUTXOs:   !last,
	}, nil
}

func SendZcash(privateKeyWIF, fromAddress, toAddress, amount, customRPC string) (string, error) {
	amountZat, err := parseAmountToInt64(amount, 8)
	if err != nil {
		return "", fmt.Errorf("invalid amount: %v", err)
	}
	wif, err := btcutil.DecodeWIF(privateKeyWIF)
	if err != nil {
		return "", fmt.Errorf("failed to decode WIF private key: %v", err)
	}
	pubHash := btcutil.Hash160(wif.PrivKey.PubKey().SerializeCompressed())
	fromScript, err := zcashP2PKHScript(pubHash)
	if err != nil {
		return "", err
	}
	fromEncoded := zcashP2PKHAddress(pubHash)
	if fromAddress != fromEncoded {
		return "", fmt.Errorf("private key does not match %s", fromAddress)
	}
	destScript, paid, err := zcashPaymentScript(toAddress)
	if err != nil {
		return "", err
	}

	chain, err := zcashLoadChain(customRPC)
	if err != nil {
		return "", err
	}
	utxos, err := zcashSpendableUTXOs(fromAddress, fromScript, customRPC, amountZat, chain)
	if err != nil {
		return "", err
	}
	tx, fee, err := zcashBuildTx(utxos, fromScript, destScript, amountZat, chain)
	if err != nil {
		return "", err
	}
	if err := tx.sign(wif.PrivKey); err != nil {
		return "", err
	}
	if err := zcashBroadcast(chain, tx.bytes()); err != nil {
		return "", err
	}
	if paid != toAddress {
		fmt.Printf("Paying transparent receiver %s\n", paid)
	}
	log.Printf("Zcash transaction sent - Amount: %s ZEC, Fee: %s ZEC, TXID: %s",
		amount, formatZatoshis(fee), tx.txid())
	return tx.txid(), nil
}

func formatZatoshis(zat int64) string {
	sign := ""
	if zat < 0 {
		sign = "-"
		zat = -zat
	}
	return fmt.Sprintf("%s%d.%08d", sign, zat/100_000_000, zat%100_000_000)
}

// zcashAmountZatoshis parses a ZEC decimal the same way sends do.
// A reported balance may be zero, which parseAmountToInt64 rejects.
func zcashAmountZatoshis(amount string) (int64, error) {
	amount = strings.TrimSpace(amount)
	if amount == "" {
		return 0, nil
	}
	zat, err := parseAmountToInt64(amount, 8)
	if err != nil && strings.Trim(amount, "0.") == "" {
		return 0, nil
	}
	return zat, err
}

func zcashBalanceAddress(address string) (string, string, error) {
	switch {
	case strings.HasPrefix(address, "t1"), strings.HasPrefix(address, "t3"):
		if _, _, err := zcashPaymentScript(address); err != nil {
			return "", "", err
		}
		return address, "", nil
	case strings.HasPrefix(strings.ToLower(address), "u1"):
		_, paid, err := zcashPaymentScript(address)
		if err != nil {
			return "", "", err
		}
		return paid, paid, nil
	case strings.HasPrefix(strings.ToLower(address), "zs"):
		return "", "", errors.New("Sapling balances stay encrypted. Check the transparent t1 address or the transparent receiver of a unified address")
	default:
		return "", "", fmt.Errorf("invalid Zcash address: %s", address)
	}
}

func zcashPaymentScript(address string) ([]byte, string, error) {
	if strings.HasPrefix(strings.ToLower(address), "u1") {
		recv, err := zcashDecodeUnified(address)
		if err != nil {
			return nil, "", err
		}
		if len(recv.p2pkh) == 20 {
			script, err := zcashP2PKHScript(recv.p2pkh)
			return script, zcashP2PKHAddress(recv.p2pkh), err
		}
		if len(recv.p2sh) == 20 {
			script, err := zcashP2SHScript(recv.p2sh)
			return script, zcashP2SHAddress(recv.p2sh), err
		}
		return nil, "", errors.New("unified address has no transparent receiver")
	}
	if strings.HasPrefix(strings.ToLower(address), "zs") {
		return nil, "", errors.New("Sapling payments need a shielded transaction. Send to a t1 address or a unified address")
	}
	payload, err := zcashBase58CheckDecode(address)
	if err != nil || len(payload) != 22 {
		return nil, "", fmt.Errorf("invalid Zcash address: %s", address)
	}
	hash := payload[2:]
	switch {
	case payload[0] == zcashP2PKHPrefix0 && payload[1] == zcashP2PKHPrefix1:
		script, err := zcashP2PKHScript(hash)
		return script, address, err
	case payload[0] == zcashP2SHPrefix0 && payload[1] == zcashP2SHPrefix1:
		script, err := zcashP2SHScript(hash)
		return script, address, err
	default:
		return nil, "", fmt.Errorf("unsupported Zcash address: %s", address)
	}
}

func zcashP2PKHScript(hash160 []byte) ([]byte, error) {
	if len(hash160) != 20 {
		return nil, errors.New("invalid transparent address")
	}
	script := make([]byte, 0, 25)
	script = append(script, txscript.OP_DUP, txscript.OP_HASH160, 20)
	script = append(script, hash160...)
	script = append(script, txscript.OP_EQUALVERIFY, txscript.OP_CHECKSIG)
	return script, nil
}

func zcashP2SHScript(hash160 []byte) ([]byte, error) {
	if len(hash160) != 20 {
		return nil, errors.New("invalid transparent address")
	}
	script := make([]byte, 0, 23)
	script = append(script, txscript.OP_HASH160, 20)
	script = append(script, hash160...)
	script = append(script, txscript.OP_EQUAL)
	return script, nil
}

func zcashP2PKHAddress(hash160 []byte) string {
	payload := append([]byte{zcashP2PKHPrefix0, zcashP2PKHPrefix1}, hash160...)
	return zcashBase58Check(payload)
}

func zcashP2SHAddress(hash160 []byte) string {
	payload := append([]byte{zcashP2SHPrefix0, zcashP2SHPrefix1}, hash160...)
	return zcashBase58Check(payload)
}

func zcashBase58CheckDecode(address string) ([]byte, error) {
	raw := base58.Decode(address)
	if len(raw) < 6 {
		return nil, errors.New("invalid Zcash address")
	}
	payload, check := raw[:len(raw)-4], raw[len(raw)-4:]
	first := sha256.Sum256(payload)
	second := sha256.Sum256(first[:])
	if !bytes.Equal(check, second[:4]) {
		return nil, errors.New("invalid Zcash address checksum")
	}
	return payload, nil
}

func zcashDecodeUnified(address string) (zcashReceivers, error) {
	var recv zcashReceivers
	hrp, raw, err := bech32mDecode(address)
	if err != nil {
		return recv, err
	}
	if hrp != "u" {
		return recv, errors.New("invalid unified address")
	}
	plain, err := f4Unjumble(raw)
	if err != nil {
		return recv, err
	}
	if len(plain) < 16 {
		return recv, errors.New("invalid unified address")
	}
	body, pad := plain[:len(plain)-16], plain[len(plain)-16:]
	if pad[0] != 'u' || !bytes.Equal(pad[1:], make([]byte, 15)) {
		return recv, errors.New("invalid unified address")
	}
	for len(body) > 0 {
		typecode, n, err := readCompact(body)
		if err != nil {
			return recv, err
		}
		body = body[n:]
		length, n, err := readCompact(body)
		if err != nil {
			return recv, err
		}
		body = body[n:]
		if uint64(len(body)) < length {
			return recv, errors.New("invalid unified address")
		}
		item := append([]byte(nil), body[:length]...)
		body = body[length:]
		switch typecode {
		case 0x00:
			recv.p2pkh = item
		case 0x01:
			recv.p2sh = item
		case 0x02:
			recv.sapling = item
		case 0x03:
			recv.orchard = item
		}
	}
	return recv, nil
}

func f4Unjumble(jumbled []byte) ([]byte, error) {
	if len(jumbled) < 38 {
		return nil, errors.New("unified encoding is too short")
	}
	left := 64
	if half := len(jumbled) / 2; half < left {
		left = half
	}
	right := len(jumbled) - left
	c := jumbled[:left]
	d := jumbled[left:]
	y := xorBytes(c, f4H(1, d, left))
	x := xorBytes(d, f4G(1, y, right))
	a := xorBytes(y, f4H(0, x, left))
	b := xorBytes(x, f4G(0, a, right))
	return append(a, b...), nil
}

func bech32mDecode(addr string) (string, []byte, error) {
	addr = strings.ToLower(strings.TrimSpace(addr))
	sep := strings.LastIndexByte(addr, '1')
	if sep < 1 || sep+7 > len(addr) {
		return "", nil, errors.New("invalid unified address")
	}
	hrp := addr[:sep]
	data := make([]byte, 0, len(addr)-sep-1)
	for i := sep + 1; i < len(addr); i++ {
		v := strings.IndexByte(bech32Charset, addr[i])
		if v < 0 {
			return "", nil, errors.New("invalid unified address")
		}
		data = append(data, byte(v))
	}
	values := bech32HrpExpand(hrp)
	for _, b := range data {
		values = append(values, int(b))
	}
	if bech32Polymod(values) != bech32mConst {
		return "", nil, errors.New("invalid unified address checksum")
	}
	decoded, err := zech32.ConvertBits(data[:len(data)-6], 5, 8, false)
	if err != nil {
		return "", nil, err
	}
	return hrp, decoded, nil
}

func readCompact(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, errors.New("truncated compact size")
	}
	switch b[0] {
	case 0xfd:
		if len(b) < 3 {
			return 0, 0, errors.New("truncated compact size")
		}
		return uint64(binary.LittleEndian.Uint16(b[1:3])), 3, nil
	case 0xfe:
		if len(b) < 5 {
			return 0, 0, errors.New("truncated compact size")
		}
		return uint64(binary.LittleEndian.Uint32(b[1:5])), 5, nil
	case 0xff:
		if len(b) < 9 {
			return 0, 0, errors.New("truncated compact size")
		}
		return binary.LittleEndian.Uint64(b[1:9]), 9, nil
	default:
		return uint64(b[0]), 1, nil
	}
}

func (tx zcashTx) bytes() []byte {
	var b []byte
	b = appendU32(b, zcashTxHeader)
	b = appendU32(b, zcashTxVersionGroup)
	b = appendU32(b, tx.branchID)
	b = appendU32(b, tx.lockTime)
	b = appendU32(b, tx.expiry)
	b = appendCompact(b, len(tx.ins))
	for _, in := range tx.ins {
		b = append(b, in.prev[:]...)
		b = appendU32(b, in.index)
		b = appendCompact(b, len(in.script))
		b = append(b, in.script...)
		b = appendU32(b, in.sequence)
	}
	b = appendCompact(b, len(tx.outs))
	for _, out := range tx.outs {
		b = append(b, zcashOutputBytes(out)...)
	}
	// Empty Sapling, Orchard, and Ironwood bundles.
	b = append(b, 0, 0, 0, 0)
	return b
}

func (tx zcashTx) txid() string {
	return zcashDisplayHash(tx.digest(false, 0))
}

func (tx zcashTx) signatureHash(index int) []byte {
	return tx.digest(true, index)
}

func (tx *zcashTx) sign(key *btcec.PrivateKey) error {
	for i := range tx.ins {
		sig := ecdsa.Sign(key, tx.signatureHash(i))
		script, err := txscript.NewScriptBuilder().
			AddData(append(sig.Serialize(), zcashSigHashAll)).
			AddData(key.PubKey().SerializeCompressed()).
			Script()
		if err != nil {
			return err
		}
		tx.ins[i].script = script
	}
	return nil
}

// digest builds the ZIP 244 / ZIP 229 v6 transaction id.
// A signature hash uses the transparent signature digest in place of the txid transparent digest.
func (tx zcashTx) digest(signature bool, index int) []byte {
	header := make([]byte, 0, 20)
	header = appendU32(header, zcashTxHeader)
	header = appendU32(header, zcashTxVersionGroup)
	header = appendU32(header, tx.branchID)
	header = appendU32(header, tx.lockTime)
	header = appendU32(header, tx.expiry)

	var prevouts, sequences, outputs []byte
	for _, in := range tx.ins {
		prevouts = append(prevouts, in.prev[:]...)
		prevouts = appendU32(prevouts, in.index)
		sequences = appendU32(sequences, in.sequence)
	}
	for _, out := range tx.outs {
		outputs = append(outputs, zcashOutputBytes(out)...)
	}
	prevoutsHash := zcashHash([]byte("ZTxIdPrevoutHash"), prevouts)
	sequenceHash := zcashHash([]byte("ZTxIdSequencHash"), sequences)
	outputsHash := zcashHash([]byte("ZTxIdOutputsHash"), outputs)

	var transparent []byte
	if signature {
		var amounts, scripts []byte
		for _, in := range tx.ins {
			amounts = appendI64(amounts, in.value)
			scripts = appendCompact(scripts, len(in.scriptKey))
			scripts = append(scripts, in.scriptKey...)
		}
		in := tx.ins[index]
		txin := append([]byte{}, in.prev[:]...)
		txin = appendU32(txin, in.index)
		txin = appendI64(txin, in.value)
		txin = appendCompact(txin, len(in.scriptKey))
		txin = append(txin, in.scriptKey...)
		txin = appendU32(txin, in.sequence)

		transparent = append(transparent, zcashSigHashAll)
		transparent = append(transparent, prevoutsHash...)
		transparent = append(transparent, zcashHash([]byte("ZTxTrAmountsHash"), amounts)...)
		transparent = append(transparent, zcashHash([]byte("ZTxTrScriptsHash"), scripts)...)
		transparent = append(transparent, sequenceHash...)
		transparent = append(transparent, outputsHash...)
		transparent = append(transparent, zcashHash([]byte("Zcash___TxInHash"), txin)...)
	} else {
		transparent = append(transparent, prevoutsHash...)
		transparent = append(transparent, sequenceHash...)
		transparent = append(transparent, outputsHash...)
	}

	var person [16]byte
	copy(person[:12], "ZcashTxHash_")
	binary.LittleEndian.PutUint32(person[12:], tx.branchID)
	return zcashHash(person[:],
		zcashHash([]byte("ZTxIdHeadersHash"), header),
		zcashHash([]byte("ZTxIdTranspaHash"), transparent),
		zcashHash([]byte("ZTxIdSaplingHash")),
		zcashHash([]byte("ZTxIdOrchardH_v6")),
		zcashHash([]byte("ZTxIdIronwd_H_v6")),
	)
}

func zcashOutputBytes(out zcashTxOut) []byte {
	b := appendI64(nil, out.value)
	b = appendCompact(b, len(out.script))
	return append(b, out.script...)
}

func zcashHash(person []byte, parts ...[]byte) []byte {
	sum, err := blake2bPersonal(person, 32, parts...)
	if err != nil {
		panic(err)
	}
	return sum
}

func zcashDisplayHash(sum []byte) string {
	rev := make([]byte, len(sum))
	for i := range sum {
		rev[i] = sum[len(sum)-1-i]
	}
	return hex.EncodeToString(rev)
}

func zcashHashFromDisplay(id string) ([32]byte, error) {
	var out [32]byte
	raw, err := hex.DecodeString(id)
	if err != nil || len(raw) != 32 {
		return out, fmt.Errorf("invalid transaction id %s", id)
	}
	for i := 0; i < 32; i++ {
		out[i] = raw[31-i]
	}
	return out, nil
}

func appendU32(dst []byte, v uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return append(dst, b[:]...)
}

func appendI64(dst []byte, v int64) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(v))
	return append(dst, b[:]...)
}

func appendCompact(dst []byte, n int) []byte {
	switch {
	case n < 0xfd:
		return append(dst, byte(n))
	case n <= 0xffff:
		var b [3]byte
		b[0] = 0xfd
		binary.LittleEndian.PutUint16(b[1:], uint16(n))
		return append(dst, b[:]...)
	default:
		var b [5]byte
		b[0] = 0xfe
		binary.LittleEndian.PutUint32(b[1:], uint32(n))
		return append(dst, b[:]...)
	}
}

func zcashBuildTx(utxos []ZcashUTXO, fromScript, destScript []byte, amount int64, chain zcashChain) (*zcashTx, int64, error) {
	if chain.expiryHeight() == 0 {
		return nil, 0, errors.New("Zcash chain tip is unavailable")
	}
	var selected []ZcashUTXO
	var total int64
	for _, utxo := range utxos {
		selected = append(selected, utxo)
		total += utxo.Value
		fee, change, ok := zcashFeeAndChange(total, amount, len(selected), chain)
		if !ok {
			continue
		}
		tx, err := zcashAssemble(selected, fromScript, destScript, amount, change, fee, chain)
		return tx, fee, err
	}
	return nil, 0, errors.New("insufficient transparent balance for the amount and fee")
}

func zcashFeeAndChange(total, amount int64, nIn int, chain zcashChain) (int64, int64, bool) {
	if total < amount {
		return 0, 0, false
	}
	feeWithChange := zcashConventionalFee(nIn, 2, chain)
	if total > amount+feeWithChange {
		return feeWithChange, total - amount - feeWithChange, true
	}
	feeOne := zcashConventionalFee(nIn, 1, chain)
	if total >= amount+feeOne {
		return total - amount, 0, true
	}
	return 0, 0, false
}

func zcashConventionalFee(nIn, nOut int, chain zcashChain) int64 {
	actions := nIn
	if nOut > actions {
		actions = nOut
	}
	grace := int(chain.grace)
	if grace < 1 {
		grace = zcashDefaultGrace
	}
	if actions < grace {
		actions = grace
	}
	marginal := chain.marginal
	if marginal < 1 {
		marginal = zcashDefaultFee
	}
	return marginal * int64(actions)
}

func (c zcashChain) expiryHeight() uint32 {
	if c.height == 0 || c.height > ^uint32(0)-zcashExpiryDelta {
		return 0
	}
	return c.height + zcashExpiryDelta
}

func zcashAssemble(utxos []ZcashUTXO, fromScript, destScript []byte, amount, change, fee int64, chain zcashChain) (*zcashTx, error) {
	tx := &zcashTx{
		branchID: chain.branchID,
		expiry:   chain.expiryHeight(),
		outs:     []zcashTxOut{{value: amount, script: destScript}},
	}
	if change > 0 {
		tx.outs = append(tx.outs, zcashTxOut{value: change, script: fromScript})
	}
	for _, utxo := range utxos {
		prev, err := zcashHashFromDisplay(utxo.TxID)
		if err != nil {
			return nil, err
		}
		script, err := hex.DecodeString(utxo.Script)
		if err != nil || len(script) == 0 {
			script = fromScript
		}
		tx.ins = append(tx.ins, zcashTxIn{
			prev:      prev,
			index:     utxo.Vout,
			sequence:  0xffffffff,
			value:     utxo.Value,
			scriptKey: script,
		})
	}
	var inTotal int64
	for _, in := range tx.ins {
		inTotal += in.value
	}
	var outTotal int64
	for _, out := range tx.outs {
		outTotal += out.value
	}
	if inTotal != outTotal+fee {
		return nil, errors.New("Zcash transaction values do not balance")
	}
	return tx, nil
}

func zcashSpendableUTXOs(address string, fromScript []byte, customRPC string, amount int64, chain zcashChain) ([]ZcashUTXO, error) {
	if zcashRPCIsHTTP(customRPC) {
		utxos, err := zcashRPCUTXOs(customRPC, address)
		if err != nil {
			return nil, err
		}
		return zcashSelectEnough(zcashMatchingUTXOs(utxos, fromScript), amount, chain)
	}
	var selected []ZcashUTXO
	var total int64
	for page := 1; page <= zcashMaxUTXOPages; page++ {
		batch, last, err := zcashSoChainUTXOPage(address, page)
		if err != nil {
			return nil, err
		}
		batch = zcashMatchingUTXOs(batch, fromScript)
		selected = append(selected, batch...)
		for _, utxo := range batch {
			total += utxo.Value
		}
		if _, _, ok := zcashFeeAndChange(total, amount, len(selected), chain); ok {
			return selected, nil
		}
		if last {
			break
		}
	}
	return nil, errors.New("insufficient transparent balance for the amount and fee")
}

func zcashMatchingUTXOs(utxos []ZcashUTXO, fromScript []byte) []ZcashUTXO {
	matched := make([]ZcashUTXO, 0, len(utxos))
	want := hex.EncodeToString(fromScript)
	for _, utxo := range utxos {
		if utxo.Script == "" || strings.EqualFold(utxo.Script, want) {
			matched = append(matched, utxo)
		}
	}
	return matched
}

func zcashSelectEnough(utxos []ZcashUTXO, amount int64, chain zcashChain) ([]ZcashUTXO, error) {
	var total int64
	for i, utxo := range utxos {
		total += utxo.Value
		if _, _, ok := zcashFeeAndChange(total, amount, i+1, chain); ok {
			return utxos[:i+1], nil
		}
	}
	return nil, errors.New("insufficient transparent balance for the amount and fee")
}

func zcashLoadChain(customRPC string) (zcashChain, error) {
	chain := zcashChain{marginal: zcashDefaultFee, grace: zcashDefaultGrace}
	if fee, grace, height, err := zcashSoChainNetwork(); err == nil {
		chain.marginal = fee
		chain.grace = grace
		chain.height = height
	}
	if zcashRPCIsHTTP(customRPC) {
		height, branch, err := zcashRPCChain(customRPC)
		if err != nil {
			return chain, err
		}
		chain.height = height
		chain.branchID = branch
		chain.rpcURL = customRPC
		return chain, nil
	}
	hosts := zcashLightwalletd
	if customRPC != "" {
		hosts = []string{customRPC}
	}
	var last error
	for _, host := range hosts {
		height, branch, err := zcashLightdInfo(host)
		if err != nil {
			last = err
			continue
		}
		chain.height = height
		chain.branchID = branch
		chain.lightd = host
		if fee, err := zcashStandardFee(host); err == nil && fee > 0 {
			chain.marginal = fee
		}
		return chain, nil
	}
	if last == nil {
		last = errors.New("no Zcash lightwalletd server configured")
	}
	return chain, fmt.Errorf("failed to read the Zcash consensus branch: %v", last)
}

func zcashBroadcast(chain zcashChain, raw []byte) error {
	if chain.rpcURL != "" {
		_, err := zcashRPCCall(chain.rpcURL, "sendrawtransaction", []any{hex.EncodeToString(raw)})
		return err
	}
	if chain.lightd == "" {
		return errors.New("no Zcash broadcast server configured")
	}
	req := appendProtoBytes(nil, 1, raw)
	req = appendProtoVarint(req, 2, uint64(chain.height))
	resp, err := zcashGRPC(chain.lightd, "SendTransaction", req)
	if err != nil {
		return err
	}
	code, msg := protoInt(resp, 1), protoString(resp, 2)
	if code != 0 {
		if msg == "" {
			msg = fmt.Sprintf("error code %d", code)
		}
		return fmt.Errorf("Zcash broadcast rejected the transaction: %s", msg)
	}
	return nil
}

func zcashSoChainBalance(address string) (int64, int64, error) {
	body, err := zcashGET(fmt.Sprintf("%s/balance/ZEC/%s", sochainZcashBase, address))
	if err != nil {
		return 0, 0, err
	}
	var data struct {
		Confirmed   string `json:"confirmed"`
		Unconfirmed string `json:"unconfirmed"`
	}
	if err := decodeSoChain(body, &data); err != nil {
		return 0, 0, err
	}
	confirmed, err := zcashAmountZatoshis(data.Confirmed)
	if err != nil {
		return 0, 0, err
	}
	unconfirmed, err := zcashAmountZatoshis(data.Unconfirmed)
	if err != nil {
		return 0, 0, err
	}
	return confirmed, unconfirmed, nil
}

func zcashSoChainUTXOPage(address string, page int) ([]ZcashUTXO, bool, error) {
	body, err := zcashGET(fmt.Sprintf("%s/unspent_outputs/ZEC/%s/%d", sochainZcashBase, address, page))
	if err != nil {
		return nil, false, err
	}
	var data struct {
		Outputs []struct {
			Hash   string `json:"hash"`
			Index  uint32 `json:"index"`
			Script string `json:"script"`
			Value  string `json:"value"`
			Block  *int64 `json:"block"`
		} `json:"outputs"`
	}
	if err := decodeSoChain(body, &data); err != nil {
		return nil, false, err
	}
	utxos := make([]ZcashUTXO, 0, len(data.Outputs))
	for _, out := range data.Outputs {
		if out.Block == nil {
			continue
		}
		value, err := zcashAmountZatoshis(out.Value)
		if err != nil {
			return nil, false, err
		}
		utxos = append(utxos, ZcashUTXO{
			TxID:   out.Hash,
			Vout:   out.Index,
			Value:  value,
			Script: out.Script,
		})
	}
	return utxos, len(data.Outputs) < 10, nil
}

func zcashSoChainNetwork() (int64, int64, uint32, error) {
	body, err := zcashGET(sochainZcashBase + "/network_info/ZEC")
	if err != nil {
		return 0, 0, 0, err
	}
	var data struct {
		BlockCount uint32 `json:"block_count"`
		Mempool    struct {
			Blocks []struct {
				MarginalFee  int64 `json:"marginal_fee"`
				GraceActions int64 `json:"grace_actions"`
			} `json:"blocks"`
		} `json:"mempool"`
	}
	if err := decodeSoChain(body, &data); err != nil {
		return 0, 0, 0, err
	}
	marginal, grace := int64(zcashDefaultFee), int64(zcashDefaultGrace)
	if len(data.Mempool.Blocks) > 0 {
		if data.Mempool.Blocks[0].MarginalFee > 0 {
			marginal = data.Mempool.Blocks[0].MarginalFee
		}
		if data.Mempool.Blocks[0].GraceActions > 0 {
			grace = data.Mempool.Blocks[0].GraceActions
		}
	}
	return marginal, grace, data.BlockCount, nil
}

func zcashGET(url string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "miniw")
	resp, err := zcashHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Zcash API error %d: %s", resp.StatusCode, trimBody(body))
	}
	return body, nil
}

func decodeSoChain(body []byte, dest any) error {
	var env struct {
		Status string          `json:"status"`
		Data   json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("failed to parse Zcash response: %v", err)
	}
	if env.Status != "success" {
		var fail struct {
			ErrorMessage string `json:"error_message"`
		}
		_ = json.Unmarshal(env.Data, &fail)
		if fail.ErrorMessage == "" {
			fail.ErrorMessage = trimBody(body)
		}
		return fmt.Errorf("Zcash API error: %s", fail.ErrorMessage)
	}
	if err := json.Unmarshal(env.Data, dest); err != nil {
		return fmt.Errorf("failed to parse Zcash response: %v", err)
	}
	return nil
}

func zcashRPCIsHTTP(rpc string) bool {
	return strings.HasPrefix(rpc, "http://") || strings.HasPrefix(rpc, "https://")
}

func zcashBalanceRPC(original, query, transparent, rpc string) (*ZcashBalance, error) {
	utxos, err := zcashRPCUTXOs(rpc, query)
	if err != nil {
		return nil, err
	}
	var total int64
	for _, utxo := range utxos {
		total += utxo.Value
	}
	return &ZcashBalance{
		Address:     original,
		Transparent: transparent,
		Zatoshis:    total,
		UTXOs:       utxos,
	}, nil
}

func zcashRPCUTXOs(rpc, address string) ([]ZcashUTXO, error) {
	raw, err := zcashRPCCall(rpc, "getaddressutxos", []any{map[string]any{"addresses": []string{address}}})
	if err != nil {
		return nil, err
	}
	var rows []struct {
		TxID        string `json:"txid"`
		OutputIndex uint32 `json:"outputIndex"`
		Script      string `json:"script"`
		Satoshis    int64  `json:"satoshis"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("failed to parse Zcash UTXOs: %v", err)
	}
	utxos := make([]ZcashUTXO, 0, len(rows))
	for _, row := range rows {
		utxos = append(utxos, ZcashUTXO{
			TxID:   row.TxID,
			Vout:   row.OutputIndex,
			Value:  row.Satoshis,
			Script: row.Script,
		})
	}
	return utxos, nil
}

func zcashRPCChain(rpc string) (uint32, uint32, error) {
	raw, err := zcashRPCCall(rpc, "getblockchaininfo", []any{})
	if err != nil {
		return 0, 0, err
	}
	var info struct {
		Blocks    uint32                     `json:"blocks"`
		Consensus map[string]json.RawMessage `json:"consensus"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		return 0, 0, fmt.Errorf("failed to parse Zcash chain info: %v", err)
	}
	for _, key := range []string{"chaintip", "chain_tip", "chainTip"} {
		rawTip, ok := info.Consensus[key]
		if !ok {
			continue
		}
		var tip string
		if err := json.Unmarshal(rawTip, &tip); err != nil {
			continue
		}
		branch, err := zcashParseBranch(tip)
		if err == nil {
			return info.Blocks, branch, nil
		}
	}
	return 0, 0, errors.New("Zcash node did not report a consensus branch id")
}

func zcashParseBranch(s string) (uint32, error) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "0x")
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 4 {
		return 0, errors.New("invalid consensus branch id")
	}
	return binary.BigEndian.Uint32(raw), nil
}

func zcashRPCCall(rpc, method string, params any) (json.RawMessage, error) {
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "1.0",
		"id":      "miniw",
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, rpc, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := zcashHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	var env struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("Zcash RPC error %d: %s", resp.StatusCode, trimBody(body))
	}
	if env.Error != nil {
		return nil, fmt.Errorf("Zcash RPC %s: %s", method, env.Error.Message)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Zcash RPC error %d: %s", resp.StatusCode, trimBody(body))
	}
	return env.Result, nil
}

func zcashLightdInfo(host string) (uint32, uint32, error) {
	resp, err := zcashGRPC(host, "GetLightdInfo", nil)
	if err != nil {
		return 0, 0, err
	}
	if name := protoString(resp, 4); name != "" && name != "main" {
		return 0, 0, fmt.Errorf("lightwalletd %s is on %s, not mainnet", host, name)
	}
	branch, err := zcashParseBranch(protoString(resp, 6))
	if err != nil {
		return 0, 0, err
	}
	height := protoVarint(resp, 7)
	if height == 0 || height > uint64(^uint32(0)) {
		return 0, 0, errors.New("Zcash lightwalletd did not report a block height")
	}
	return uint32(height), branch, nil
}

func zcashStandardFee(host string) (int64, error) {
	resp, err := zcashGRPC(host, "GetStandardFee", nil)
	if err != nil {
		return 0, err
	}
	fee := protoVarint(resp, 1)
	if fee == 0 || fee > uint64(^uint64(0)>>1) {
		return 0, errors.New("Zcash lightwalletd did not report a standard fee")
	}
	return int64(fee), nil
}

func zcashGRPC(host, method string, message []byte) ([]byte, error) {
	host = strings.TrimPrefix(host, "https://")
	host = strings.TrimPrefix(host, "http://")
	host = strings.TrimRight(host, "/")
	frame := make([]byte, 5+len(message))
	binary.BigEndian.PutUint32(frame[1:], uint32(len(message)))
	copy(frame[5:], message)
	url := "https://" + host + "/" + zcashLightdService + "/" + method
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(frame))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("User-Agent", "miniw")
	resp, err := zcashHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("lightwalletd %s returned HTTP %d", host, resp.StatusCode)
	}
	status := resp.Trailer.Get("Grpc-Status")
	if status == "" {
		status = resp.Header.Get("Grpc-Status")
	}
	if status != "" && status != "0" {
		msg := resp.Trailer.Get("Grpc-Message")
		if msg == "" {
			msg = resp.Header.Get("Grpc-Message")
		}
		return nil, fmt.Errorf("lightwalletd %s: %s", method, msg)
	}
	if len(body) < 5 {
		return nil, fmt.Errorf("lightwalletd %s returned an empty response", method)
	}
	if body[0] != 0 {
		return nil, errors.New("compressed lightwalletd responses are unsupported")
	}
	size := binary.BigEndian.Uint32(body[1:5])
	if int(size)+5 > len(body) {
		return nil, errors.New("truncated lightwalletd response")
	}
	return body[5 : 5+size], nil
}

func appendProtoBytes(dst []byte, field byte, value []byte) []byte {
	dst = append(dst, field<<3|2)
	dst = appendProtoRawVarint(dst, uint64(len(value)))
	return append(dst, value...)
}

func appendProtoVarint(dst []byte, field byte, value uint64) []byte {
	dst = append(dst, field<<3)
	return appendProtoRawVarint(dst, value)
}

func appendProtoRawVarint(dst []byte, value uint64) []byte {
	for value >= 0x80 {
		dst = append(dst, byte(value)|0x80)
		value >>= 7
	}
	return append(dst, byte(value))
}

func protoString(msg []byte, field byte) string {
	b, ok := protoBytes(msg, field)
	if !ok {
		return ""
	}
	return string(b)
}

func protoInt(msg []byte, field byte) int64 {
	return int64(protoVarint(msg, field))
}

func protoVarint(msg []byte, field byte) uint64 {
	for len(msg) > 0 {
		key, n := readProtoVarint(msg)
		if n == 0 {
			return 0
		}
		msg = msg[n:]
		wire := int(key & 7)
		got := byte(key >> 3)
		switch wire {
		case 0:
			v, n := readProtoVarint(msg)
			if n == 0 {
				return 0
			}
			msg = msg[n:]
			if got == field {
				return v
			}
		case 2:
			size, n := readProtoVarint(msg)
			if n == 0 || uint64(len(msg[n:])) < size {
				return 0
			}
			msg = msg[n+int(size):]
		default:
			return 0
		}
	}
	return 0
}

func protoBytes(msg []byte, field byte) ([]byte, bool) {
	for len(msg) > 0 {
		key, n := readProtoVarint(msg)
		if n == 0 {
			return nil, false
		}
		msg = msg[n:]
		wire := int(key & 7)
		got := byte(key >> 3)
		switch wire {
		case 0:
			_, n = readProtoVarint(msg)
			if n == 0 {
				return nil, false
			}
			msg = msg[n:]
		case 2:
			size, n := readProtoVarint(msg)
			if n == 0 || uint64(len(msg[n:])) < size {
				return nil, false
			}
			value := msg[n : n+int(size)]
			msg = msg[n+int(size):]
			if got == field {
				return value, true
			}
		default:
			return nil, false
		}
	}
	return nil, false
}

func readProtoVarint(b []byte) (uint64, int) {
	var value uint64
	for i := 0; i < len(b) && i < 10; i++ {
		value |= uint64(b[i]&0x7f) << (7 * i)
		if b[i] < 0x80 {
			return value, i + 1
		}
	}
	return 0, 0
}

func trimBody(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 180 {
		return s[:180]
	}
	return s
}
