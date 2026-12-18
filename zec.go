package main

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/base58"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/capitalone/fpe/ff1"
	"github.com/gtank/blake2/blake2b"
	"github.com/gtank/blake2/blake2s"
	"github.com/gtank/jubjub"
	"github.com/gtank/sapling/grouphash"
	"github.com/gtank/zech32"
	"github.com/tyler-smith/go-bip32"
	"github.com/tyler-smith/go-bip39"
)

const (
	zcashTransparentPath = "m/44'/133'/0'/0/0"
	zcashP2PKHPrefix0    = 0x1C
	zcashP2PKHPrefix1    = 0xB8

	// NU7 mainnet activation (ZIP 259). Target spacing is 25 seconds from this block.
	// The header time is 2026-11-06 02:34:02 UTC.
	zcashNU7Height     = 3_543_405
	zcashNU7Spacing    = 25 * time.Second
	zcashPreNU7Spacing = 75 * time.Second
	// The 25-second schedule runs ahead of the tip while blocks are slower than the target.
	// Ten hours of blocks covers that lag and a short slow patch, and stays on the same day.
	zcashHeightMargin = 10 * time.Hour
)

// zcashNU7Time is the header time of mainnet block 3,543,405.
var zcashNU7Time = time.Date(2026, time.November, 6, 2, 34, 2, 0, time.UTC)

// zcashBlockHeight estimates the mainnet height at now from the local clock.
// It follows the target spacing from the NU7 anchor and then steps back by
// zcashHeightMargin, so the result stays behind the chain tip.
func zcashBlockHeight(now time.Time) uint64 {
	now = now.UTC()
	var height uint64
	var spacing time.Duration
	if !now.Before(zcashNU7Time) {
		spacing = zcashNU7Spacing
		height = zcashNU7Height + uint64(now.Sub(zcashNU7Time)/spacing)
	} else {
		spacing = zcashPreNU7Spacing
		gap := zcashNU7Time.Sub(now)
		blocks := uint64((gap + spacing - 1) / spacing)
		if blocks >= zcashNU7Height {
			return 0
		}
		height = zcashNU7Height - blocks
	}
	margin := uint64(zcashHeightMargin / spacing)
	if height <= margin {
		return 0
	}
	return height - margin
}

var (
	errSaplingIdentity = errors.New("sapling identity transmission key")
	jubjubBaseField    = mustInt("52435875175126190479447740508185965837690552500527637822603658699938581184513", 10)
)

type zcash struct{}

func (z zcash) Name() string {
	return "Zcash"
}

func (z zcash) GenerateKeys() (*KeyPair, error) {
	var private string
	var public []byte
	var mnemonic string
	var derivationPath string
	var seed []byte
	var shielded *saplingKey

	if customPrivate != "" {
		wif, err := btcutil.DecodeWIF(customPrivate)
		if err != nil {
			return nil, fmt.Errorf("failed to decode WIF private key: %v", err)
		}
		private = wif.String()
		public = wif.SerializePubKey()
	} else {
		if customMnemonic != "" {
			mnemonic = customMnemonic
		} else {
			entropy, err := bip39.NewEntropy(256)
			if err != nil {
				return nil, err
			}
			mnemonic, err = bip39.NewMnemonic(entropy)
			if err != nil {
				return nil, err
			}
		}

		seed = bip39.NewSeed(mnemonic, "")
		derivationPath = zcashTransparentPath
		if customPath != "" {
			derivationPath = customPath
		}

		child, err := deriveBIP32(seed, derivationPath)
		if err != nil {
			return nil, err
		}
		privateKey, _ := btcec.PrivKeyFromBytes(child.Key)
		wif, err := btcutil.NewWIF(privateKey, &chaincfg.MainNetParams, true)
		if err != nil {
			return nil, err
		}
		private = wif.String()
		public = privateKey.PubKey().SerializeCompressed()

		shielded, err = saplingAccount(seed, 0)
		if err != nil {
			return nil, err
		}
	}

	k := new(KeyPair)
	k.network = "zcash"
	k.private = private
	k.public = zcashTransparentAddress(public)
	if mnemonic != "" {
		k.mnemonic = mnemonic
		k.derivationPath = derivationPath
	}
	if shielded != nil {
		address, err := shielded.address()
		if err != nil {
			return nil, err
		}
		spendingKey, err := shielded.encode()
		if err != nil {
			return nil, err
		}
		k.shielded = address
		k.shieldedKey = spendingKey

		orchard, err := orchardAccountKey(seed, 0)
		if err != nil {
			return nil, err
		}
		p2pkh, saplingRaw, orchardRaw, err := zcashDefaultReceivers(seed, shielded, orchard)
		if err != nil {
			return nil, err
		}
		unified, err := encodeUnifiedAddress(p2pkh, saplingRaw, orchardRaw)
		if err != nil {
			return nil, err
		}
		unifiedKey, err := orchard.encode()
		if err != nil {
			return nil, err
		}
		k.unified = unified
		k.unifiedKey = unifiedKey
	}
	if len(seed) > 0 {
		bonsai, err := zcashBonsaiAddress(seed)
		if err != nil {
			return nil, err
		}
		k.bonsai = bonsai
	}

	return k, nil
}

func deriveBIP32(seed []byte, path string) (*bip32.Key, error) {
	master, err := bip32.NewMasterKey(seed)
	if err != nil {
		return nil, err
	}

	segments, err := parseDerivationPath(path)
	if err != nil {
		return nil, err
	}

	key := master
	for _, segment := range segments {
		key, err = key.NewChildKey(segment)
		if err != nil {
			return nil, err
		}
	}
	return key, nil
}

func zcashTransparentAddress(compressedPub []byte) string {
	payload := make([]byte, 0, 22)
	payload = append(payload, zcashP2PKHPrefix0, zcashP2PKHPrefix1)
	payload = append(payload, btcutil.Hash160(compressedPub)...)
	return zcashBase58Check(payload)
}

func zcashBase58Check(payload []byte) string {
	first := sha256.Sum256(payload)
	second := sha256.Sum256(first[:])
	return base58.Encode(append(payload, second[:4]...))
}

func zcashBech32(hrp string, data []byte) (string, error) {
	converted, err := zech32.ConvertBits(data, 8, 5, true)
	if err != nil {
		return "", err
	}
	return zech32.Encode(hrp, converted)
}

var (
	zcashCurve     = jubjub.Curve()
	zcashJubjubR   = mustInt("6554484396890773809930967563523245729705921265872317281365359162392183254199", 10)
	zcashSpendGen  *jubjub.Point
	zcashProofGen  *jubjub.Point
	zcashDiversify *grouphash.GroupHasher
)

func init() {
	var err error
	zcashSpendGen, err = findGroupHash([]byte("Zcash_G_"))
	if err != nil {
		panic(err)
	}
	zcashProofGen, err = findGroupHash([]byte("Zcash_H_"))
	if err != nil {
		panic(err)
	}
	zcashDiversify, err = grouphash.NewGroupHasher([]byte("Zcash_gd"))
	if err != nil {
		panic(err)
	}
}

// findGroupHash implements the protocol search. The library helper treats a
// rejected candidate as success and returns a nil point.
func findGroupHash(domain []byte) (*jubjub.Point, error) {
	hasher, err := grouphash.NewGroupHasher(domain)
	if err != nil {
		return nil, err
	}
	for i := 0; i < 256; i++ {
		point, err := hasher.Hash([]byte{byte(i)})
		if err != nil || point == nil || point.IsIdentity() {
			continue
		}
		return point, nil
	}
	return nil, errors.New("group hash failed for " + string(domain))
}

func mustInt(s string, base int) *big.Int {
	n, ok := new(big.Int).SetString(s, base)
	if !ok {
		panic("invalid integer")
	}
	return n
}

// saplingKey is a ZIP-32 Sapling extended spending key.
type saplingKey struct {
	depth      uint8
	parentTag  [4]byte
	childIndex uint32
	chain      [32]byte
	ask        *big.Int
	nsk        *big.Int
	ovk        [32]byte
	dk         [32]byte
}

func saplingAccount(seed []byte, account uint32) (*saplingKey, error) {
	key, err := saplingMaster(seed)
	if err != nil {
		return nil, err
	}

	// m/32'/133'/account'
	for _, index := range []uint32{hardened(32), hardened(133), hardened(account)} {
		key, err = key.derive(index)
		if err != nil {
			return nil, err
		}
	}
	return key, nil
}

func hardened(index uint32) uint32 {
	return index + 0x80000000
}

func saplingMaster(seed []byte) (*saplingKey, error) {
	sum, err := blake2bPersonal([]byte("ZcashIP32Sapling"), 64, seed)
	if err != nil {
		return nil, err
	}

	key := &saplingKey{ask: new(big.Int), nsk: new(big.Int)}
	copy(key.chain[:], sum[32:])
	key.ask = leToMod(prfExpand(sum[:32], []byte{0x00}), zcashJubjubR)
	key.nsk = leToMod(prfExpand(sum[:32], []byte{0x01}), zcashJubjubR)
	copy(key.ovk[:], prfExpand(sum[:32], []byte{0x02})[:32])
	copy(key.dk[:], prfExpand(sum[:32], []byte{0x10})[:32])
	if key.ask.Sign() == 0 {
		return nil, errors.New("invalid sapling master key")
	}
	return key, nil
}

func (k *saplingKey) derive(index uint32) (*saplingKey, error) {
	ak, nk, err := k.viewingKeys()
	if err != nil {
		return nil, err
	}

	tag, err := saplingFVKTag(ak, nk, k.ovk[:])
	if err != nil {
		return nil, err
	}

	var prefix byte
	var body []byte
	if index >= 0x80000000 {
		prefix = 0x11
		body = k.spendingParts()
	} else {
		prefix = 0x12
		body = viewingParts(ak, nk, k.ovk[:], k.dk[:])
	}

	expanded := make([]byte, 0, 1+len(body)+4)
	expanded = append(expanded, prefix)
	expanded = append(expanded, body...)
	var indexBytes [4]byte
	binary.LittleEndian.PutUint32(indexBytes[:], index)
	expanded = append(expanded, indexBytes[:]...)

	sum := prfExpand(k.chain[:], expanded)
	left := sum[:32]

	child := &saplingKey{
		depth:      k.depth + 1,
		parentTag:  tag,
		childIndex: index,
		ask:        addScalar(leToMod(prfExpand(left, []byte{0x13}), zcashJubjubR), k.ask),
		nsk:        addScalar(leToMod(prfExpand(left, []byte{0x14}), zcashJubjubR), k.nsk),
	}
	copy(child.chain[:], sum[32:])
	copy(child.ovk[:], prfExpand(left, append([]byte{0x15}, k.ovk[:]...))[:32])
	copy(child.dk[:], prfExpand(left, append([]byte{0x16}, k.dk[:]...))[:32])
	if child.ask.Sign() == 0 {
		return nil, errors.New("invalid sapling child key")
	}
	return child, nil
}

func (k *saplingKey) spendingParts() []byte {
	out := make([]byte, 128)
	copy(out[0:32], intToLE32(k.ask))
	copy(out[32:64], intToLE32(k.nsk))
	copy(out[64:96], k.ovk[:])
	copy(out[96:128], k.dk[:])
	return out
}

func viewingParts(ak, nk, ovk, dk []byte) []byte {
	out := make([]byte, 128)
	copy(out[0:32], ak)
	copy(out[32:64], nk)
	copy(out[64:96], ovk)
	copy(out[96:128], dk)
	return out
}

func (k *saplingKey) viewingKeys() ([]byte, []byte, error) {
	ak, err := zcashScalarPoint(zcashSpendGen, k.ask)
	if err != nil {
		return nil, nil, err
	}
	nk, err := zcashScalarPoint(zcashProofGen, k.nsk)
	if err != nil {
		return nil, nil, err
	}
	return ak, nk, nil
}

func (k *saplingKey) address() (string, error) {
	_, raw, err := k.firstRawAddress()
	if err != nil {
		return "", err
	}
	return zcashBech32("zs", raw)
}

func (k *saplingKey) rawAddress(index uint64) ([]byte, bool, error) {
	ivk, err := k.incomingViewingKey()
	if err != nil {
		return nil, false, err
	}
	cipher, err := ff1.NewCipher(2, 0, k.dk[:], []byte{})
	if err != nil {
		return nil, false, err
	}
	diversifier, err := saplingDiversifier(cipher, index)
	if err != nil {
		return nil, false, err
	}
	base, ok, err := saplingGroupPoint(diversifier)
	if err != nil || !ok {
		return nil, false, err
	}
	raw, err := saplingPaymentRaw(diversifier, base, ivk)
	if errors.Is(err, errSaplingIdentity) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return raw, true, nil
}

func (k *saplingKey) incomingViewingKey() ([]byte, error) {
	ak, nk, err := k.viewingKeys()
	if err != nil {
		return nil, err
	}
	ivk, err := saplingIVK(ak, nk)
	if err != nil {
		return nil, err
	}
	if allZero(ivk) {
		return nil, errors.New("invalid sapling incoming viewing key")
	}
	return ivk, nil
}

func saplingPaymentRaw(diversifier []byte, base *jubjub.Point, ivk []byte) ([]byte, error) {
	scalar, err := zcashCurve.ScalarFromBytes(ivk)
	if scalar == nil {
		return nil, err
	}
	pk, err := zcashCurve.ScalarMult(scalar, base)
	if err != nil {
		return nil, err
	}
	if pk.IsIdentity() {
		return nil, errSaplingIdentity
	}
	pkBytes, err := pk.MarshalBinary()
	if err != nil {
		return nil, err
	}
	raw := make([]byte, 0, 43)
	raw = append(raw, diversifier...)
	return append(raw, pkBytes...), nil
}

func (k *saplingKey) encode() (string, error) {
	raw := make([]byte, 169)
	raw[0] = k.depth
	copy(raw[1:5], k.parentTag[:])
	binary.LittleEndian.PutUint32(raw[5:9], k.childIndex)
	copy(raw[9:41], k.chain[:])
	copy(raw[41:73], intToLE32(k.ask))
	copy(raw[73:105], intToLE32(k.nsk))
	copy(raw[105:137], k.ovk[:])
	copy(raw[137:169], k.dk[:])
	return zcashBech32("secret-extended-key-main", raw)
}

func saplingFVKTag(ak, nk, ovk []byte) ([4]byte, error) {
	var tag [4]byte
	fvk := make([]byte, 96)
	copy(fvk[0:32], ak)
	copy(fvk[32:64], nk)
	copy(fvk[64:96], ovk)
	sum, err := blake2bPersonal([]byte("ZcashSaplingFVFP"), 32, fvk)
	if err != nil {
		return tag, err
	}
	copy(tag[:], sum[:4])
	return tag, nil
}

func saplingIVK(ak, nk []byte) ([]byte, error) {
	h, err := blake2s.NewDigest(nil, nil, []byte("Zcashivk"), 32)
	if err != nil {
		return nil, err
	}
	h.Write(ak)
	h.Write(nk)
	ivk := h.Sum(nil)
	ivk[31] &= 0x07
	return ivk, nil
}

func defaultSaplingDiversifier(dk []byte) (uint64, []byte, *jubjub.Point, error) {
	cipher, err := ff1.NewCipher(2, 0, dk, []byte{})
	if err != nil {
		return 0, nil, nil, err
	}

	for index := uint64(0); index < 4096; index++ {
		diversifier, err := saplingDiversifier(cipher, index)
		if err != nil {
			return 0, nil, nil, err
		}
		base, ok, err := saplingGroupPoint(diversifier)
		if err != nil {
			return 0, nil, nil, err
		}
		if !ok {
			continue
		}
		return index, diversifier, base, nil
	}
	return 0, nil, nil, errors.New("no valid sapling diversifier")
}

// saplingGroupPoint is the Sapling diversify hash. A diversifier is valid only
// when the hash is a canonical Jubjub encoding of a non-identity prime-order point.
func saplingGroupPoint(diversifier []byte) (*jubjub.Point, bool, error) {
	digest, err := blake2s.NewDigest(nil, nil, []byte("Zcash_gd"), 32)
	if err != nil {
		return nil, false, err
	}
	if _, err = digest.Write([]byte("096b36a5804bfacef1691e173c366a47ff5ba84a44f26ddd7e8d9f79d5b42df0")); err != nil {
		return nil, false, err
	}
	if _, err = digest.Write(diversifier); err != nil {
		return nil, false, err
	}
	sum := digest.Sum(nil)
	coordinate := append([]byte(nil), sum...)
	coordinate[31] &^= 0x80
	for i, j := 0, len(coordinate)-1; i < j; i, j = i+1, j-1 {
		coordinate[i], coordinate[j] = coordinate[j], coordinate[i]
	}
	if new(big.Int).SetBytes(coordinate).Cmp(jubjubBaseField) >= 0 {
		return nil, false, nil
	}
	point, err := zcashDiversify.Hash(diversifier)
	if err != nil {
		return nil, false, nil
	}
	return point, true, nil
}

// zcashDefaultReceivers is the unified address Zucchini shows for a fresh account.
// The transparent receiver is external child 0 and the Orchard receiver is
// diversifier 0. The Sapling receiver is the first valid Sapling diversifier,
// the same one encoded by the standalone shielded address.
func zcashDefaultReceivers(seed []byte, shielded *saplingKey, orchard *orchardKey) ([]byte, []byte, []byte, error) {
	_, saplingRaw, err := shielded.firstRawAddress()
	if err != nil {
		return nil, nil, nil, err
	}
	orchardRaw, err := orchard.rawAddress(0)
	if err != nil {
		return nil, nil, nil, err
	}
	p2pkh, err := zcashExternalP2PKH(seed, 0, 0)
	if err != nil {
		return nil, nil, nil, err
	}
	return p2pkh, saplingRaw, orchardRaw, nil
}

func (k *saplingKey) firstRawAddress() (uint64, []byte, error) {
	for index := uint64(0); index < 4096; index++ {
		raw, ok, err := k.rawAddress(index)
		if err != nil {
			return 0, nil, err
		}
		if ok {
			return index, raw, nil
		}
	}
	return 0, nil, errors.New("no valid sapling diversifier")
}

func zcashExternalP2PKH(seed []byte, account, index uint32) ([]byte, error) {
	child, err := deriveBIP32(seed, fmt.Sprintf("m/44'/133'/%d'/0/%d", account, index))
	if err != nil {
		return nil, err
	}
	privateKey, _ := btcec.PrivKeyFromBytes(child.Key)
	return btcutil.Hash160(privateKey.PubKey().SerializeCompressed()), nil
}

func saplingDiversifier(cipher ff1.Cipher, index uint64) ([]byte, error) {
	numerals := make([]byte, 88)
	for bit := 0; bit < 88; bit++ {
		if (index>>uint(bit))&1 == 1 {
			numerals[bit] = '1'
		} else {
			numerals[bit] = '0'
		}
	}

	encrypted, err := cipher.Encrypt(string(numerals))
	if err != nil {
		return nil, err
	}
	if len(encrypted) != 88 {
		return nil, fmt.Errorf("unexpected diversifier length %d", len(encrypted))
	}

	out := make([]byte, 11)
	for bit := 0; bit < 88; bit++ {
		switch encrypted[bit] {
		case '1':
			out[bit/8] |= 1 << uint(bit%8)
		case '0':
		default:
			return nil, fmt.Errorf("invalid ff1 numeral %q", encrypted[bit])
		}
	}
	return out, nil
}

func prfExpand(sk, t []byte) []byte {
	sum, err := blake2bPersonal([]byte("Zcash_ExpandSeed"), 64, sk, t)
	if err != nil {
		panic(err)
	}
	return sum
}

func blake2bPersonal(person []byte, size int, parts ...[]byte) ([]byte, error) {
	h, err := blake2b.NewDigest(nil, nil, person, size)
	if err != nil {
		return nil, err
	}
	for _, part := range parts {
		h.Write(part)
	}
	return h.Sum(nil), nil
}

func leToMod(b []byte, mod *big.Int) *big.Int {
	be := make([]byte, len(b))
	for i := range b {
		be[len(b)-1-i] = b[i]
	}
	return new(big.Int).Mod(new(big.Int).SetBytes(be), mod)
}

func addScalar(a, b *big.Int) *big.Int {
	sum := new(big.Int).Add(a, b)
	sum.Mod(sum, zcashJubjubR)
	return sum
}

func intToLE32(n *big.Int) []byte {
	be := make([]byte, 32)
	n.FillBytes(be)
	for i, j := 0, len(be)-1; i < j; i, j = i+1, j-1 {
		be[i], be[j] = be[j], be[i]
	}
	return be
}

func zcashScalarPoint(base *jubjub.Point, scalar *big.Int) ([]byte, error) {
	sc, err := zcashCurve.ScalarFromBytes(intToLE32(scalar))
	if sc == nil {
		return nil, err
	}
	point, err := zcashCurve.ScalarMult(sc, base)
	if err != nil {
		return nil, err
	}
	return point.MarshalBinary()
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
