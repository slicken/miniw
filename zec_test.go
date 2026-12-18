package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
)

func TestSaplingZIP32Vectors(t *testing.T) {
	seed := zip32Seed()

	master, err := saplingMaster(seed)
	if err != nil {
		t.Fatal(err)
	}

	assertBytes(t, "master chain", master.chain[:], reverseHex(t, "8e661820750d557e8b34733ebf7ecdfdf31c6d27724fb47aa372bf034b7c94d0"))
	assertBytes(t, "master ask", intToLE32(master.ask), reverseHex(t, "06257454c907f6510ba1c1830ebf60657760a8869ee968a2b93260d3930cc0b6"))
	assertBytes(t, "master nsk", intToLE32(master.nsk), reverseHex(t, "06ea21888a749fd38eb443d20a030abd2e6e997f5db4f984bd1f2f3be8ed0482"))
	assertBytes(t, "master ovk", master.ovk[:], reverseHex(t, "21fb4adfa42183848306ffb27719f27d76cf9bb81d023c93d4b9230389845839"))
	assertBytes(t, "master dk", master.dk[:], reverseHex(t, "72a196f93e8abc0935280ea2a96fa57d6024c9913e0f9fb3af96775bb77cc177"))

	_, diversifier, _, err := defaultSaplingDiversifier(master.dk[:])
	if err != nil {
		t.Fatal(err)
	}
	assertBytes(t, "master diversifier", diversifier, []byte{0xd8, 0x62, 0x1b, 0x98, 0x1c, 0xf3, 0x00, 0xe9, 0xd4, 0xcc, 0x89})

	child, err := master.derive(1)
	if err != nil {
		t.Fatal(err)
	}
	if child.depth != 1 {
		t.Fatalf("child depth = %d", child.depth)
	}
	assertBytes(t, "child parent tag", child.parentTag[:], leUint32(0x3a71c214))
	if child.childIndex != 1 {
		t.Fatalf("child index = %d", child.childIndex)
	}
	assertBytes(t, "child chain", child.chain[:], reverseHex(t, "e6bcda05678a43fad229334ef0b795a590e7c50590baf0d9b9031a690c114701"))
	assertBytes(t, "child ask", intToLE32(child.ask), reverseHex(t, "0c357a2655b4b8d761794095df5cb402d3ba4a428cf6a88e7c2816a597c12b28"))
	assertBytes(t, "child nsk", intToLE32(child.nsk), reverseHex(t, "01ba6bff1018fd4eac04da7e3f2c6be9c229e662c5c4d1d6fc1ecafd8829a3e7"))
	assertBytes(t, "child ovk", child.ovk[:], reverseHex(t, "7474a4c518551bd82f14a7f7365a8ffa403c50cfeffedf026ada8688fc81135f"))
	assertBytes(t, "child dk", child.dk[:], reverseHex(t, "dcb4c170d878510e96c4a74192d7eecde9c9912b00b99a12ec91d7a232e84de0"))

	_, diversifier, _, err = defaultSaplingDiversifier(child.dk[:])
	if err != nil {
		t.Fatal(err)
	}
	assertBytes(t, "child diversifier", diversifier, []byte{0x8b, 0x41, 0x38, 0x32, 0x0d, 0xfa, 0xfd, 0x7b, 0x39, 0x97, 0x81})

	hardenedChild, err := child.derive(2 | 0x80000000)
	if err != nil {
		t.Fatal(err)
	}
	assertBytes(t, "hardened parent tag", hardenedChild.parentTag[:], leUint32(0x079e99db))
	assertBytes(t, "hardened ask", intToLE32(hardenedChild.ask), reverseHex(t, "0dc6e4fe846bda925c82e632980434e17b51dac81fc4821fa71334ee3c11e88b"))
	assertBytes(t, "hardened dk", hardenedChild.dk[:], reverseHex(t, "377bb062dce7e0dcd8a0054d0ca4b4d1481b3710bfa1df12ca46ff9e9fa1eda3"))

	ak, nk, err := hardenedChild.viewingKeys()
	if err != nil {
		t.Fatal(err)
	}
	assertBytes(t, "hardened ak", ak, reverseHex(t, "4138cffdf7200e52d4e9f4384481b4a4c4d070493a5e401e4ffa850f5a92c5a6"))
	assertBytes(t, "hardened nk", nk, reverseHex(t, "11eee22577304f660cc036bc84b3fc88d1ec50ae8a4d657beb6b211659304e30"))
}

func TestZcashBlockHeightStaysBehindTip(t *testing.T) {
	// Block 3638573 carries header time 2026-12-03 16:53:04 UTC.
	at := time.Date(2026, 12, 3, 16, 53, 4, 0, time.UTC)
	got := zcashBlockHeight(at)
	const observed = 3_638_573
	if got >= observed {
		t.Fatalf("height %d is not behind block %d", got, observed)
	}
	elapsed := at.Sub(zcashNU7Time)
	want := zcashNU7Height + uint64(elapsed/zcashNU7Spacing) - uint64(zcashHeightMargin/zcashNU7Spacing)
	if got != want {
		t.Fatalf("height %d, want %d", got, want)
	}

	atNU7 := zcashBlockHeight(zcashNU7Time)
	if atNU7 != zcashNU7Height-uint64(zcashHeightMargin/zcashNU7Spacing) {
		t.Fatalf("activation height %d", atNU7)
	}

	before := zcashNU7Time.Add(-time.Hour)
	gap := zcashNU7Time.Sub(before)
	blocks := uint64((gap + zcashPreNU7Spacing - 1) / zcashPreNU7Spacing)
	wantBefore := zcashNU7Height - blocks - uint64(zcashHeightMargin/zcashPreNU7Spacing)
	if zcashBlockHeight(before) != wantBefore {
		t.Fatalf("pre-NU7 height %d, want %d", zcashBlockHeight(before), wantBefore)
	}
	if zcashBlockHeight(before) >= zcashNU7Height {
		t.Fatal("pre-NU7 estimate reached the activation height")
	}
}

func TestZcashGenerateKeys(t *testing.T) {
	prevMnemonic := customMnemonic
	prevPath := customPath
	prevPrivate := customPrivate
	t.Cleanup(func() {
		customMnemonic = prevMnemonic
		customPath = prevPath
		customPrivate = prevPrivate
	})

	customMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	customPath = ""
	customPrivate = ""

	key, err := zcash{}.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(key.public, "t1") {
		t.Fatalf("transparent address %q", key.public)
	}
	if !strings.HasPrefix(key.bonsai, "tu1") || len(key.bonsai) != 91 {
		t.Fatalf("bonsai address %q", key.bonsai)
	}
	if !strings.HasPrefix(key.shielded, "zs1") {
		t.Fatalf("shielded address %q", key.shielded)
	}
	if !strings.HasPrefix(key.shieldedKey, "secret-extended-key-main1") {
		t.Fatalf("shielded key %q", key.shieldedKey)
	}
	if !strings.HasPrefix(key.unified, "u1") {
		t.Fatalf("unified address %q", key.unified)
	}
	if !strings.HasPrefix(key.unifiedKey, "secret-orchard-extsk-main1") {
		t.Fatalf("unified key %q", key.unifiedKey)
	}
	if key.derivationPath != zcashTransparentPath {
		t.Fatalf("derivation path %q", key.derivationPath)
	}

	customPrivate = key.private
	customMnemonic = ""
	imported, err := zcash{}.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	if imported.public != key.public {
		t.Fatalf("imported public %s, want %s", imported.public, key.public)
	}
	if imported.bonsai != "" {
		t.Fatal("transparent private key produced a bonsai address")
	}
	if imported.shielded != "" || imported.shieldedKey != "" {
		t.Fatal("transparent private key produced a shielded key")
	}
	if imported.unified != "" || imported.unifiedKey != "" {
		t.Fatal("transparent private key produced a unified key")
	}
}

func assertBytes(t *testing.T, name string, got, want []byte) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Errorf("%s\ngot  %x\nwant %x", name, got, want)
	}
}

func reverseHex(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	for i, j := 0, len(raw)-1; i < j; i, j = i+1, j-1 {
		raw[i], raw[j] = raw[j], raw[i]
	}
	return raw
}

func TestBonsaiMatchesReference(t *testing.T) {
	const wantHash = "edf0bd5e5b93b2839f6da2094599800ae7c964a6c3e366dc357a8a1d2bce8907b64afd357038e3baad5daeba66cb9a457399ce166d23bcb9a26c48f7df1a3e8a"
	if hex.EncodeToString(bonsaiParamHash) != wantHash {
		t.Fatalf("parameter hash %x", bonsaiParamHash)
	}

	secret := bytes.Repeat([]byte{1}, 40)
	publicSeed := bytes.Repeat([]byte{3}, 20)
	got := bonsaiPublicKey(secret, publicSeed)
	const wantPK = "0303030303030303030303030303030303030303d3272c23a83ec4d4870b9ff375be826a9ef5888d"
	if hex.EncodeToString(got) != wantPK {
		t.Fatalf("public key %x", got)
	}

	seed := bytes.Repeat([]byte{0x11}, 64)
	cryptovalue, err := zip32Cryptovalue(
		[]byte("Zcash PQ transparent keys"),
		seed,
		bonsaiZipNumber,
		[]uint32{bonsaiCoinType, 0, 0, 0},
		[]byte{bonsaiScheme, bonsaiRegular},
	)
	if err != nil {
		t.Fatal(err)
	}
	const wantCV = "51bcfd71a218ecef9ac0cd1d4617c07d9da51cd1ca9343815c7db574e1544e387467c0b21f5d712c9d858aa46fc71e731e2a3b40a78dca00e731b21c846669be"
	if hex.EncodeToString(cryptovalue) != wantCV {
		t.Fatalf("cryptovalue %x", cryptovalue)
	}
	derived := bonsaiPublicKey(cryptovalue[:40], cryptovalue[40:60])
	const wantDerived = "9d858aa46fc71e731e2a3b40a78dca00e731b21c1edf1a07b36f9d502963682fac9d72c0861dfd66"
	if hex.EncodeToString(derived) != wantDerived {
		t.Fatalf("derived public key %x", derived)
	}

	address, err := zcashBonsaiAddress(seed)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(address, "tu1") || len(address) != 91 {
		t.Fatalf("address %s", address)
	}
	receiver := decodeBonsaiReceiver(t, address)
	if receiver[0] != bonsaiScheme {
		t.Fatalf("scheme %d", receiver[0])
	}
	script := append([]byte{0x28}, derived...)
	script = append(script, 0xba)
	commitment, err := blake2bPersonal([]byte("ZcashIP273Script"), 32, script)
	if err != nil {
		t.Fatal(err)
	}
	assertBytes(t, "commitment", receiver[1:], commitment)
}

func decodeBonsaiReceiver(t *testing.T, address string) []byte {
	t.Helper()
	hrp, jumbled, err := bech32mDecode(address)
	if err != nil {
		t.Fatal(err)
	}
	if hrp != "tu" {
		t.Fatalf("address hrp %s", hrp)
	}
	raw, err := f4Unjumble(jumbled)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 16 || string(raw[len(raw)-16:len(raw)-14]) != "tu" {
		t.Fatal("tu padding missing")
	}
	for _, b := range raw[len(raw)-14:] {
		if b != 0 {
			t.Fatal("tu padding is not zero")
		}
	}
	body := raw[:len(raw)-16]
	if len(body) != 35 || body[0] != 0x04 || body[1] != 33 {
		t.Fatalf("receiver encoding %x", body)
	}
	return body[2:]
}

func TestUnifiedAddressEncoding(t *testing.T) {
	p2pkh := decodeHex(t, "7bb83570b8fae146e03c5331a020b1e0892f631d")
	sapling := decodeHex(t, "d8ef8293d26de832e7193f296ba1922d90f122c6135bc231eebd91efdb03b1a8606771cd4fd6480574d43e")
	got, err := encodeUnifiedAddress(p2pkh, sapling, nil)
	if err != nil {
		t.Fatal(err)
	}
	const want = "u1l8xunezsvhq8fgzfl7404m450nwnd76zshscn6nfys7vyz2ywyh4cc5daaq0c7q2su5lqfh23sp7fkf3kt27ve5948mzpfdvckzaect2jtte308mkwlycj2u0eac077wu70vqcetkxf"
	if got != want {
		t.Fatalf("unified address\n got %s\nwant %s", got, want)
	}
}

func TestDefaultUnifiedDiversifier(t *testing.T) {
	seed := make([]byte, 32)
	var found []byte
	var index uint64
	for n := byte(0); n < 64 && found == nil; n++ {
		seed[0] = n
		key, err := saplingAccount(seed, 0)
		if err != nil {
			t.Fatal(err)
		}
		got, _, _, err := defaultSaplingDiversifier(key.dk[:])
		if err != nil {
			t.Fatal(err)
		}
		if got != 0 {
			found = append([]byte(nil), seed...)
			index = got
		}
	}
	if found == nil {
		t.Fatal("no seed with a non-zero default diversifier")
	}

	shielded, err := saplingAccount(found, 0)
	if err != nil {
		t.Fatal(err)
	}
	orchard, err := orchardAccountKey(found, 0)
	if err != nil {
		t.Fatal(err)
	}
	p2pkh, saplingRaw, orchardRaw, err := zcashDefaultReceivers(found, shielded, orchard)
	if err != nil {
		t.Fatal(err)
	}

	_, atZero, err := shielded.rawAddress(0)
	if err != nil {
		t.Fatal(err)
	}
	if atZero {
		t.Fatal("diversifier 0 was valid")
	}
	_, wantSapling, err := shielded.firstRawAddress()
	if err != nil {
		t.Fatal(err)
	}
	assertBytes(t, "sapling receiver", saplingRaw, wantSapling)

	wantOrchard, err := orchard.rawAddress(0)
	if err != nil {
		t.Fatal(err)
	}
	assertBytes(t, "orchard receiver", orchardRaw, wantOrchard)

	wantP2PKH := zcashHash160(t, found, "m/44'/133'/0'/0/0")
	assertBytes(t, "transparent receiver", p2pkh, wantP2PKH)
	if bytes.Equal(orchardRaw, mustOrchard(t, orchard, index)) {
		t.Fatal("unified orchard receiver moved to the sapling diversifier")
	}
}

func mustOrchard(t *testing.T, key *orchardKey, index uint64) []byte {
	t.Helper()
	raw, err := key.rawAddress(index)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestUnifiedReceivers(t *testing.T) {
	seed := zip32Seed()
	got := zcashHash160(t, seed, "m/44'/133'/0'/0/0")
	assertBytes(t, "p2pkh", got, decodeHex(t, "7bb83570b8fae146e03c5331a020b1e0892f631d"))

	key, err := saplingAccount(seed, 0)
	if err != nil {
		t.Fatal(err)
	}
	raw, ok, err := key.rawAddress(0)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("sapling diversifier 0 was invalid")
	}
	assertBytes(t, "sapling", raw, decodeHex(t, "d8ef8293d26de832e7193f296ba1922d90f122c6135bc231eebd91efdb03b1a8606771cd4fd6480574d43e"))
}

func TestOrchardUnifiedAddress(t *testing.T) {
	seed := zip32Seed()
	p2pkh := zcashHash160(t, seed, "m/44'/133'/1'/0/3")
	assertBytes(t, "p2pkh", p2pkh, decodeHex(t, "cad268758c5e71493066446b98e71df9d1d6a5ca"))

	sapling, err := saplingAccount(seed, 1)
	if err != nil {
		t.Fatal(err)
	}
	saplingRaw, ok, err := sapling.rawAddress(3)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("sapling diversifier was invalid")
	}
	assertBytes(t, "sapling", saplingRaw, decodeHex(t, "9f6e0bf90a18fc0b9b83ae9f23ad4358648638482b5def8975635b66fd8a708335f9235a3186ec0f033f84"))

	orchard, err := orchardAccountKey(seed, 1)
	if err != nil {
		t.Fatal(err)
	}
	orchardRaw, err := orchard.rawAddress(3)
	if err != nil {
		t.Fatal(err)
	}
	assertBytes(t, "orchard", orchardRaw, decodeHex(t, "cecbe5e689a453a3fe10ccf7617e6c1fb382819d7fc9200a1f42092ac84a30378f8c1fb90dff71a6d5042d"))

	got, err := encodeUnifiedAddress(p2pkh, saplingRaw, orchardRaw)
	if err != nil {
		t.Fatal(err)
	}
	const want = "u1pg2aaph7jp8rpf6yhsza25722sg5fcn3vaca6ze27hqjw7jvvhhuxkpcg0ge9xh6drsgdkda8qjq5chpehkcpxf87rnjryjqwymdheptpvnljqqrjqzjwkc2ma6hcq666kgwfytxwac8eyex6ndgr6ezte66706e3vaqrd25dzvzkc69kw0jgywtd0cmq52q5lkw6uh7hyvzjse8ksx"
	if got != want {
		t.Fatalf("unified address\n got %s\nwant %s", got, want)
	}
}

func zip32Seed() []byte {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	return seed
}

func zcashHash160(t *testing.T, seed []byte, path string) []byte {
	t.Helper()
	child, err := deriveBIP32(seed, path)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, _ := btcec.PrivKeyFromBytes(child.Key)
	return btcutil.Hash160(privateKey.PubKey().SerializeCompressed())
}

func decodeHex(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func leUint32(n uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], n)
	return b[:]
}
