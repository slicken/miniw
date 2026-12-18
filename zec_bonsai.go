package main

import (
	"encoding/binary"
	"errors"
	"runtime"
	"sync"

	"github.com/gtank/blake2/blake2b"
	"github.com/gtank/blake2/blake2s"
)

const (
	bonsaiZipNumber = 333
	bonsaiCoinType  = 133
	bonsaiScheme    = 1
	bonsaiRegular   = 0
	bonsaiNode      = 20
	bonsaiChains    = 53
	bonsaiLive      = 9
	bonsaiTopHeight = 16
	bonsaiLayer     = 2
)

// bonsaiParamHash is BLAKE2b-512 of the ZIP 274 parameter block. It separates this
// revision's secret seeds from any later revision of the scheme.
var bonsaiParamHash = func() []byte {
	block := bonsaiParameterBlock()
	if len(block) != 171 {
		panic("bonsai parameter block changed size")
	}
	sum, err := blake2bPersonal(nil, 64, block)
	if err != nil {
		panic(err)
	}
	return sum
}()

// zcashBonsaiAddress is the account-0 external Bonsai receiver at key index 0.
// ZIP 333 derives it from the seed, and ZIP 273 encodes it as a Revision 2 tu address
// whose only receiver is the post-quantum script commitment.
func zcashBonsaiAddress(seed []byte) (string, error) {
	cryptovalue, err := zip32Cryptovalue(
		[]byte("Zcash PQ transparent keys"),
		seed,
		bonsaiZipNumber,
		[]uint32{bonsaiCoinType, 0, 0, 0},
		[]byte{bonsaiScheme, bonsaiRegular},
	)
	if err != nil {
		return "", err
	}
	publicKey := bonsaiPublicKey(cryptovalue[:40], cryptovalue[40:60])
	script := make([]byte, 0, 42)
	script = append(script, 0x28)
	script = append(script, publicKey...)
	script = append(script, 0xba)
	commitment, err := blake2bPersonal([]byte("ZcashIP273Script"), 32, script)
	if err != nil {
		return "", err
	}
	receiver := make([]byte, 0, 33)
	receiver = append(receiver, bonsaiScheme)
	receiver = append(receiver, commitment...)
	return encodeBonsaiAddress(receiver)
}

func encodeBonsaiAddress(receiver []byte) (string, error) {
	raw := appendReceiver(nil, 0x04, receiver)
	padding := make([]byte, 16)
	copy(padding, "tu")
	raw = append(raw, padding...)
	jumbled, err := f4Jumble(raw)
	if err != nil {
		return "", err
	}
	return bech32mEncode("tu", jumbled)
}

func bonsaiPublicKey(secret, publicSeed []byte) []byte {
	skSeed := bonsaiSecret(secret, 0)
	skPrf := bonsaiSecret(secret, 1)
	root := bonsaiRegularRoot(skSeed, skPrf, publicSeed)
	publicKey := make([]byte, 0, 40)
	publicKey = append(publicKey, publicSeed...)
	return append(publicKey, root...)
}

func bonsaiSecret(secret []byte, role byte) []byte {
	msg := make([]byte, 0, 66)
	msg = append(msg, bonsaiRegular, role)
	msg = append(msg, bonsaiParamHash...)
	return keyedBlake2b20(secret, nil, msg)
}

func bonsaiRegularRoot(skSeed, skPrf, publicSeed []byte) []byte {
	leaves := make([][]byte, 1<<bonsaiLive)
	workers := runtime.NumCPU()
	if workers > len(leaves) {
		workers = len(leaves)
	}
	var wg sync.WaitGroup
	chunk := (len(leaves) + workers - 1) / workers
	for start := 0; start < len(leaves); start += chunk {
		end := start + chunk
		if end > len(leaves) {
			end = len(leaves)
		}
		wg.Add(1)
		go func(start, end int) {
			defer wg.Done()
			for leaf := start; leaf < end; leaf++ {
				leaves[leaf] = bonsaiWotsPublic(skSeed, publicSeed, uint32(leaf))
			}
		}(start, end)
	}
	wg.Wait()

	level := leaves
	for height := uint32(1); height <= bonsaiLive; height++ {
		next := make([][]byte, len(level)/2)
		for i := range next {
			next[i] = bonsaiH(publicSeed, height, uint32(i), level[2*i], level[2*i+1])
		}
		level = next
	}
	node := level[0]
	for height := uint32(bonsaiLive); height < bonsaiTopHeight; height++ {
		sibling := bonsaiDerivedSibling(skPrf, publicSeed, height)
		node = bonsaiH(publicSeed, height+1, 0, node, sibling)
	}
	return node
}

func bonsaiWotsPublic(skSeed, publicSeed []byte, leaf uint32) []byte {
	ends := make([]byte, bonsaiChains*bonsaiNode)
	for chain := uint32(0); chain < bonsaiChains; chain++ {
		node := bonsaiF(publicSeed, bonsaiAddr(5, leaf, chain, 0), skSeed)
		for step := uint32(0); step < 7; step++ {
			node = bonsaiF(publicSeed, bonsaiAddr(0, leaf, chain, step), node)
		}
		copy(ends[chain*bonsaiNode:], node)
	}
	return bonsaiT(publicSeed, bonsaiAddr(1, leaf, 0, 0), ends)
}

func bonsaiDerivedSibling(skPrf, publicSeed []byte, height uint32) []byte {
	msg := make([]byte, 0, 42)
	msg = append(msg, publicSeed...)
	msg = append(msg, bonsaiAddr(2, 0, height, 1)...)
	return keyedBlake2b20(skPrf, []byte("ZPQPRNv1"), msg)
}

func bonsaiF(publicSeed, addr, value []byte) []byte {
	var buf [106]byte
	copy(buf[:20], publicSeed)
	copy(buf[64:86], addr)
	copy(buf[86:], value)
	return blake2s20(buf[:])
}

func bonsaiH(publicSeed []byte, height, index uint32, left, right []byte) []byte {
	var buf [126]byte
	copy(buf[:20], publicSeed)
	copy(buf[64:86], bonsaiAddr(2, 0, height, index))
	copy(buf[86:106], left)
	copy(buf[106:], right)
	return blake2s20(buf[:])
}

func bonsaiT(publicSeed, addr, nodes []byte) []byte {
	buf := make([]byte, 150+len(nodes))
	copy(buf[:20], publicSeed)
	copy(buf[128:150], addr)
	copy(buf[150:], nodes)
	sum := keyedBlake2b(nil, nil, buf, 64)
	return sum[:bonsaiNode]
}

func bonsaiAddr(kind byte, w1, w2, w3 uint32) []byte {
	addr := make([]byte, 22)
	addr[0] = bonsaiLayer
	addr[9] = kind
	binary.BigEndian.PutUint32(addr[10:14], w1)
	binary.BigEndian.PutUint32(addr[14:18], w2)
	binary.BigEndian.PutUint32(addr[18:22], w3)
	return addr
}

func blake2s20(msg []byte) []byte {
	h, err := blake2s.NewDigest(nil, nil, nil, 32)
	if err != nil {
		panic(err)
	}
	_, _ = h.Write(msg)
	return h.Sum(nil)[:bonsaiNode]
}

func keyedBlake2b20(key, person, msg []byte) []byte {
	return keyedBlake2b(key, person, msg, 64)[:bonsaiNode]
}

func keyedBlake2b(key, person, msg []byte, size int) []byte {
	h, err := blake2b.NewDigest(key, nil, person, size)
	if err != nil {
		panic(err)
	}
	_, _ = h.Write(msg)
	return h.Sum(nil)
}

func bonsaiParameterBlock() []byte {
	var buf []byte
	put := func(v uint32) {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], v)
		buf = append(buf, b[:]...)
	}
	label := func(b []byte) {
		put(uint32(len(b)))
		buf = append(buf, b...)
	}
	pad16 := func(s string) []byte {
		out := make([]byte, 16)
		copy(out, s)
		return out
	}
	put(20)
	put(18)
	put(10)
	put(0)
	put(3)
	put(8)
	put(7)
	put(8)
	put(7)
	put(16)
	put(9)
	put(3)
	put(53)
	put(232)
	put(1)
	put(4)
	label(pad16("ZPQMSGv1"))
	label(pad16("ZPQDGSv1"))
	label(pad16("ZPQRNDv1"))
	label([]byte("ZPQWOTv1"))
	label(pad16("ZPQPRNv1"))
	label([]byte("BLAKE2s-256"))
	return buf
}

// zip32Cryptovalue is the 64-byte registered cryptovalue at
// m / zip' / path[0]' / ... / (path[n]', tag). Every index is hardened.
func zip32Cryptovalue(context, seed []byte, zipNumber uint16, path []uint32, tag []byte) ([]byte, error) {
	if len(context) == 0 || len(context) > 252 {
		return nil, errors.New("invalid zip 32 context")
	}
	if len(seed) < 32 || len(seed) > 252 {
		return nil, errors.New("invalid zip 32 seed")
	}
	if len(path) == 0 {
		return nil, errors.New("empty zip 32 path")
	}

	ikm := make([]byte, 0, 2+len(context)+len(seed))
	ikm = append(ikm, byte(len(context)))
	ikm = append(ikm, context...)
	ikm = append(ikm, byte(len(seed)))
	ikm = append(ikm, seed...)
	master, err := blake2bPersonal([]byte("ZIPRegistered_KD"), 64, ikm)
	if err != nil {
		return nil, err
	}
	sk, chain := master[:32], master[32:]
	sk, chain = zip32Child(sk, chain, hardened(uint32(zipNumber)), nil)
	for _, index := range path[:len(path)-1] {
		sk, chain = zip32Child(sk, chain, hardened(index), nil)
	}
	return zip32Expand(chain, sk, hardened(path[len(path)-1]), 1, tag), nil
}

func zip32Child(sk, chain []byte, index uint32, tag []byte) ([]byte, []byte) {
	out := zip32Expand(chain, sk, index, 0, tag)
	return out[:32], out[32:]
}

func zip32Expand(chain, sk []byte, index uint32, lead byte, tag []byte) []byte {
	body := make([]byte, 0, 1+32+4+1+len(tag))
	body = append(body, 0xAC)
	body = append(body, sk...)
	var encoded [4]byte
	binary.LittleEndian.PutUint32(encoded[:], index)
	body = append(body, encoded[:]...)
	if lead != 0 || len(tag) != 0 {
		body = append(body, lead)
		body = append(body, tag...)
	}
	return prfExpand(chain, body)
}
