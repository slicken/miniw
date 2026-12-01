package main

import (
	"encoding/binary"
	"errors"
	"math/big"
	"sync"

	"github.com/capitalone/fpe/ff1"
	"github.com/gtank/zech32"
)

// Orchard (ZIP 32) and unified addresses (ZIP 316). Pallas is y^2 = x^3 + 5.

const (
	orchardCommitDomain = "z.cash:Orchard-CommitIvk"
	orchardExtSKHRP     = "secret-orchard-extsk-main"
	bech32mConst        = 0x2bc830a3
	bech32Charset       = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
)

var (
	pallasP    *big.Int
	pallasR    *big.Int
	pallasIsoA *big.Int
	pallasIsoB *big.Int
	pallasIsoZ *big.Int
	pallasIso  [13]*big.Int
	pallasQ    *big.Int
	pallasS    uint
	pallasZ    *big.Int

	groupHashCache sync.Map
	orchardGenOnce sync.Once
	orchardSpend   *ppoint
	orchardGenErr  error
)

func init() {
	pallasP = mustInt("40000000000000000000000000000000224698fc094cf91b992d30ed00000001", 16)
	pallasR = mustInt("40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001", 16)
	pallasIsoA = mustInt("18354a2eb0ea8c9c49be2d7258370742b74134581a27a59f92bb4b0b657a014b", 16)
	pallasIsoB = big.NewInt(1265)
	pallasIsoZ = new(big.Int).Sub(pallasP, big.NewInt(13))
	coeffs := []string{
		"0e38e38e38e38e38e38e38e38e38e38e4081775473d8375b775f6034aaaaaaab",
		"3509afd51872d88e267c7ffa51cf412a0f93b82ee4b994958cf863b02814fb76",
		"17329b9ec525375398c7d7ac3d98fd13380af066cfeb6d690eb64faef37ea4f7",
		"1c71c71c71c71c71c71c71c71c71c71c8102eea8e7b06eb6eebec06955555580",
		"1d572e7ddc099cff5a607fcce0494a799c434ac1c96b6980c47f2ab668bcd71f",
		"325669becaecd5d11d13bf2a7f22b105b4abf9fb9a1fc81c2aa3af1eae5b6604",
		"1a12f684bda12f684bda12f684bda12f7642b01ad461bad25ad985b5e38e38e4",
		"1a84d7ea8c396c47133e3ffd28e7a09507c9dc17725cca4ac67c31d8140a7dbb",
		"3fb98ff0d2ddcadd303216cce1db9ff11765e924f745937802e2be87d225b234",
		"025ed097b425ed097b425ed097b425ed0ac03e8e134eb3e493e53ab371c71c4f",
		"0c02c5bcca0e6b7f0790bfb3506defb65941a3a4a97aa1b35a28279b1d1b42ae",
		"17033d3c60c68173573b3d7f7d681310d976bbfabbc5661d4d90ab820b12320a",
		"40000000000000000000000000000000224698fc094cf91b992d30ecfffffde5",
	}
	for i, coeff := range coeffs {
		pallasIso[i] = mustInt(coeff, 16)
	}
	initTonelli()
}

func initTonelli() {
	q := new(big.Int).Sub(pallasP, big.NewInt(1))
	var s uint
	for q.Bit(0) == 0 {
		q.Rsh(q, 1)
		s++
	}
	pallasQ = q
	pallasS = s

	exp := new(big.Int).Rsh(new(big.Int).Sub(pallasP, big.NewInt(1)), 1)
	z := big.NewInt(2)
	for {
		leg := new(big.Int).Exp(z, exp, pallasP)
		if leg.Cmp(big.NewInt(1)) != 0 {
			pallasZ = new(big.Int).Set(z)
			return
		}
		z.Add(z, big.NewInt(1))
	}
}

type ppoint struct {
	inf bool
	x   *big.Int
	y   *big.Int
}

func (p *ppoint) copy() *ppoint {
	if p.inf {
		return &ppoint{inf: true}
	}
	return &ppoint{x: new(big.Int).Set(p.x), y: new(big.Int).Set(p.y)}
}

func feAdd(a, b *big.Int) *big.Int {
	return new(big.Int).Mod(new(big.Int).Add(a, b), pallasP)
}

func feSub(a, b *big.Int) *big.Int {
	return new(big.Int).Mod(new(big.Int).Sub(a, b), pallasP)
}

func feMul(a, b *big.Int) *big.Int {
	return new(big.Int).Mod(new(big.Int).Mul(a, b), pallasP)
}

func feInv(a *big.Int) *big.Int {
	return new(big.Int).ModInverse(new(big.Int).Set(a), pallasP)
}

func feNeg(a *big.Int) *big.Int {
	return feSub(big.NewInt(0), a)
}

func feSqrt(a *big.Int) (*big.Int, bool) {
	a = new(big.Int).Mod(new(big.Int).Set(a), pallasP)
	if a.Sign() == 0 {
		return big.NewInt(0), true
	}
	legExp := new(big.Int).Rsh(new(big.Int).Sub(pallasP, big.NewInt(1)), 1)
	if new(big.Int).Exp(a, legExp, pallasP).Cmp(big.NewInt(1)) != 0 {
		return nil, false
	}

	m := pallasS
	c := new(big.Int).Exp(pallasZ, pallasQ, pallasP)
	rExp := new(big.Int).Rsh(new(big.Int).Add(pallasQ, big.NewInt(1)), 1)
	r := new(big.Int).Exp(a, rExp, pallasP)
	t := new(big.Int).Exp(a, pallasQ, pallasP)
	for {
		if t.Cmp(big.NewInt(1)) == 0 {
			return r, true
		}
		i := uint(1)
		tt := new(big.Int).Exp(t, big.NewInt(2), pallasP)
		for tt.Cmp(big.NewInt(1)) != 0 {
			i++
			if i >= m {
				return nil, false
			}
			tt.Exp(tt, big.NewInt(2), pallasP)
		}
		b := new(big.Int).Exp(c, new(big.Int).Lsh(big.NewInt(1), m-i-1), pallasP)
		r = feMul(r, b)
		b2 := feMul(b, b)
		t = feMul(t, b2)
		c = b2
		m = i
	}
}

func (p *ppoint) onPallas() bool {
	if p.inf {
		return true
	}
	y2 := feMul(p.y, p.y)
	x2 := feMul(p.x, p.x)
	rhs := feAdd(feMul(x2, p.x), big.NewInt(5))
	return y2.Cmp(rhs) == 0
}

func (p *ppoint) add(q *ppoint) *ppoint {
	if p.inf {
		return q.copy()
	}
	if q.inf {
		return p.copy()
	}
	if p.x.Cmp(q.x) == 0 {
		if p.y.Cmp(q.y) != 0 {
			return &ppoint{inf: true}
		}
		return p.double()
	}
	lam := feMul(feSub(q.y, p.y), feInv(feSub(q.x, p.x)))
	x3 := feSub(feSub(feMul(lam, lam), p.x), q.x)
	y3 := feSub(feMul(lam, feSub(p.x, x3)), p.y)
	return &ppoint{x: x3, y: y3}
}

func (p *ppoint) double() *ppoint {
	if p.inf || p.y.Sign() == 0 {
		return &ppoint{inf: true}
	}
	lam := feMul(feMul(big.NewInt(3), feMul(p.x, p.x)), feInv(feMul(big.NewInt(2), p.y)))
	x3 := feSub(feMul(lam, lam), feMul(big.NewInt(2), p.x))
	y3 := feSub(feMul(lam, feSub(p.x, x3)), p.y)
	return &ppoint{x: x3, y: y3}
}

func (p *ppoint) mul(k *big.Int) *ppoint {
	k = new(big.Int).Mod(new(big.Int).Set(k), pallasR)
	acc := &ppoint{inf: true}
	for i := k.BitLen() - 1; i >= 0; i-- {
		acc = acc.double()
		if k.Bit(i) == 1 {
			acc = acc.add(p)
		}
	}
	return acc
}

func (p *ppoint) compress() []byte {
	out := intToLE32(p.x)
	if p.y.Bit(0) == 1 {
		out[31] |= 0x80
	}
	return out
}

// incompleteAdd is the Sinsemilla adder. Equal x-coordinates are exceptional.
func incompleteAdd(p, q *ppoint) (*ppoint, error) {
	if p.inf || q.inf || p.x.Cmp(q.x) == 0 {
		return nil, errors.New("invalid orchard addition")
	}
	return p.add(q), nil
}

func mapToCurve(u *big.Int) (*ppoint, error) {
	zuu := feMul(pallasIsoZ, feMul(u, u))
	ta := feAdd(feMul(zuu, zuu), zuu)
	x1num := feMul(pallasIsoB, feAdd(ta, big.NewInt(1)))
	var xdiv *big.Int
	if ta.Sign() == 0 {
		xdiv = feMul(pallasIsoA, pallasIsoZ)
	} else {
		xdiv = feMul(pallasIsoA, feNeg(ta))
	}
	if xdiv.Sign() == 0 {
		return nil, errors.New("invalid orchard map")
	}
	xdiv2 := feMul(xdiv, xdiv)
	xdiv3 := feMul(xdiv2, xdiv)
	gx1 := feMul(feAdd(feMul(feAdd(feMul(x1num, x1num), feMul(pallasIsoA, xdiv2)), x1num), feMul(pallasIsoB, xdiv3)), feInv(xdiv3))
	xnum := feMul(zuu, x1num)
	if _, ok := feSqrt(gx1); ok {
		xnum = x1num
	}
	x := feMul(xnum, feInv(xdiv))
	x2 := feMul(x, x)
	gx := feAdd(feMul(feAdd(x2, pallasIsoA), x), pallasIsoB)
	y, ok := feSqrt(gx)
	if !ok {
		return nil, errors.New("invalid orchard map")
	}
	if u.Bit(0) != y.Bit(0) {
		y = feNeg(y)
	}
	return &ppoint{x: x, y: y}, nil
}

func isoMap(p *ppoint) (*ppoint, error) {
	if p.inf {
		return &ppoint{inf: true}, nil
	}
	x, y := p.x, p.y
	x2 := feMul(x, x)
	x3 := feMul(x2, x)
	c := pallasIso
	numX := feAdd(feAdd(feAdd(feMul(c[0], x3), feMul(c[1], x2)), feMul(c[2], x)), c[3])
	denX := feAdd(feAdd(x2, feMul(c[4], x)), c[5])
	numY := feAdd(feAdd(feAdd(feMul(c[6], x3), feMul(c[7], x2)), feMul(c[8], x)), c[9])
	denY := feAdd(feAdd(feAdd(x3, feMul(c[10], x2)), feMul(c[11], x)), c[12])
	if denX.Sign() == 0 || denY.Sign() == 0 {
		return nil, errors.New("invalid orchard isogeny")
	}
	out := &ppoint{
		x: feMul(numX, feInv(denX)),
		y: feMul(y, feMul(numY, feInv(denY))),
	}
	if !out.onPallas() {
		return nil, errors.New("orchard isogeny left the curve")
	}
	return out, nil
}

func hashToField(msg, dst []byte) (*big.Int, *big.Int, error) {
	dstPrime := append(append([]byte{}, dst...), byte(len(dst)))
	msgPrime := make([]byte, 0, 128+len(msg)+3+len(dstPrime))
	msgPrime = append(msgPrime, make([]byte, 128)...)
	msgPrime = append(msgPrime, msg...)
	msgPrime = append(msgPrime, 0x00, 0x80, 0x00)
	msgPrime = append(msgPrime, dstPrime...)

	zeros := make([]byte, 16)
	b0, err := blake2bPersonal(zeros, 64, msgPrime)
	if err != nil {
		return nil, nil, err
	}
	b1, err := blake2bPersonal(zeros, 64, append(append(append([]byte{}, b0...), 1), dstPrime...))
	if err != nil {
		return nil, nil, err
	}
	mixed := make([]byte, 64)
	for i := range mixed {
		mixed[i] = b0[i] ^ b1[i]
	}
	b2, err := blake2bPersonal(zeros, 64, append(append(mixed, 2), dstPrime...))
	if err != nil {
		return nil, nil, err
	}
	u0 := new(big.Int).Mod(new(big.Int).SetBytes(b1), pallasP)
	u1 := new(big.Int).Mod(new(big.Int).SetBytes(b2), pallasP)
	return u0, u1, nil
}

func groupHashP(domain, msg []byte) (*ppoint, error) {
	key := string(domain) + "\x00" + string(msg)
	if cached, ok := groupHashCache.Load(key); ok {
		return cached.(*ppoint).copy(), nil
	}

	dst := make([]byte, 0, len(domain)+40)
	dst = append(dst, domain...)
	dst = append(dst, '-')
	dst = append(dst, "pallas_XMD:BLAKE2b_SSWU_RO_"...)
	u0, u1, err := hashToField(msg, dst)
	if err != nil {
		return nil, err
	}
	p0, err := mapToCurve(u0)
	if err != nil {
		return nil, err
	}
	p1, err := mapToCurve(u1)
	if err != nil {
		return nil, err
	}
	mapped, err := isoMap(p0.add(p1))
	if err != nil {
		return nil, err
	}
	groupHashCache.Store(key, mapped.copy())
	return mapped, nil
}

func orchardGenerator() (*ppoint, error) {
	orchardGenOnce.Do(func() {
		orchardSpend, orchardGenErr = groupHashP([]byte("z.cash:Orchard"), []byte("G"))
	})
	if orchardGenErr != nil {
		return nil, orchardGenErr
	}
	return orchardSpend, nil
}

func sinsemillaPoint(domain string, ak, nk *big.Int) (*ppoint, error) {
	acc, err := groupHashP([]byte("z.cash:SinsemillaQ"), []byte(domain))
	if err != nil {
		return nil, err
	}
	for i := 0; i < 51; i++ {
		word := 0
		for bit := 0; bit < 10; bit++ {
			index := i*10 + bit
			var on uint
			if index < 255 {
				on = ak.Bit(index)
			} else {
				on = nk.Bit(index - 255)
			}
			if on == 1 {
				word |= 1 << uint(bit)
			}
		}
		var idx [4]byte
		binary.LittleEndian.PutUint32(idx[:], uint32(word))
		s, err := groupHashP([]byte("z.cash:SinsemillaS"), idx[:])
		if err != nil {
			return nil, err
		}
		sum, err := incompleteAdd(acc, s)
		if err != nil {
			return nil, err
		}
		acc, err = incompleteAdd(sum, acc)
		if err != nil {
			return nil, err
		}
	}
	return acc, nil
}

type orchardFVK struct {
	ak   *big.Int
	nk   *big.Int
	rivk *big.Int
	ivk  *big.Int
	dk   [32]byte
}

func (k *orchardKey) fvk() (*orchardFVK, error) {
	gen, err := orchardGenerator()
	if err != nil {
		return nil, err
	}
	ask := leToMod(prfExpand(k.sk[:], []byte{0x06}), pallasR)
	if ask.Sign() == 0 {
		return nil, errors.New("invalid orchard spend key")
	}
	akPoint := gen.mul(ask)
	if akPoint.inf {
		return nil, errors.New("invalid orchard validating key")
	}
	fvk := &orchardFVK{
		ak:   akPoint.x,
		nk:   leToMod(prfExpand(k.sk[:], []byte{0x07}), pallasP),
		rivk: leToMod(prfExpand(k.sk[:], []byte{0x08}), pallasR),
	}
	return fvk, nil
}

func (f *orchardFVK) commit() error {
	base, err := sinsemillaPoint(orchardCommitDomain+"-M", f.ak, f.nk)
	if err != nil {
		return err
	}
	random, err := groupHashP([]byte(orchardCommitDomain+"-r"), nil)
	if err != nil {
		return err
	}
	point := base.add(random.mul(f.rivk))
	if point.inf || point.x.Sign() == 0 {
		return errors.New("invalid orchard incoming viewing key")
	}
	f.ivk = point.x

	body := append([]byte{0x82}, intToLE32(f.ak)...)
	body = append(body, intToLE32(f.nk)...)
	expanded := prfExpand(intToLE32(f.rivk), body)
	copy(f.dk[:], expanded[:32])
	return nil
}

func (k *orchardKey) fvkTag() ([4]byte, error) {
	var tag [4]byte
	fvk, err := k.fvk()
	if err != nil {
		return tag, err
	}
	raw := append(intToLE32(fvk.ak), intToLE32(fvk.nk)...)
	raw = append(raw, intToLE32(fvk.rivk)...)
	sum, err := blake2bPersonal([]byte("ZcashOrchardFVFP"), 32, raw)
	if err != nil {
		return tag, err
	}
	copy(tag[:], sum[:4])
	return tag, nil
}

type orchardKey struct {
	depth      uint8
	parentTag  [4]byte
	childIndex uint32
	chain      [32]byte
	sk         [32]byte
}

func orchardMaster(seed []byte) (*orchardKey, error) {
	sum, err := blake2bPersonal([]byte("ZcashIP32Orchard"), 64, seed)
	if err != nil {
		return nil, err
	}
	key := &orchardKey{}
	copy(key.sk[:], sum[:32])
	copy(key.chain[:], sum[32:])
	return key, nil
}

func (k *orchardKey) derive(index uint32) *orchardKey {
	buf := make([]byte, 1+32+4)
	buf[0] = 0x81
	copy(buf[1:33], k.sk[:])
	binary.LittleEndian.PutUint32(buf[33:], index)
	sum := prfExpand(k.chain[:], buf)
	child := &orchardKey{depth: k.depth + 1, childIndex: index}
	copy(child.sk[:], sum[:32])
	copy(child.chain[:], sum[32:])
	return child
}

func orchardAccountKey(seed []byte, account uint32) (*orchardKey, error) {
	key, err := orchardMaster(seed)
	if err != nil {
		return nil, err
	}
	key = key.derive(hardened(32))
	key = key.derive(hardened(133))
	tag, err := key.fvkTag()
	if err != nil {
		return nil, err
	}
	key = key.derive(hardened(account))
	key.parentTag = tag
	return key, nil
}

func (k *orchardKey) rawAddress(index uint64) ([]byte, error) {
	fvk, err := k.fvk()
	if err != nil {
		return nil, err
	}
	if err := fvk.commit(); err != nil {
		return nil, err
	}
	cipher, err := ff1.NewCipher(2, 0, fvk.dk[:], []byte{})
	if err != nil {
		return nil, err
	}
	diversifier, err := saplingDiversifier(cipher, index)
	if err != nil {
		return nil, err
	}
	base, err := groupHashP([]byte("z.cash:Orchard-gd"), diversifier)
	if err != nil {
		return nil, err
	}
	if base.inf {
		base, err = groupHashP([]byte("z.cash:Orchard-gd"), nil)
		if err != nil {
			return nil, err
		}
	}
	pk := base.mul(fvk.ivk)
	if pk.inf {
		return nil, errors.New("invalid orchard address")
	}
	raw := make([]byte, 0, 43)
	raw = append(raw, diversifier...)
	raw = append(raw, pk.compress()...)
	return raw, nil
}

func (k *orchardKey) encode() (string, error) {
	raw := make([]byte, 73)
	raw[0] = k.depth
	copy(raw[1:5], k.parentTag[:])
	binary.LittleEndian.PutUint32(raw[5:9], k.childIndex)
	copy(raw[9:41], k.chain[:])
	copy(raw[41:73], k.sk[:])
	return zcashBech32(orchardExtSKHRP, raw)
}

func encodeUnifiedAddress(p2pkh, saplingRaw, orchardRaw []byte) (string, error) {
	raw := make([]byte, 0, 128)
	if len(p2pkh) > 0 {
		raw = appendReceiver(raw, 0x00, p2pkh)
	}
	if len(saplingRaw) > 0 {
		raw = appendReceiver(raw, 0x02, saplingRaw)
	}
	if len(orchardRaw) > 0 {
		raw = appendReceiver(raw, 0x03, orchardRaw)
	}
	if len(raw) == 0 {
		return "", errors.New("unified address has no receivers")
	}
	padding := make([]byte, 16)
	padding[0] = 'u'
	raw = append(raw, padding...)
	jumbled, err := f4Jumble(raw)
	if err != nil {
		return "", err
	}
	return bech32mEncode("u", jumbled)
}

func appendReceiver(dst []byte, typecode byte, addr []byte) []byte {
	dst = append(dst, typecode, byte(len(addr)))
	return append(dst, addr...)
}

func f4Jumble(m []byte) ([]byte, error) {
	if len(m) < 38 {
		return nil, errors.New("unified encoding is too short")
	}
	left := 64
	if half := len(m) / 2; half < left {
		left = half
	}
	right := len(m) - left
	a := m[:left]
	b := m[left:]
	x := xorBytes(b, f4G(0, a, right))
	y := xorBytes(a, f4H(0, x, left))
	d := xorBytes(x, f4G(1, y, right))
	c := xorBytes(y, f4H(1, d, left))
	return append(c, d...), nil
}

func f4H(i byte, u []byte, n int) []byte {
	var person [16]byte
	copy(person[:], "UA_F4Jumble_H")
	person[13] = i
	sum, err := blake2bPersonal(person[:], n, u)
	if err != nil {
		panic(err)
	}
	return sum
}

func f4G(i byte, u []byte, n int) []byte {
	out := make([]byte, n)
	var person [16]byte
	copy(person[:], "UA_F4Jumble_G")
	person[13] = i
	for j, off := 0, 0; off < n; j++ {
		person[14] = byte(j)
		person[15] = byte(j >> 8)
		sum, err := blake2bPersonal(person[:], 64, u)
		if err != nil {
			panic(err)
		}
		take := n - off
		if take > 64 {
			take = 64
		}
		copy(out[off:], sum[:take])
		off += take
	}
	return out
}

func xorBytes(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func bech32mEncode(hrp string, data []byte) (string, error) {
	converted, err := zech32.ConvertBits(data, 8, 5, true)
	if err != nil {
		return "", err
	}
	checksum := bech32Checksum(hrp, converted, bech32mConst)
	combined := append(converted, checksum...)
	out := make([]byte, 0, len(hrp)+1+len(combined))
	out = append(out, hrp...)
	out = append(out, '1')
	for _, v := range combined {
		if int(v) >= len(bech32Charset) {
			return "", errors.New("invalid bech32m data")
		}
		out = append(out, bech32Charset[v])
	}
	return string(out), nil
}

func bech32Checksum(hrp string, data []byte, spec int) []byte {
	values := bech32HrpExpand(hrp)
	for _, b := range data {
		values = append(values, int(b))
	}
	values = append(values, 0, 0, 0, 0, 0, 0)
	polymod := bech32Polymod(values) ^ spec
	out := make([]byte, 6)
	for i := 0; i < 6; i++ {
		out[i] = byte((polymod >> uint(5*(5-i))) & 31)
	}
	return out
}

func bech32Polymod(values []int) int {
	gen := [...]int{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := 1
	for _, v := range values {
		b := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ v
		for i := 0; i < 5; i++ {
			if (b>>uint(i))&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func bech32HrpExpand(hrp string) []int {
	v := make([]int, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		v = append(v, int(hrp[i]>>5))
	}
	v = append(v, 0)
	for i := 0; i < len(hrp); i++ {
		v = append(v, int(hrp[i]&31))
	}
	return v
}
