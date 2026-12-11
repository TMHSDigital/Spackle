package pwaudit

import (
	"encoding/binary"
	"math/bits"
	"unicode/utf16"
)

// ntHash is the NT hash of a password: MD4 of its UTF-16LE encoding. It
// is computed only for the candidate passwords the audit tries (the weak
// list, name variants, the empty password), to compare with the export.
func ntHash(password string) [16]byte {
	u := utf16.Encode([]rune(password))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return md4(b)
}

// md4 is RFC 1320. The standard library has no MD4, and NT hashes need it.
func md4(msg []byte) [16]byte {
	a0, b0, c0, d0 := uint32(0x67452301), uint32(0xefcdab89), uint32(0x98badcfe), uint32(0x10325476)
	ml := uint64(len(msg)) * 8
	msg = append(append([]byte{}, msg...), 0x80)
	for len(msg)%64 != 56 {
		msg = append(msg, 0)
	}
	var lenb [8]byte
	binary.LittleEndian.PutUint64(lenb[:], ml)
	msg = append(msg, lenb[:]...)
	f := func(x, y, z uint32) uint32 { return x&y | ^x&z }
	g := func(x, y, z uint32) uint32 { return x&y | x&z | y&z }
	h := func(x, y, z uint32) uint32 { return x ^ y ^ z }
	var x [16]uint32
	for off := 0; off < len(msg); off += 64 {
		for i := range x {
			x[i] = binary.LittleEndian.Uint32(msg[off+4*i:])
		}
		a, b, c, d := a0, b0, c0, d0
		r1 := [4]int{3, 7, 11, 19}
		for i := 0; i < 16; i++ {
			k := i
			s := r1[i%4]
			switch i % 4 {
			case 0:
				a = bits.RotateLeft32(a+f(b, c, d)+x[k], s)
			case 1:
				d = bits.RotateLeft32(d+f(a, b, c)+x[k], s)
			case 2:
				c = bits.RotateLeft32(c+f(d, a, b)+x[k], s)
			case 3:
				b = bits.RotateLeft32(b+f(c, d, a)+x[k], s)
			}
		}
		r2 := [4]int{3, 5, 9, 13}
		for i := 0; i < 16; i++ {
			k := (i%4)*4 + i/4
			s := r2[i%4]
			const c2 = 0x5a827999
			switch i % 4 {
			case 0:
				a = bits.RotateLeft32(a+g(b, c, d)+x[k]+c2, s)
			case 1:
				d = bits.RotateLeft32(d+g(a, b, c)+x[k]+c2, s)
			case 2:
				c = bits.RotateLeft32(c+g(d, a, b)+x[k]+c2, s)
			case 3:
				b = bits.RotateLeft32(b+g(c, d, a)+x[k]+c2, s)
			}
		}
		r3 := [4]int{3, 9, 11, 15}
		order := [16]int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}
		for i := 0; i < 16; i++ {
			k := order[i]
			s := r3[i%4]
			const c3 = 0x6ed9eba1
			switch i % 4 {
			case 0:
				a = bits.RotateLeft32(a+h(b, c, d)+x[k]+c3, s)
			case 1:
				d = bits.RotateLeft32(d+h(a, b, c)+x[k]+c3, s)
			case 2:
				c = bits.RotateLeft32(c+h(d, a, b)+x[k]+c3, s)
			case 3:
				b = bits.RotateLeft32(b+h(c, d, a)+x[k]+c3, s)
			}
		}
		a0 += a
		b0 += b
		c0 += c
		d0 += d
	}
	var out [16]byte
	binary.LittleEndian.PutUint32(out[0:], a0)
	binary.LittleEndian.PutUint32(out[4:], b0)
	binary.LittleEndian.PutUint32(out[8:], c0)
	binary.LittleEndian.PutUint32(out[12:], d0)
	return out
}
