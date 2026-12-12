package main

import "strings"

const srunAlphabet = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA"

func srunBase64(s string) string {
	b := []byte(s)
	out := strings.Builder{}
	for i := 0; i+2 < len(b); i += 3 {
		n := uint32(b[i])<<16 | uint32(b[i+1])<<8 | uint32(b[i+2])
		out.WriteByte(srunAlphabet[n>>18])
		out.WriteByte(srunAlphabet[(n>>12)&63])
		out.WriteByte(srunAlphabet[(n>>6)&63])
		out.WriteByte(srunAlphabet[n&63])
	}
	rem := len(b) % 3
	if rem != 0 {
		i := len(b) - rem
		if rem == 2 {
			// Include the second byte before emitting the second sextet.  The
			// low two bits of the first byte and the high four bits of the
			// second byte share this sextet; emitting it too early produces a
			// subtly different payload (and SRun replies with auth_info_error).
			n := uint32(b[i])<<16 | uint32(b[i+1])<<8
			out.WriteByte(srunAlphabet[n>>18])
			out.WriteByte(srunAlphabet[(n>>12)&63])
			out.WriteByte(srunAlphabet[(n>>6)&63])
			out.WriteByte('=')
		} else {
			n := uint32(b[i]) << 16
			out.WriteByte(srunAlphabet[n>>18])
			out.WriteByte(srunAlphabet[(n>>12)&63])
			out.WriteString("==")
		}
	}
	return out.String()
}

func xencode(message, key string) string {
	if message == "" {
		return ""
	}
	toWords := func(s string, includeLen bool) []uint32 {
		b := []byte(s)
		n := (len(b) + 3) / 4
		v := make([]uint32, n)
		for i, x := range b {
			v[i/4] |= uint32(x) << (8 * (i % 4))
		}
		if includeLen {
			v = append(v, uint32(len(b)))
		}
		return v
	}
	words := toWords(message, true)
	k := toWords(key, false)
	for len(k) < 4 {
		k = append(k, 0)
	}
	n := len(words) - 1
	var z, y, sum uint32
	z = words[n]
	const delta uint32 = 0x9e3779b9
	for rounds := 6 + 52/(n+1); rounds > 0; rounds-- {
		sum += delta
		e := (sum >> 2) & 3
		for p := 0; p < n; p++ {
			y = words[p+1]
			m := (z>>5 ^ y<<2) + ((y>>3 ^ z<<4) ^ (sum ^ y))
			m += k[(uint32(p)&3)^e] ^ z
			words[p] += m
			z = words[p]
		}
		y = words[0]
		m := (z>>5 ^ y<<2) + ((y>>3 ^ z<<4) ^ (sum ^ y))
		m += k[(uint32(n)&3)^e] ^ z
		words[n] += m
		z = words[n]
	}
	var out strings.Builder
	for _, w := range words {
		out.WriteByte(byte(w))
		out.WriteByte(byte(w >> 8))
		out.WriteByte(byte(w >> 16))
		out.WriteByte(byte(w >> 24))
	}
	return out.String()
}
