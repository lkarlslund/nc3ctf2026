package main

// rc4 decrypts a GLCF version 2 payload. The key schedule matches the Mac
// loader exactly: a 256-entry swap table keyed modulo 16 with _BUILD_KEY.
func rc4(key, in []byte) []byte {
	s := make([]byte, 256)
	for i := range s {
		s[i] = byte(i)
	}
	j := byte(0)
	for i := 0; i < 256; i++ {
		j += s[i] + key[i%len(key)]
		s[i], s[j] = s[j], s[i]
	}
	out := make([]byte, len(in))
	i, j := byte(0), byte(0)
	for k := range in {
		i++
		j += s[i]
		s[i], s[j] = s[j], s[i]
		out[k] = in[k] ^ s[s[i]+s[j]]
	}
	return out
}
