// Command glcf decrypts the GLCF config embedded in the OP REDNOSE payloads:
// AES-128-CBC with the IV in the blob header and the key shipped in the
// binary (a .rdata constant in gavekort.exe, __BUILD_KEY in the Mac santa).
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"flag"
	"fmt"
	"os"
)

func main() {
	path := flag.String("path", "", "payload to read (gavekort.exe or santa)")
	machoFlag := flag.Bool("macho", false, "read __glcfg and __BUILD_KEY instead of the PE resource")
	keyRVA := flag.Uint64("key", 0x5000, "RVA of the 16-byte AES key (PE only)")
	blobPath := flag.String("blob", "", "raw GLCF blob file, bypassing the container readers")
	keyHex := flag.String("keyhex", "", "16-byte AES key as hex, bypassing the container readers")
	out := flag.String("out", "", "write the decrypted config here")
	flag.Parse()

	var blob, key []byte
	var err error
	switch {
	case *blobPath != "":
		blob, err = os.ReadFile(*blobPath)
		if err != nil {
			fail(err)
		}
		key, err = decodeHex(*keyHex)
		if err != nil {
			fail(err)
		}
	default:
		data, rerr := os.ReadFile(*path)
		if rerr != nil {
			fail(rerr)
		}
		if *machoFlag {
			blob, key, err = readMachO(data)
		} else {
			blob, key, err = readPE(data, uint32(*keyRVA))
		}
		if err != nil {
			fail(err)
		}
	}

	if len(blob) < 26 {
		fail(fmt.Errorf("blob is only %d bytes", len(blob)))
	}
	if len(blob) < 10 {
		fail(fmt.Errorf("blob header is truncated"))
	}
	magic := string(blob[:4])
	if magic != "GLCF" {
		fail(fmt.Errorf("bad magic %q, expected GLCF", magic))
	}
	version := le16(blob[4:])
	payload := int(le32(blob[6:]))
	fmt.Printf("blob size=%d magic=%q version=%d payload=%d\n", len(blob), magic, version, payload)
	fmt.Printf("key=%x\n", key)
	if 10+payload > len(blob) {
		fail(fmt.Errorf("payload of %d bytes does not fit in %d", payload, len(blob)-10))
	}

	var plain []byte
	switch version {
	case 1:
		// Windows build: AES-128-CBC with a 16-byte IV after the header.
		iv := blob[10:26]
		plain = make([]byte, len(blob)-26)
		blk, err := aes.NewCipher(key)
		if err != nil {
			fail(err)
		}
		cipher.NewCBCDecrypter(blk, iv).CryptBlocks(plain, blob[26:])
	case 2:
		// Mac build: RC4 keyed with the same 16 bytes, ciphertext at +10.
		plain = rc4(key, blob[10:10+payload])
	default:
		fail(fmt.Errorf("unhandled GLCF version %d", version))
	}
	printTLVs(plain)

	if *out != "" {
		if err := os.WriteFile(*out, plain, 0o644); err != nil {
			fail(err)
		}
		fmt.Printf("\nwrote %s\n", *out)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

// printTLVs walks the config as records: a little-endian u16 type, a u16
// length, then the value.
func printTLVs(plain []byte) {
	names := map[uint16]string{
		1: "name", 2: "version", 3: "id", 4: "campaign", 5: "install",
		6: "pubkey", 7: "c2", 8: "field8", 9: "cmd",
	}
	for i := 0; i+4 <= len(plain); {
		typ := le16(plain[i:])
		size := int(le16(plain[i+2:]))
		if size <= 0 || i+4+size > len(plain) {
			break
		}
		val := plain[i+4 : i+4+size]
		label := names[typ]
		if label == "" {
			label = fmt.Sprintf("type%d", typ)
		}
		if size > 24 {
			fmt.Printf("%-9s (%d bytes) %x\n", label, size, val)
		} else {
			fmt.Printf("%-9s %q\n", label, string(val))
		}
		i += 4 + size
	}
}

func decodeHex(s string) ([]byte, error) {
	if len(s) != 32 {
		return nil, fmt.Errorf("keyhex must be 32 hex digits, got %d", len(s))
	}
	b := make([]byte, 16)
	for i := 0; i < 16; i++ {
		hi, err := hexDigit(s[2*i])
		if err != nil {
			return nil, err
		}
		lo, err := hexDigit(s[2*i+1])
		if err != nil {
			return nil, err
		}
		b[i] = hi<<4 | lo
	}
	return b, nil
}

func hexDigit(c byte) (byte, error) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', nil
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, nil
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, nil
	}
	return 0, fmt.Errorf("bad hex digit %q", string(c))
}

func le16(b []byte) uint16 { return uint16(b[0]) | uint16(b[1])<<8 }

func le32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func trimZeros(b []byte) []byte {
	for len(b) > 0 && b[len(b)-1] == 0 {
		b = b[:len(b)-1]
	}
	return b
}
