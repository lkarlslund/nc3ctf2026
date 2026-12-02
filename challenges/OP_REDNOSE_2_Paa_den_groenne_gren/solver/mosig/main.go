// mosig dumps Mach-O load commands and slices out the embedded code signature.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"os"
)

func main() {
	path := flag.String("path", "challenges/OP_REDNOSE_2_Paa_den_groenne_gren/work/santa", "mach-o file")
	out := flag.String("out", "tmp/santa-signature.der", "where to write the embedded signature")
	flag.Parse()

	b, err := os.ReadFile(*path)
	if err != nil {
		fmt.Println("read:", err)
		return
	}
	var little = binary.LittleEndian
	magic := little.Uint32(b[0:4])
	off64 := magic == 0xfeedfacf
	var ncmds, sizeofcmds uint32
	var ptrSize = 8
	if off64 {
		ncmds = little.Uint32(b[16:20])
		sizeofcmds = little.Uint32(b[20:24])
	} else {
		ncmds = little.Uint32(b[12:16])
		sizeofcmds = little.Uint32(b[16:20])
		ptrSize = 4
	}
	fmt.Printf("magic=%#x 64=%v ncmds=%d sizeofcmds=%d\n", magic, off64, ncmds, sizeofcmds)
	p := 32
	if off64 {
		p = 32
	}
	for i := 0; i < int(ncmds); i++ {
		cmd := little.Uint32(b[p : p+4])
		size := little.Uint32(b[p+4 : p+8])
		name := lcName(cmd)
		extra := ""
		switch cmd {
		case 0x1d: // LC_CODE_SIGNATURE
			extra = fmt.Sprintf(" dataoff=%d datasize=%d", little.Uint32(b[p+8:p+12]), little.Uint32(b[p+12:p+16]))
			if err := os.WriteFile(*out, b[little.Uint32(b[p+8:p+12]):][:little.Uint32(b[p+12:p+16])], 0o644); err != nil {
				extra += " write:" + err.Error()
			} else {
				extra += " -> " + *out
			}
		case 0x2, 0x2b: // LC_SYMTAB, LC_DYSYMTAB
			extra = fmt.Sprintf(" symoff=%d nsyms=%d stroff=%d strsize=%d", little.Uint32(b[p+8:p+12]), little.Uint32(b[p+12:p+16]), little.Uint32(b[p+16:p+20]), little.Uint32(b[p+20:p+24]))
		case 0x80000022, 0x22: // LC_DYLD_INFO(_ONLY)
			extra = fmt.Sprintf(" rebase=%d/%d bind=%d/%d expo=%d/%d lazy=%d/%d",
				little.Uint32(b[p+8:p+12]), little.Uint32(b[p+12:p+16]),
				little.Uint32(b[p+16:p+20]), little.Uint32(b[p+20:p+24]),
				little.Uint32(b[p+24:p+28]), little.Uint32(b[p+28:p+32]),
				little.Uint32(b[p+32:p+36]), little.Uint32(b[p+36:p+40]))
		}
		fmt.Printf("%3d %-28s size=%-6d%s\n", i, name, size, extra)
		p += int(size)
	}
	_ = ptrSize
}

func lcName(c uint32) string {
	names := map[uint32]string{
		0x1: "LC_SEGMENT_32", 0x2: "LC_SYMTAB", 0x3: "LC_THREAD", 0x4: "LC_UNIXTHREAD",
		0x5: "LC_LOADFVMLIB", 0x6: "LC_IDFVMLIB", 0x7: "LC_IDENT", 0x8: "LC_FVMFILE",
		0xb: "LC_DYSYMTAB", 0xc: "LC_LOAD_DYLIB", 0xd: "LC_ID_DYLIB", 0xe: "LC_LOAD_DYLINKER",
		0xf: "LC_ID_DYLINKER", 0x10: "LC_PREBOUND_DYLIB", 0x11: "LC_ROUTINES",
		0x14: "LC_SUB_FRAMEWORK", 0x15: "LC_SUB_UMBRELLA", 0x16: "LC_SUB_CLIENT",
		0x17: "LC_SUB_LIBRARY", 0x18: "LC_TWOLEVEL_HINTS", 0x19: "LC_PREBIND_CKSUM",
		0x1a: "LC_LOAD_WEAK_DYLIB", 0x1c: "LC_SEGMENT_64", 0x1d: "LC_CODE_SIGNATURE",
		0x1e: "LC_SEGMENT_SPLIT_INFO", 0x1f: "LC_REEXPORT_DYLIB", 0x20: "LC_LAZY_LOAD_DYLIB",
		0x21: "LC_ENCRYPTION_INFO", 0x22: "LC_DYLD_INFO", 0x24: "LC_VERSION_MIN_MACOSX",
		0x25: "LC_VERSION_MIN_IPHONEOS", 0x26: "LC_FUNCTION_STARTS", 0x27: "LC_DYLD_ENVIRONMENT",
		0x28: "LC_MAIN", 0x29: "LC_DATA_IN_CODE", 0x2a: "LC_SOURCE_VERSION",
		0x2b: "LC_DYLIB_CODE_SIGN_DRS", 0x2c: "LC_BACKDEPLOYMENT", 0x2d: "LC_ENCRYPTION_INFO_64",
		0x2e: "LC_LINKER_OPTION", 0x2f: "LC_LINKER_OPTIMIZATION_HINT", 0x30: "LC_DYLD_EXPORTS_TRIE",
		0x31: "LC_DYLD_CHAINED_FIXUPS", 0x32: "LC_FILESET_ENTRY", 0x80000022: "LC_DYLD_INFO_ONLY",
		0x80000018: "LC_HAS_TLV_DESCRIPTORS", 0x80000028: "LC_MAIN2",
	}
	if n, ok := names[c]; ok {
		return n
	}
	return fmt.Sprintf("LC_%#x", c)
}
