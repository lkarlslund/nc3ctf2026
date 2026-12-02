// Command stovle walks the extended-partition chain in the Støvledans disk image.
//
// The image is an MBR disk whose single partition is an extended (0x0f) partition.
// Each extended boot record carries a logical drive in entry 0 and the pointer to
// the next EBR in entry 1, and that pointer is relative to the partition start, so
// the "one long extended kæde" of the task text is that linked list. A shoe is good
// for støvledans when its own boot sector ends in 0x55 0xAA, i.e. it can boot.
//
// Usage: stovle [-json] <image>
package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
)

const sectorSize = 512

type entry struct {
	Boot     byte
	Type     byte
	StartLBA uint32
	Sectors  uint32
}

type shoe struct {
	Index   int    `json:"index"`
	EBR     int64  `json:"ebr"`
	Logical int64  `json:"logical"`
	Type    byte   `json:"type"`
	NextRel uint32 `json:"next_rel"`
	EBRBoot bool   `json:"ebr_boot"`
	Boot    bool   `json:"boot"`
	Label   string `json:"label"`
}

func readEntry(b []byte, sector, slot int) entry {
	o := sector*sectorSize + 446 + 16*slot
	return entry{
		Boot:     b[o],
		Type:     b[o+4],
		StartLBA: binary.LittleEndian.Uint32(b[o+8:]),
		Sectors:  binary.LittleEndian.Uint32(b[o+12:]),
	}
}

func bootable(b []byte, sector int64) bool {
	o := sector*sectorSize + 510
	return o+2 <= int64(len(b)) && b[o] == 0x55 && b[o+1] == 0xAA
}

// label keeps the printable run of a shoe sector: the shoes are tagged, and the tag
// is what identifies them in the writeup.
func label(b []byte, sector int64) string {
	o := sector * sectorSize
	var sb strings.Builder
	for _, c := range b[o : o+64] {
		if c >= 0x20 && c < 0x7f {
			sb.WriteByte(c)
		} else if sb.Len() > 0 {
			break
		}
	}
	return sb.String()
}

func main() {
	asJSON := flag.Bool("json", false, "emit the chain as JSON")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: stovle [-json] <image>")
		os.Exit(1)
	}
	b, err := os.ReadFile(flag.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, "read:", err)
		os.Exit(1)
	}

	mbr := readEntry(b, 0, 0)
	if mbr.Type != 0x0f && mbr.Type != 0x05 {
		fmt.Fprintf(os.Stderr, "partition 1 is type 0x%02x, expected an extended partition\n", mbr.Type)
		os.Exit(1)
	}
	partStart := int64(mbr.StartLBA)

	var chain []shoe
	seen := map[int64]bool{}
	sec := partStart
	for i := 0; !seen[sec] && sec*sectorSize+sectorSize <= int64(len(b)); i++ {
		seen[sec] = true
		drive := readEntry(b, int(sec), 0)
		next := readEntry(b, int(sec), 1)
		logical := sec + int64(drive.StartLBA)
		chain = append(chain, shoe{
			Index:   i,
			EBR:     sec,
			Logical: logical,
			Type:    drive.Type,
			NextRel: next.StartLBA,
			EBRBoot: bootable(b, sec),
			Boot:    drive.Boot == 0x80,
			Label:   label(b, logical),
		})
		if next.StartLBA == 0 {
			break
		}
		sec = partStart + int64(next.StartLBA)
	}

	good := 0
	bits := make([]byte, 0, len(chain))
	for _, s := range chain {
		if s.Boot {
			good++
			bits = append(bits, '1')
		} else {
			bits = append(bits, '0')
		}
	}
	decoded := ""
	for i := 0; i+8 <= len(bits); i += 8 {
		n := 0
		for _, c := range bits[i : i+8] {
			n = n*2 + int(c-'0')
		}
		decoded += string(rune(n))
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"partition_start": partStart,
			"sectors":         len(b) / sectorSize,
			"shoes":           len(chain),
			"can_boot":        good,
			"decoded":         decoded,
			"chain":           chain,
		})
		return
	}
	fmt.Printf("partition starts at sector %d, image has %d sectors\n", partStart, len(b)/sectorSize)
	fmt.Printf("chain: %d shoes, %d can boot\n", len(chain), good)
	fmt.Printf("boot bits as ascii: %s\n", decoded)
	for _, s := range chain {
		flagStr := "-"
		if s.Boot {
			flagStr = "boot"
		}
		fmt.Printf("%4d  ebr=%-4d logical=%-4d type=0x%02x next=%-5d %s  %q\n",
			s.Index, s.EBR, s.Logical, s.Type, s.NextRel, flagStr, s.Label)
	}
}
