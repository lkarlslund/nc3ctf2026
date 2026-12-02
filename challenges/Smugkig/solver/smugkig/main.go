// Command smugkig renders the Smugkig mesh to ASCII so the present can be peeked at.
//
// The artifact is a binary mesh. It opens with a padding block of repeated "MESH-" markers
// terminated by a newline, then a little-endian uint32 count, then fixed 25-float records:
// a unit normal followed by the record's own float block. Only the coordinate triples are
// useful for a picture, so this tool keeps the sane ones (inside the box the geometry
// occupies) and plots them from a chosen side, shading by how many points land in a cell or
// by the dropped coordinate.
//
// Usage: smugkig [-view xy|xz|yz] [-w 140] [-h 40] [-shade density|depth] <mesh>
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"sort"
)

const (
	recordFloats = 25 // one unit normal plus the record's float block
	normalLen    = 3
)

type point struct{ x, y, z float64 }

// load returns the coordinate triples of every record that look like real geometry.
func load(path string) ([]point, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	i := bytes.IndexByte(b, '\n')
	if i < 0 {
		return nil, fmt.Errorf("no header terminator")
	}
	body := b[i+1:]
	if len(body) < 4 {
		return nil, fmt.Errorf("body too short")
	}
	count := binary.LittleEndian.Uint32(body[:4])
	rest := body[4:]
	recs := len(rest) / (recordFloats * 4)
	if recs == 0 {
		return nil, fmt.Errorf("no records")
	}

	var pts []point
	for r := 0; r < recs; r++ {
		f := make([]float64, recordFloats)
		for k := 0; k < recordFloats; k++ {
			o := r*recordFloats*4 + k*4
			f[k] = float64(math.Float32frombits(binary.LittleEndian.Uint32(rest[o:])))
		}
		for k := normalLen; k+2 < recordFloats; k += 3 {
			p := point{f[k], f[k+1], f[k+2]}
			if sane(p) {
				pts = append(pts, p)
			}
		}
	}
	if count != uint32(2*recs) {
		fmt.Fprintf(os.Stderr, "note: header count %d, records %d\n", count, recs)
	}
	return pts, nil
}

func sortFloats(s []float64) { sort.Float64s(s) }

// record is one 25-float block: a unit normal plus the record's own float block.
type record struct {
	nx, ny, nz float64
	pts        []point
}

// records parses the file into normal-plus-vertices records.
func records(path string) ([]record, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	i := bytes.IndexByte(b, '\n')
	if i < 0 {
		return nil, fmt.Errorf("no header terminator")
	}
	rest := b[i+1:]
	if len(rest) < 4 {
		return nil, fmt.Errorf("body too short")
	}
	rest = rest[4:] // uint32 element count
	n := len(rest) / (recordFloats * 4)
	if n == 0 {
		return nil, fmt.Errorf("no records")
	}
	out := make([]record, 0, n)
	for r := 0; r < n; r++ {
		var f [recordFloats]float32
		o := r * recordFloats * 4
		for k := 0; k < recordFloats; k++ {
			f[k] = math.Float32frombits(binary.LittleEndian.Uint32(rest[o+k*4:]))
		}
		rec := record{nx: float64(f[0]), ny: float64(f[1]), nz: float64(f[2])}
		for k := normalLen; k+2 < recordFloats; k += 3 {
			p := point{float64(f[k]), float64(f[k+1]), float64(f[k+2])}
			if sane(p) {
				rec.pts = append(rec.pts, p)
			}
		}
		if len(rec.pts) >= 3 {
			out = append(out, rec)
		}
	}
	return out, nil
}

// png renders the records orthographically along one axis into a PNG.
func renderPNG(path, view string, w, h int, out string) error {
	recs, err := records(path)
	if err != nil {
		return err
	}
	hx, vy, dz := 0, 1, 2
	switch view {
	case "xz":
		hx, vy, dz = 0, 2, 1
	case "yz":
		hx, vy, dz = 1, 2, 0
	}
	get := func(p point, ax int) float64 {
		switch ax {
		case 0:
			return p.x
		case 1:
			return p.y
		default:
			return p.z
		}
	}
	nget := func(r record, ax int) float64 {
		switch ax {
		case 0:
			return r.nx
		case 1:
			return r.ny
		default:
			return r.nz
		}
	}

	lo, hi := 0.01, 0.99
	var hs, vs []float64
	for _, r := range recs {
		for _, p := range r.pts {
			hs = append(hs, get(p, hx))
			vs = append(vs, get(p, vy))
		}
	}
	minH, maxH := pctOf(hs, lo), pctOf(hs, hi)
	minV, maxV := pctOf(vs, lo), pctOf(vs, hi)
	scaleH := float64(w-1) / (maxH - minH + 1e-9)
	scaleV := float64(h-1) / (maxV - minV + 1e-9)

	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.RGBA{24, 26, 32, 255})
		}
	}
	// Painter's algorithm: draw the far records first.
	sort.SliceStable(recs, func(i, j int) bool {
		return avgDepth(recs[i], dz) < avgDepth(recs[j], dz)
	})
	for _, r := range recs {
		lit := 0.35 + 0.65*math.Abs(nget(r, dz))
		c := color.RGBA{
			R: uint8(230 * lit),
			G: uint8(205 * lit),
			B: uint8(160 * lit),
			A: 255,
		}
		for k := 0; k+2 < len(r.pts); k++ {
			fillTriangle(img, r.pts[0], r.pts[k], r.pts[k+1], hx, vy, scaleH, scaleV, minH, minV, w, h, c)
		}
	}
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	defer f.Close()
	return png.Encode(f, img)
}

func avgDepth(r record, dz int) float64 {
	s := 0.0
	for _, p := range r.pts {
		switch dz {
		case 0:
			s += p.x
		case 1:
			s += p.y
		default:
			s += p.z
		}
	}
	return s / float64(len(r.pts))
}

func pctOf(vals []float64, q float64) float64 {
	s := append([]float64(nil), vals...)
	sort.Float64s(s)
	return s[int(q*float64(len(s)-1))]
}

func fillTriangle(img *image.RGBA, a, b, c point, hx, vy int, scaleH, scaleV, minH, minV float64, w, h int, col color.RGBA) {
	toScreen := func(p point) (float64, float64) {
		return (get2(p, hx) - minH) * scaleH, (get2(p, vy) - minV) * scaleV
	}
	ax, ay := toScreen(a)
	bx, by := toScreen(b)
	cx, cy := toScreen(c)
	minX := max0(int(math.Floor(math.Min(ax, math.Min(bx, cx)))))
	maxX := minN(w-1, int(math.Ceil(math.Max(ax, math.Max(bx, cx)))))
	minY := max0(int(math.Floor(math.Min(ay, math.Min(by, cy)))))
	maxY := minN(h-1, int(math.Ceil(math.Max(ay, math.Max(by, cy)))))
	edge := func(px, py, qx, qy, rx, ry float64) float64 {
		return (qx-px)*(ry-py) - (qy-py)*(rx-px)
	}
	den := edge(ax, ay, bx, by, cx, cy)
	if den == 0 {
		return
	}
	for y := minY; y <= maxY; y++ {
		for x := minX; x <= maxX; x++ {
			px, py := float64(x)+0.5, float64(y)+0.5
			w0 := edge(bx, by, cx, cy, px, py)
			w1 := edge(cx, cy, ax, ay, px, py)
			w2 := edge(ax, ay, bx, by, px, py)
			if (w0 >= 0 && w1 >= 0 && w2 >= 0) || (w0 <= 0 && w1 <= 0 && w2 <= 0) {
				img.Set(x, h-1-y, col)
			}
		}
	}
}

func get2(p point, ax int) float64 {
	switch ax {
	case 0:
		return p.x
	case 1:
		return p.y
	default:
		return p.z
	}
}

func max0(v int) int {
	if v < 0 {
		return 0
	}
	return v
}

func minN(a, b int) int {
	if b < a {
		return b
	}
	return a
}

func sane(p point) bool {
	for _, v := range []float64{p.x, p.y, p.z} {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return false
		}
		if v < -1 || v > 140 {
			return false
		}
	}
	return true
}

func main() {
	var (
		view   = flag.String("view", "xy", "projection: xy, xz or yz")
		width  = flag.Int("w", 140, "columns")
		hgt    = flag.Int("h", 40, "rows")
		shade  = flag.String("shade", "density", "density or depth")
		pngOut = flag.String("png", "", "write an orthographic PNG to this path instead of ASCII")
	)
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: smugkig [-view xy|xz|yz] [-w 140] [-h 40] [-shade density|depth] <mesh>")
		os.Exit(1)
	}
	pts, err := load(flag.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, "load:", err)
		os.Exit(1)
	}
	if *pngOut != "" {
		if err := renderPNG(flag.Arg(0), *view, *width, *hgt, *pngOut); err != nil {
			fmt.Fprintln(os.Stderr, "png:", err)
			os.Exit(1)
		}
		fmt.Printf("wrote %s view=%s %dx%d\n", *pngOut, *view, *width, *hgt)
		return
	}

	hx, vy, dz := 0, 1, 2
	switch *view {
	case "xz":
		hx, vy, dz = 0, 2, 1
	case "yz":
		hx, vy, dz = 1, 2, 0
	}
	get := func(p point, ax int) float64 {
		switch ax {
		case 0:
			return p.x
		case 1:
			return p.y
		default:
			return p.z
		}
	}

	// The records carry a few far-away outliers, so scale on percentiles rather than
	// the extremes, or the picture collapses into one corner.
	lo, hi := 0.02, 0.98
	pct := func(vals []float64, q float64) float64 {
		s := append([]float64(nil), vals...)
		sortFloats(s)
		i := int(q * float64(len(s)-1))
		return s[i]
	}
	var hs, vs, ds []float64
	for _, p := range pts {
		hs = append(hs, get(p, hx))
		vs = append(vs, get(p, vy))
		ds = append(ds, get(p, dz))
	}
	minH, maxH := pct(hs, lo), pct(hs, hi)
	minV, maxV := pct(vs, lo), pct(vs, hi)
	minD, maxD := pct(ds, lo), pct(ds, hi)

	count := make([]int, *width**hgt)
	depth := make([]float64, *width**hgt)
	scaleH := float64(*width-1) / (maxH - minH + 1e-9)
	scaleV := float64(*hgt-1) / (maxV - minV + 1e-9)
	for _, p := range pts {
		c := int((get(p, hx) - minH) * scaleH)
		r := int((get(p, vy) - minV) * scaleV)
		if c < 0 || c >= *width || r < 0 || r >= *hgt {
			continue
		}
		i := (*hgt-1-r)*(*width) + c
		count[i]++
		depth[i] += (get(p, dz) - minD) / (maxD - minD + 1e-9)
	}

	maxCount := 1
	for _, c := range count {
		if c > maxCount {
			maxCount = c
		}
	}
	ramp := " .:-=+*#%@"
	grid := make([]byte, *width**hgt)
	for i := range grid {
		if count[i] == 0 {
			grid[i] = ' '
			continue
		}
		var v float64
		if *shade == "depth" {
			v = depth[i] / float64(count[i])
		} else {
			v = math.Sqrt(float64(count[i]) / float64(maxCount))
		}
		if v < 0 {
			v = 0
		}
		if v > 1 {
			v = 1
		}
		grid[i] = ramp[int(v*float64(len(ramp)-1)+0.5)]
	}

	fmt.Printf("view=%s points=%d  h[%.1f,%.1f] v[%.1f,%.1f] depth[%.1f,%.1f]\n",
		*view, len(pts), minH, maxH, minV, maxV, minD, maxD)
	for row := 0; row < *hgt; row++ {
		fmt.Println(string(grid[row**width : (row+1)**width]))
	}
}
