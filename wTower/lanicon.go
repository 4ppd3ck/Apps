// wTower's app icon as macOS needs it for the LAN helper bundle.
package wtower

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/draw"
	"image/png"
)

// icnsTypes maps a representation's pixel size to the ICNS element types
// that carry it. Only the modern types are written: the legacy icp4/icp5/icp6
// slots (16, 32, 64 px) are not, because this macOS reads plain PNG from them
// back as noise — and iconutil's own files leave them out too. The @2x types
// show the same pixels at twice the density, so one image per size serves
// both; nothing carries 16 px, which macOS derives from the 32 px one.
var icnsTypes = map[int][]string{
	32: {"ic11"}, 64: {"ic12"}, 128: {"ic07"},
	256: {"ic08", "ic13"}, 512: {"ic09", "ic14"}, 1024: {"ic10"},
}

// icnsFromPNG turns the app icon into an .icns. The shipped icon.png is a
// flat image — the area outside its rounded square is painted, not
// transparent, which macOS would draw as a filled square — so the backdrop
// connected to the corners is cleared first. The result carries every ICNS
// size from the image's own down to 32 px (each step a 2x2 average), so the
// small icons System Settings draws are crisp instead of resampled from the
// full size every time. The image must be a square power of two in 32..1024 px.
func icnsFromPNG(data []byte) ([]byte, error) {
	src, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	img := image.NewNRGBA(image.Rect(0, 0, src.Bounds().Dx(), src.Bounds().Dy()))
	draw.Draw(img, img.Bounds(), src, src.Bounds().Min, draw.Src)
	size := img.Bounds().Dx()
	if size != img.Bounds().Dy() || size < 32 || size > 1024 || size&(size-1) != 0 {
		return nil, fmt.Errorf("icon is %dx%d px, want a square power of two in 32..1024",
			img.Bounds().Dx(), img.Bounds().Dy())
	}
	clearBackdrop(img)

	// one PNG per size, largest first
	var reps [][]byte
	for s := size; s >= 32; s /= 2 {
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err != nil {
			return nil, err
		}
		reps = append(reps, buf.Bytes())
		if s > 32 {
			img = halve(img)
		}
	}
	var out bytes.Buffer
	total := 8
	for i, rep := range reps {
		total += len(icnsTypes[size>>i]) * (8 + len(rep))
	}
	out.WriteString("icns")
	putBE32(&out, total)
	for i, rep := range reps {
		for _, typ := range icnsTypes[size>>i] {
			out.WriteString(typ)
			putBE32(&out, 8+len(rep))
			out.Write(rep)
		}
	}
	return out.Bytes(), nil
}

func putBE32(b *bytes.Buffer, n int) {
	b.Write(binary.BigEndian.AppendUint32(nil, uint32(n)))
}

// clearBackdrop makes the backdrop transparent: the region reachable from
// the corners whose color matches theirs. The artwork's own colors never
// match it, so only what lies outside the rounded square goes.
func clearBackdrop(img *image.NRGBA) {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	at := func(x, y int) []byte {
		return img.Pix[(y-b.Min.Y)*img.Stride+(x-b.Min.X)*4:]
	}
	var ref [4]byte
	copy(ref[:], at(b.Min.X, b.Min.Y))
	if ref[3] == 0 {
		return // already transparent
	}
	near := func(p []byte) bool {
		for i := 0; i < 4; i++ {
			if d := int(p[i]) - int(ref[i]); d > 8 || d < -8 {
				return false
			}
		}
		return true
	}
	seen := make([]bool, w*h)
	queue := make([]int, 0, w*h)
	push := func(x, y int) {
		i := (y-b.Min.Y)*w + (x - b.Min.X)
		if !seen[i] && near(at(x, y)) {
			seen[i] = true
			queue = append(queue, i)
		}
	}
	push(b.Min.X, b.Min.Y)
	push(b.Max.X-1, b.Min.Y)
	push(b.Min.X, b.Max.Y-1)
	push(b.Max.X-1, b.Max.Y-1)
	for len(queue) > 0 {
		i := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		x, y := i%w+b.Min.X, i/w+b.Min.Y
		at(x, y)[3] = 0
		if x > b.Min.X {
			push(x-1, y)
		}
		if x < b.Max.X-1 {
			push(x+1, y)
		}
		if y > b.Min.Y {
			push(x, y-1)
		}
		if y < b.Max.Y-1 {
			push(x, y+1)
		}
	}
}

// halve downscales by averaging each 2x2 block, in premultiplied alpha so
// transparent pixels contribute no color to the edges.
func halve(src *image.NRGBA) *image.NRGBA {
	sb := src.Bounds()
	dst := image.NewNRGBA(image.Rect(0, 0, (sb.Dx()+1)/2, (sb.Dy()+1)/2))
	for y := 0; y < dst.Bounds().Dy(); y++ {
		for x := 0; x < dst.Bounds().Dx(); x++ {
			var r, g, bl, a uint32
			for dy := 0; dy < 2; dy++ {
				for dx := 0; dx < 2; dx++ {
					sx, sy := sb.Min.X+x*2+dx, sb.Min.Y+y*2+dy
					if sx >= sb.Max.X || sy >= sb.Max.Y {
						continue
					}
					p := src.Pix[(sy-sb.Min.Y)*src.Stride+(sx-sb.Min.X)*4:]
					af := uint32(p[3])
					r += uint32(p[0]) * af
					g += uint32(p[1]) * af
					bl += uint32(p[2]) * af
					a += af
				}
			}
			if a == 0 {
				continue
			}
			o := dst.Pix[y*dst.Stride+x*4:]
			o[0], o[1], o[2], o[3] = uint8(r/a), uint8(g/a), uint8(bl/a), uint8(a/4)
		}
	}
	return dst
}
