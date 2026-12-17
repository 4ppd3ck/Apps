package wtower

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"reflect"
	"testing"
)

// icnsWalk lists the ICNS element types in file order and hands each one's
// data to fn. It walks the structure itself — never a byte search, which
// compressed image data could match by chance.
func icnsWalk(icns []byte, fn func(typ string, data []byte)) {
	for i := 8; i+8 <= len(icns); {
		n := int(binary.BigEndian.Uint32(icns[i+4 : i+8]))
		if n < 8 || i+n > len(icns) {
			return
		}
		fn(string(icns[i:i+4]), icns[i+8:i+n])
		i += n
	}
}

// icnsRep decodes the PNG an ICNS element carries.
func icnsRep(t *testing.T, icns []byte, want string) image.Image {
	t.Helper()
	var img image.Image
	icnsWalk(icns, func(typ string, data []byte) {
		if typ == want {
			var err error
			if img, err = png.Decode(bytes.NewReader(data)); err != nil {
				t.Fatalf("%s element does not hold a PNG: %v", typ, err)
			}
		}
	})
	if img == nil {
		t.Fatalf("icns has no %q element", want)
	}
	return img
}

func icnsTypeList(icns []byte) []string {
	var types []string
	icnsWalk(icns, func(typ string, _ []byte) { types = append(types, typ) })
	return types
}

func TestICNSFromPNG(t *testing.T) {
	// a 64px stand-in for icon.png: a flat, painted backdrop with artwork
	// in the middle of it
	src := image.NewNRGBA(image.Rect(0, 0, 64, 64))
	draw.Draw(src, src.Bounds(), image.NewUniform(color.RGBA{80, 52, 50, 255}), image.Point{}, draw.Src)
	draw.Draw(src, image.Rect(20, 20, 44, 44), image.NewUniform(color.RGBA{0, 90, 255, 255}), image.Point{}, draw.Src)
	var buf bytes.Buffer
	if err := png.Encode(&buf, src); err != nil {
		t.Fatal(err)
	}
	icns, err := icnsFromPNG(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if string(icns[:4]) != "icns" || int(binary.BigEndian.Uint32(icns[4:8])) != len(icns) {
		t.Fatalf("bad icns header: %q length %d of %d", icns[:4], binary.BigEndian.Uint32(icns[4:8]), len(icns))
	}
	// the modern slots only, largest first: the legacy icp* slots are what
	// macOS misreads
	if got, want := icnsTypeList(icns), []string{"ic12", "ic11"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("elements = %v, want %v", got, want)
	}
	// each size decodes to its own dimensions, backdrop gone, artwork kept
	for typ, px := range map[string]int{"ic12": 64, "ic11": 32} {
		img := icnsRep(t, icns, typ)
		if img.Bounds().Dx() != px || img.Bounds().Dy() != px {
			t.Errorf("%s is %dx%d, want %dx%d", typ, img.Bounds().Dx(), img.Bounds().Dy(), px, px)
		}
		// RGBA() reports 16-bit channels: 0x5a comes back as 0x5a5a
		if _, _, _, a := img.At(0, 0).RGBA(); a != 0 {
			t.Errorf("%s: backdrop still opaque at the corner", typ)
		}
		if r, g, b, a := img.At(px/2, px/2).RGBA(); a != 0xffff || r != 0 || g != 0x5a5a || b != 0xffff {
			t.Errorf("%s: artwork at the centre = (%x %x %x %x), want opaque blue", typ, r, g, b, a)
		}
	}

	// sizes ICNS has no representation for are refused, not guessed at
	for _, size := range [][2]int{{16, 16}, {40, 40}, {64, 32}, {2048, 2048}} {
		var b bytes.Buffer
		if err := png.Encode(&b, image.NewNRGBA(image.Rect(0, 0, size[0], size[1]))); err != nil {
			t.Fatal(err)
		}
		if _, err := icnsFromPNG(b.Bytes()); err == nil {
			t.Errorf("%dx%d accepted, want an error", size[0], size[1])
		}
	}
}

// The real app icon builds with every modern slot, and each end of the set
// comes out with a transparent backdrop: the shipped file paints it, and
// macOS must not draw that as a filled square.
func TestICNSFromAppIcon(t *testing.T) {
	if lanHelperIcon == nil {
		t.Skip("no embedded app icon on this platform")
	}
	icns, err := icnsFromPNG(lanHelperIcon)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ic10", "ic09", "ic14", "ic08", "ic13", "ic07", "ic12", "ic11"}
	if got := icnsTypeList(icns); !reflect.DeepEqual(got, want) {
		t.Fatalf("elements = %v, want %v", got, want)
	}
	for typ, px := range map[string]int{"ic10": 1024, "ic08": 256, "ic11": 32} {
		img := icnsRep(t, icns, typ)
		if img.Bounds().Dx() != px {
			t.Errorf("%s is %dpx, want %d", typ, img.Bounds().Dx(), px)
		}
		if _, _, _, a := img.At(0, 0).RGBA(); a != 0 {
			t.Errorf("%s: corner still opaque", typ)
		}
	}
}
