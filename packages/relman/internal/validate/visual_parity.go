package validate

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// PixelBounds describes the inclusive bounding box [MinX..MaxX, MinY..MaxY] of pixel differences.
type PixelBounds struct {
	MinX  int  `json:"minX"`
	MinY  int  `json:"minY"`
	MaxX  int  `json:"maxX"`
	MaxY  int  `json:"maxY"`
	Valid bool `json:"valid"`
}

// VisualDiffResult summarizes pixel-exact parity between a baseline PNG and a candidate PNG.
type VisualDiffResult struct {
	BaselinePath   string                       `json:"baselinePath"`
	CandidatePath  string                       `json:"candidatePath"`
	DiffOutPath    string                       `json:"diffOutPath,omitempty"`
	Width          int                          `json:"width"`
	Height         int                          `json:"height"`
	DimensionMatch bool                         `json:"dimensionMatch"`
	DiffPixels     int                          `json:"diffPixels"`
	TotalPixels    int                          `json:"totalPixels"`
	DiffRatio      float64                      `json:"diffRatio"`
	DiffBox        PixelBounds                  `json:"diffBox"`
	Tolerance      uint8                        `json:"tolerance"`
	Probe          domain.ValidationProbeResult `json:"probe"`
}

// SealBaseline reads pngPath, verifies it decodes as a valid PNG, and returns its SHA-256 hex digest.
func SealBaseline(pngPath string) (string, error) {
	if strings.TrimSpace(pngPath) == "" {
		return "", errors.New("baseline png path is required")
	}
	raw, err := os.ReadFile(pngPath)
	if err != nil {
		return "", fmt.Errorf("read baseline png %q: %w", pngPath, err)
	}
	if _, err := decodePNGFile(pngPath); err != nil {
		return "", fmt.Errorf("decode baseline png %q: %w", pngPath, err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// VerifyBaseline checks that pngPath matches expectedSHA256 to prevent baseline tampering.
func VerifyBaseline(pngPath, expectedSHA256 string) error {
	if strings.TrimSpace(pngPath) == "" {
		return errors.New("baseline png path is required")
	}
	expectedBytes, err := hex.DecodeString(strings.TrimSpace(expectedSHA256))
	if err != nil || len(expectedBytes) != sha256.Size {
		return fmt.Errorf("invalid expected sha256 digest %q", expectedSHA256)
	}
	raw, err := os.ReadFile(pngPath)
	if err != nil {
		return fmt.Errorf("read baseline png %q: %w", pngPath, err)
	}
	actual := sha256.Sum256(raw)
	if subtle.ConstantTimeCompare(actual[:], expectedBytes) != 1 {
		return fmt.Errorf("baseline tampered: sha256 mismatch for %q (got %s, want %s)",
			pngPath, hex.EncodeToString(actual[:]), strings.ToLower(strings.TrimSpace(expectedSHA256)))
	}
	return nil
}

// ComparePNG performs a pixel-by-pixel RGBA comparison between baselinePath and candidatePath.
// When diffOutPath is non-empty, it writes a visual-diff PNG highlighting differing pixels in magenta.
func ComparePNG(baselinePath, candidatePath, diffOutPath string, toleranceChannelDelta uint8) (VisualDiffResult, error) {
	baseImg, err := decodePNGFile(baselinePath)
	if err != nil {
		return VisualDiffResult{}, fmt.Errorf("decode baseline %q: %w", baselinePath, err)
	}
	candImg, err := decodePNGFile(candidatePath)
	if err != nil {
		return VisualDiffResult{}, fmt.Errorf("decode candidate %q: %w", candidatePath, err)
	}

	baseBounds := baseImg.Bounds()
	candBounds := candImg.Bounds()
	baseW, baseH := baseBounds.Dx(), baseBounds.Dy()
	candW, candH := candBounds.Dx(), candBounds.Dy()

	maxW := max(baseW, candW)
	maxH := max(baseH, candH)
	totalPixels := maxW * maxH
	dimMatch := baseW == candW && baseH == candH

	var diffImg *image.RGBA
	if strings.TrimSpace(diffOutPath) != "" {
		diffImg = image.NewRGBA(image.Rect(0, 0, maxW, maxH))
	}

	diffPixels := 0
	var box PixelBounds
	magenta := color.RGBA{R: 255, G: 0, B: 255, A: 255}

	for y := range maxH {
		for x := range maxW {
			inBase := x < baseW && y < baseH
			inCand := x < candW && y < candH
			if !inBase || !inCand {
				diffPixels++
				box = expandBounds(box, x, y)
				if diffImg != nil {
					diffImg.SetRGBA(x, y, magenta)
				}
				continue
			}

			r1, g1, b1, a1 := pixelRGBA8(baseImg, baseBounds.Min.X+x, baseBounds.Min.Y+y)
			r2, g2, b2, a2 := pixelRGBA8(candImg, candBounds.Min.X+x, candBounds.Min.Y+y)
			if pixelExceedsTolerance(r1, g1, b1, a1, r2, g2, b2, a2, toleranceChannelDelta) {
				diffPixels++
				box = expandBounds(box, x, y)
				if diffImg != nil {
					diffImg.SetRGBA(x, y, magenta)
				}
				continue
			}

			if diffImg != nil {
				diffImg.SetRGBA(x, y, color.RGBA{
					R: r1 / 3,
					G: g1 / 3,
					B: b1 / 3,
					A: 255,
				})
			}
		}
	}

	if diffImg != nil {
		if err := writePNGFile(diffOutPath, diffImg); err != nil {
			return VisualDiffResult{}, fmt.Errorf("write diff png %q: %w", diffOutPath, err)
		}
	}

	var diffRatio float64
	if totalPixels > 0 {
		diffRatio = float64(diffPixels) / float64(totalPixels)
	}

	result := VisualDiffResult{
		BaselinePath:   baselinePath,
		CandidatePath:  candidatePath,
		DiffOutPath:    diffOutPath,
		Width:          maxW,
		Height:         maxH,
		DimensionMatch: dimMatch,
		DiffPixels:     diffPixels,
		TotalPixels:    totalPixels,
		DiffRatio:      diffRatio,
		DiffBox:        box,
		Tolerance:      toleranceChannelDelta,
	}
	result.Probe = buildVisualParityProbe(result, baseW, baseH, candW, candH)
	return result, nil
}

// ComparePNGWithSealedBaseline verifies baseline integrity before running ComparePNG.
func ComparePNGWithSealedBaseline(baselinePath, expectedSHA256, candidatePath, diffOutPath string, toleranceChannelDelta uint8) (VisualDiffResult, error) {
	if err := VerifyBaseline(baselinePath, expectedSHA256); err != nil {
		return VisualDiffResult{}, err
	}
	return ComparePNG(baselinePath, candidatePath, diffOutPath, toleranceChannelDelta)
}

func buildVisualParityProbe(res VisualDiffResult, baseW, baseH, candW, candH int) domain.ValidationProbeResult {
	evidence := []string{res.BaselinePath, res.CandidatePath}
	if strings.TrimSpace(res.DiffOutPath) != "" {
		evidence = append(evidence, res.DiffOutPath)
	}

	verdict := domain.LayerPass
	summary := fmt.Sprintf("0 diff pixels across %dx%d (%d total pixels)", res.Width, res.Height, res.TotalPixels)
	if !res.DimensionMatch {
		verdict = domain.LayerFail
		summary = fmt.Sprintf("dimension mismatch: baseline %dx%d vs candidate %dx%d (%d diff pixels)",
			baseW, baseH, candW, candH, res.DiffPixels)
	} else if res.DiffPixels > 0 {
		verdict = domain.LayerFail
		summary = fmt.Sprintf("%d diff pixel(s) of %d (%.4f%%), diffBox=(%d,%d)-(%d,%d)",
			res.DiffPixels, res.TotalPixels, res.DiffRatio*100,
			res.DiffBox.MinX, res.DiffBox.MinY, res.DiffBox.MaxX, res.DiffBox.MaxY)
	}

	return domain.ValidationProbeResult{
		Name:          "visual-parity",
		Kind:          "visual-parity",
		Verdict:       verdict,
		Summary:       summary,
		EvidencePaths: evidence,
		Metrics: map[string]any{
			"diffPixels":     res.DiffPixels,
			"totalPixels":    res.TotalPixels,
			"diffRatio":      res.DiffRatio,
			"dimensionMatch": res.DimensionMatch,
			"tolerance":      res.Tolerance,
			"width":          res.Width,
			"height":         res.Height,
			"diffBox":        res.DiffBox,
		},
	}
}

func decodePNGFile(path string) (image.Image, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return png.Decode(f)
}

func writePNGFile(path string, img image.Image) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	encErr := png.Encode(f, img)
	closeErr := f.Close()
	if encErr != nil {
		return encErr
	}
	return closeErr
}

func pixelRGBA8(img image.Image, x, y int) (uint8, uint8, uint8, uint8) {
	switch typed := img.(type) {
	case *image.NRGBA:
		c := typed.NRGBAAt(x, y)
		return c.R, c.G, c.B, c.A
	case *image.RGBA:
		c := typed.RGBAAt(x, y)
		return c.R, c.G, c.B, c.A
	default:
		r, g, b, a := img.At(x, y).RGBA()
		return uint8(r >> 8), uint8(g >> 8), uint8(b >> 8), uint8(a >> 8)
	}
}

func pixelExceedsTolerance(r1, g1, b1, a1, r2, g2, b2, a2, tol uint8) bool {
	return absUint8Diff(r1, r2) > tol ||
		absUint8Diff(g1, g2) > tol ||
		absUint8Diff(b1, b2) > tol ||
		absUint8Diff(a1, a2) > tol
}

func absUint8Diff(a, b uint8) uint8 {
	if a > b {
		return a - b
	}
	return b - a
}

func expandBounds(box PixelBounds, x, y int) PixelBounds {
	if !box.Valid {
		return PixelBounds{MinX: x, MinY: y, MaxX: x, MaxY: y, Valid: true}
	}
	if x < box.MinX {
		box.MinX = x
	}
	if y < box.MinY {
		box.MinY = y
	}
	if x > box.MaxX {
		box.MaxX = x
	}
	if y > box.MaxY {
		box.MaxY = y
	}
	return box
}
