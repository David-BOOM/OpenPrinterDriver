package raster

import "io"

// RenderPDFHook is the build-time extension point for direct PDF rasterization.
// The default lean build returns ErrPDFRasterizerUnavailable so callers route
// PDFs either natively via OS IPP queues or direct pass-through to PDF-capable
// printers. Optional builds (e.g. -tags pdfium) can replace this hook in init().
var RenderPDFHook func(r io.Reader, opts JobOptions) ([]PageCanvas, error) = defaultRenderPDF

func defaultRenderPDF(_ io.Reader, _ JobOptions) ([]PageCanvas, error) {
	return nil, ErrPDFRasterizerUnavailable
}
