//go:build ddddocr

package main

import (
	"image"

	"github.com/getcharzp/go-ocr/ddddocr"
)

// captchaEngine is the small part of an OCR engine needed by the campus
// session. Keeping it behind a build tag lets the normal keepalive binary stay
// statically linked; the optional DdddOCR build loads ONNX Runtime at runtime.
type captchaEngine interface {
	Classification(image.Image) (string, error)
	Destroy()
}

func newCaptchaEngine(c Config) (captchaEngine, error) {
	return ddddocr.NewEngine(ddddocr.Config{
		OnnxRuntimeLibPath: c.CaptchaOCRRuntime,
		ModelPath:          c.CaptchaOCRModel,
		DictPath:           c.CaptchaOCRDict,
		ThreadCount:        maxInt(c.CaptchaOCRThreads, 1),
	})
}
