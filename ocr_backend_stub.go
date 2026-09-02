//go:build !ddddocr

package main

import (
	"errors"
	"image"
)

// captchaEngine is declared in the stub as well so main.go has the same shape
// in both build modes without importing the optional OCR dependency.
type captchaEngine interface {
	Classification(image.Image) (string, error)
	Destroy()
}

func newCaptchaEngine(_ Config) (captchaEngine, error) {
	return nil, errors.New("Go DdddOCR backend is not included; rebuild with -tags ddddocr or set captcha_ocr_command")
}
