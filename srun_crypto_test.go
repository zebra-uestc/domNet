package main

import "testing"

func TestSrunXEncodeVector(t *testing.T) {
	info := `{"username":"u","password":"p","ip":"1.2.3.4","acid":"3","enc_ver":"srun_bx1"}`
	got := srunBase64(xencode(info, "abc"))
	want := "U76z9x6rrrYSQM37x9WhS/UCyZEO3WGzirHB92zl/8e2mJUEfVREGogO14imPuVkFNCs5epiiGGUHA6JJdJ5FAg4iITvWgdU95LYQ/Mc358HogZx"
	if got != want {
		t.Fatalf("xencode mismatch: got %s, want %s", got, want)
	}
}

func TestSrunBase64TwoByteTail(t *testing.T) {
	// The second sextet includes the high four bits of byte 2.  This vector
	// catches the truncation bug that made the final SRun info character differ
	// from the browser-generated HAR.
	if got, want := srunBase64(string([]byte{0x8d, 0x7c})), "kcv="; got != want {
		t.Fatalf("two-byte tail mismatch: got %q, want %q", got, want)
	}
}

func TestSrunHARInfoVector(t *testing.T) {
	info := `{"username":"test-user@cmcc","password":"test-pass","ip":"192.0.2.82","acid":"3","enc_ver":"srun_bx1"}`
	token := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	want := "yKbvcDvICkZ4MNYuflZc/C23L+GXGBfFuq61Tw5YoIoHzy40cRX2WrnB8vWSsa1Ts7u1vOsFvMVKxqch/NYQH1cT8Ze6L8jzhvc++gDGAWEuI1yOA/jKgiCAIhIZz+Sz+ofEjSru8eyN/dxq"
	if got := srunBase64(xencode(info, token)); got != want {
		t.Fatalf("HAR info payload mismatch: got %s, want %s", got, want)
	}
}
