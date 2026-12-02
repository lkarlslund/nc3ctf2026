package main

import (
	"fmt"
	"image/jpeg"
	"image/png"
	"os"
)

func main() {
	f, err := os.Open(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	im, err := jpeg.Decode(f)
	if err != nil {
		fmt.Println("decode err:", err)
		os.Exit(1)
	}
	out, _ := os.Create(os.Args[2])
	defer out.Close()
	if err := png.Encode(out, im); err != nil {
		panic(err)
	}
	fmt.Println("ok", im.Bounds().Dx(), im.Bounds().Dy())
}
