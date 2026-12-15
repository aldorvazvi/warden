package main

import (
	"fmt"

	"github.com/arvazvi/warden/src/rules"
)

func main() {
	config, err := rules.Load("config/rules.toml")
	if err != nil {
		panic("at the disco")
	}

	fmt.Println(config)
}
