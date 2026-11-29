// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

package main

import (
	"context"
	"flag"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/416rehman/Guardrails/sdk/go/grdr"
	"github.com/416rehman/Guardrails/sdk/terraform-provider-grdr/provider"
)

func main() {
	debug := flag.Bool("debug", false, "serve with debugger support")
	address := flag.String(
		"address",
		"registry.terraform.io/"+grdr.BrandNamespace+"/"+grdr.BrandNamespace,
		"provider address Terraform uses to find this plugin",
	)
	flag.Parse()

	err := providerserver.Serve(context.Background(), provider.New(grdr.APIVersion), providerserver.ServeOpts{
		Address: *address,
		Debug:   *debug,
	})
	if err != nil {
		log.Fatal(err)
	}
}
