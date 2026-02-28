package main

import (
	"fmt"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

// SetupResult contains the compiled circuit and proving/verifying keys
type SetupResult struct {
	CS constraint.ConstraintSystem
	PK groth16.ProvingKey
	VK groth16.VerifyingKey
}

// Setup compiles the BLS signature verification circuit on BN254 and runs the trusted setup.
func Setup() (*SetupResult, error) {
	var circuit BLSSigCircuit
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &circuit)
	if err != nil {
		return nil, fmt.Errorf("error compiling circuit: %w", err)
	}

	// Run trusted setup
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		return nil, fmt.Errorf("error in setup: %w", err)
	}

	return &SetupResult{
		CS: ccs,
		PK: pk,
		VK: vk,
	}, nil
}
