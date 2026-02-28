package main

import (
	"fmt"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	gadget "github.com/consensys/gnark/std/algebra/emulated/sw_bn254"
)

// ProofData contains the proof and public witness for verification.
type ProofData struct {
	Proof        groth16.Proof
	PublicInputs witness.Witness
}

// GenerateProof creates a Groth16 proof for BLS signature verification on BN254.
func GenerateProof(cs constraint.ConstraintSystem, pk groth16.ProvingKey, publicKey gadget.G1Affine, message gadget.G2Affine, signature gadget.G2Affine) (*ProofData, error) {
	assignment := &BLSSigCircuit{
		PublicKey: publicKey,
		Signature: signature,
		Message:   message,
	}

	fullWitness, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err != nil {
		return nil, fmt.Errorf("failed to create witness: %w", err)
	}

	publicWitness, err := fullWitness.Public()
	if err != nil {
		return nil, fmt.Errorf("failed to extract public witness: %w", err)
	}

	proof, err := groth16.Prove(cs, pk, fullWitness)
	if err != nil {
		return nil, fmt.Errorf("failed to generate proof: %w", err)
	}

	return &ProofData{
		Proof:        proof,
		PublicInputs: publicWitness,
	}, nil
}

// VerifyProof verifies the Groth16 proof using the gnark verifier.
func VerifyProof(vk groth16.VerifyingKey, proofData *ProofData) error {
	err := groth16.Verify(proofData.Proof, vk, proofData.PublicInputs)
	if err != nil {
		return fmt.Errorf("proof verification failed: %w", err)
	}
	return nil
}
