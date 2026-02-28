package main

import (
	"galois/pkg/bls"

	"github.com/consensys/gnark/frontend"
	gadget "github.com/consensys/gnark/std/algebra/emulated/sw_bn254"
)

// BLSSigCircuit is a gnark circuit that verifies a BLS signature on BN254.
// It uses bls.BlsAPI.VerifySignature() which performs the pairing check:
//
//	e(σ, G1) = e(H(m), PK)
//
// implemented as PairingCheck([-G1, PK], [σ, H(m)]) == 1
type BLSSigCircuit struct {
	PublicKey gadget.G1Affine
	Signature gadget.G2Affine
	Message   gadget.G2Affine
}

func (c *BLSSigCircuit) Define(api frontend.API) error {
	blsAPI, err := bls.NewBlsAPI(api)
	if err != nil {
		return err
	}
	return blsAPI.VerifySignature(&c.PublicKey, &c.Message, &c.Signature)
}
