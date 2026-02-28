package main

import (
	"crypto/rand"
	"fmt"
	"os"
	"time"

	cometbn254 "github.com/cometbft/cometbft/crypto/bn254"
	curve "github.com/consensys/gnark-crypto/ecc/bn254"
	gadget "github.com/consensys/gnark/std/algebra/emulated/sw_bn254"
)

func main() {
	fmt.Println("=== BLS Signature Verification Benchmark (BN254) ===")
	fmt.Println()

	// ---------------------------------------------------------------
	// 1. Generate a BLS key pair and sign a random message on BN254
	// ---------------------------------------------------------------
	fmt.Println("[1/5] Generating BLS key pair and signing message...")
	message := make([]byte, 256)
	if _, err := rand.Read(message); err != nil {
		fmt.Fprintf(os.Stderr, "Error generating random message: %v\n", err)
		os.Exit(1)
	}

	sk := cometbn254.GenPrivKey()
	rawSig, err := sk.Sign(message)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error signing message: %v\n", err)
		os.Exit(1)
	}

	// Hash the message to G2 (this is H(m) in the pairing check)
	hashedMsg := cometbn254.HashToG2(message)

	// Deserialize the public key (G1) and signature (G2)
	var pk curve.G1Affine
	if _, err := pk.SetBytes(sk.PubKey().Bytes()); err != nil {
		fmt.Fprintf(os.Stderr, "Error deserializing public key: %v\n", err)
		os.Exit(1)
	}
	var sig curve.G2Affine
	if _, err := sig.SetBytes(rawSig); err != nil {
		fmt.Fprintf(os.Stderr, "Error deserializing signature: %v\n", err)
		os.Exit(1)
	}

	// Convert native curve points to gnark circuit witness values
	circuitPK := gadget.NewG1Affine(pk)
	circuitSig := gadget.NewG2Affine(sig)
	circuitMsg := gadget.NewG2Affine(hashedMsg)

	fmt.Println("  ✓ Key pair generated, message signed and hashed to G2")
	fmt.Println()

	// ---------------------------------------------------------------
	// 2. Compile the BLS signature verification circuit
	// ---------------------------------------------------------------
	fmt.Println("[2/5] Compiling BLS signature verification circuit...")
	compileStart := time.Now()
	setupResult, err := Setup()
	compileDuration := time.Since(compileStart)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error in circuit compilation + setup: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("  ✓ Circuit compiled and trusted setup done in %v\n", compileDuration)
	fmt.Println()

	// ---------------------------------------------------------------
	// 3. Generate the Groth16 proof
	// ---------------------------------------------------------------
	fmt.Println("[3/5] Generating Groth16 proof...")
	proveStart := time.Now()
	proofData, err := GenerateProof(setupResult.CS, setupResult.PK, circuitPK, circuitMsg, circuitSig)
	proveDuration := time.Since(proveStart)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error generating proof: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("  ✓ Proof generated in %v\n", proveDuration)
	fmt.Println()

	// ---------------------------------------------------------------
	// 4. Verify the Groth16 proof
	// ---------------------------------------------------------------
	fmt.Println("[4/5] Verifying Groth16 proof...")
	verifyStart := time.Now()
	err = VerifyProof(setupResult.VK, proofData)
	verifyDuration := time.Since(verifyStart)
	if err != nil {
		fmt.Fprintf(os.Stderr, "❌ Proof verification failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("  ✓ Proof verified in %v\n", verifyDuration)
	fmt.Println()

	// ---------------------------------------------------------------
	// 5. Run repeated proof verifications for benchmarking
	// ---------------------------------------------------------------
	const iterations = 10
	fmt.Printf("[5/5] Running %d repeated proof verifications...\n", iterations)
	var totalVerify time.Duration
	for i := 0; i < iterations; i++ {
		start := time.Now()
		if err := VerifyProof(setupResult.VK, proofData); err != nil {
			fmt.Fprintf(os.Stderr, "❌ Verification failed on iteration %d: %v\n", i, err)
			os.Exit(1)
		}
		totalVerify += time.Since(start)
	}
	avgVerify := totalVerify / iterations
	fmt.Printf("  ✓ All %d verifications passed\n", iterations)
	fmt.Println()

	// ---------------------------------------------------------------
	// Summary
	// ---------------------------------------------------------------
	fmt.Println("=== Benchmark Results ===")
	fmt.Printf("  Compile + Setup:          %v\n", compileDuration)
	fmt.Printf("  Proof Generation:         %v\n", proveDuration)
	fmt.Printf("  Single Proof Verification:%v\n", verifyDuration)
	fmt.Printf("  Avg Verification (%dx):   %v\n", iterations, avgVerify)
	fmt.Println()
	fmt.Println("✅ BLS signature verification benchmark complete.")
}
