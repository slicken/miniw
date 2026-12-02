package main

import (
	"crypto/ecdsa"
	"fmt"
	"strings"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/tyler-smith/go-bip32"
	"github.com/tyler-smith/go-bip39"
	"golang.org/x/crypto/sha3"
)

type ethereum struct{}

func (eth ethereum) Name() string {
	return "Ethereum"
}

// GenerateKeys for eth
func (eth ethereum) GenerateKeys() (*KeyPair, error) {
	var privateKey *ecdsa.PrivateKey
	var mnemonic string
	var derivationPath string

	// Check for custom private key first
	if customPrivate != "" {
		// Remove "0x" prefix if present
		privateKeyHex := strings.TrimPrefix(customPrivate, "0x")

		// Decode hex private key
		privateKeyBytes, err := hexutil.Decode("0x" + privateKeyHex)
		if err != nil {
			return nil, fmt.Errorf("invalid private key format: %v", err)
		}

		// Create private key
		privateKey, err = crypto.ToECDSA(privateKeyBytes)
		if err != nil {
			return nil, fmt.Errorf("invalid private key: %v", err)
		}
	} else {
		if customMnemonic != "" {
			mnemonic = customMnemonic
		} else {
			entropy, err := bip39.NewEntropy(256)
			if err != nil {
				return nil, err
			}
			mnemonic, err = bip39.NewMnemonic(entropy)
			if err != nil {
				return nil, err
			}
		}

		seed := bip39.NewSeed(mnemonic, "")

		// Derive the master key
		masterKey, err := bip32.NewMasterKey(seed)
		if err != nil {
			return nil, err
		}

		// Default BIP-44 path for Ethereum: m/44'/60'/0'/0/0
		defaultPath := []uint32{0x80000000 + 44, 0x80000000 + 60, 0x80000000 + 0, 0, 0}
		derivationPath = "m/44'/60'/0'/0/0"

		// If a custom derivation path is provided, use it
		if customPath != "" {
			defaultPath, err = parseDerivationPath(customPath)
			if err != nil {
				return nil, err
			}
			derivationPath = customPath
		}

		// Derive the key using the specified path
		childKey := masterKey
		for _, segment := range defaultPath {
			childKey, err = childKey.NewChildKey(segment)
			if err != nil {
				return nil, err
			}
		}

		privateKey, err = crypto.ToECDSA(childKey.Key)
		if err != nil {
			return nil, err
		}
	}

	// Generate public key and address
	publicKey := privateKey.Public()
	publicKeyECDSA, ok := publicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("cannot assert type: publicKey is not of type *ecdsa.PublicKey")
	}

	publicKeyBytes := crypto.FromECDSAPub(publicKeyECDSA)
	privateKeyBytes := crypto.FromECDSA(privateKey)

	hash := sha3.NewLegacyKeccak256()
	hash.Write(publicKeyBytes[1:])

	k := new(KeyPair)
	k.network = "ethereum"
	k.private = hexutil.Encode(privateKeyBytes)[2:]
	k.public = hexutil.Encode(hash.Sum(nil)[12:])
	if mnemonic != "" {
		k.mnemonic = mnemonic
		k.derivationPath = derivationPath
	}

	return k, nil
}
