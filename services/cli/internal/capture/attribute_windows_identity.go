package capture

func signedIdentity(signer, name, hash string) codeIdentity {
	if signer == "" {
		return codeIdentity{Kind: "unsigned", Identity: hash, Strength: "path_hash", CodeID: hash}
	}
	return codeIdentity{Kind: "signed", Identity: signer + ":" + name, Strength: "signed", CodeID: hash, Team: signer}
}
