package capture

import "strings"

// identityFromCodesign reads one codesign -dv text. It does not run codesign.
// A signed binary is TeamIdentifier:Identifier. An unsigned binary keeps the
// file hash. A text that names neither is unknown and still keeps the hash.
func identityFromCodesign(output, fileHash string) recordedCaller {
	if strings.Contains(output, "code object is not signed at all") {
		return recordedCaller{Reported: true, Strength: "path_hash", ProcessKind: "unsigned", ProcessIdentity: fileHash}
	}
	identifier := codesignField(output, "Identifier")
	team := codesignField(output, "TeamIdentifier")
	if identifier == "" || team == "" {
		return recordedCaller{Reported: true, Strength: StrengthUnknown, ProcessKind: "unknown", ProcessIdentity: fileHash}
	}
	return recordedCaller{
		Reported:        true,
		Strength:        "signed",
		ProcessKind:     "signed",
		ProcessIdentity: team + ":" + identifier,
	}
}

func codesignField(output, name string) string {
	prefix := name + "="
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return ""
}

// StrengthUnknown is the strength when the signature text did not decide.
const StrengthUnknown = "unknown"
