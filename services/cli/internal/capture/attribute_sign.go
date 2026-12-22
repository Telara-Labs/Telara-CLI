package capture

import "strings"

const appleTeam = "apple"

// identityFromCodesign reads one codesign -dv text. It does not run codesign.
func identityFromCodesign(output, fileHash string) recordedCaller {
	unsigned := recordedCaller{Reported: true, Strength: "path_hash", ProcessKind: "unsigned", ProcessIdentity: fileHash}
	if strings.Contains(output, "code object is not signed at all") || codesignField(output, "Signature") == "adhoc" {
		return unsigned
	}
	identifier := codesignField(output, "Identifier")
	team := codesignTeam(output)
	if identifier == "" || codesignField(output, "TeamIdentifier") == "" {
		return recordedCaller{Reported: true, Strength: StrengthUnknown, ProcessKind: "unknown", ProcessIdentity: fileHash}
	}
	if team == "" {
		return unsigned
	}
	return recordedCaller{
		Reported:        true,
		Strength:        "signed",
		ProcessKind:     "signed",
		ProcessIdentity: team + ":" + identifier,
	}
}

func codesignTeam(output string) string {
	team := codesignField(output, "TeamIdentifier")
	if team != "not set" {
		return team
	}
	if codesignField(output, "Authority") == "Software Signing" {
		return appleTeam
	}
	return ""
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
