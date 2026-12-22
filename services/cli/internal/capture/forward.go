package capture

import (
	"fmt"
	"time"
)

// maxRequestBytes is the body cap the mediated core already uses. A larger
// body is refused before it is buffered.
const maxRequestBytes = 32 << 20

// refuseOversize reports request_too_large when n is above the body cap.
// A negative length is also refused. Zero is an empty body and is allowed.
func refuseOversize(n int64) error {
	if n < 0 || n > maxRequestBytes {
		return fmt.Errorf("request_too_large")
	}
	return nil
}

// Event is one captured call. It has no field for a prompt, a tool argument,
// or a response body. Bytes is a count.
type Event struct {
	Time          time.Time
	Class         string
	Dest          string
	Status        int
	Bytes         int64
	Caller        recordedCaller
	Bypassed      bool
	UpstreamProxy string
	InspectedBy   string
	// Protocol is the name sniffed from the first tunneled bytes. The bytes
	// themselves are not a field.
	Protocol  string
	Rule      string
	Uncovered string
}

// recordedCaller is the proven identity kept with an event. It stores the
// audit strings only.
type recordedCaller struct {
	Reported        bool
	DeviceID        string
	ClientKind      string
	Strength        string
	ProcessKind     string
	ProcessIdentity string
	ParentChain     []string
	ChainTruncated  bool
	Chain           *ProcessChain
}
