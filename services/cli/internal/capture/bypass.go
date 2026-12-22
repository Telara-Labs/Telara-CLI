package capture

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// BypassRecord is one fail-open call kept until the next contact. It has no
// field for a prompt, a path query, or a response body.
type BypassRecord struct {
	Class string    `json:"class"`
	Dest  string    `json:"dest"`
	At    time.Time `json:"at"`
	Bytes int64     `json:"bytes"`
}

func readBypassFile(path string) ([]BypassRecord, error) {
	body, plain, err := readSealed(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(body) == 0 {
		return nil, nil
	}
	var records []BypassRecord
	if err := json.Unmarshal(body, &records); err != nil {
		return nil, fmt.Errorf("capture bypass queue is not valid JSON")
	}
	if len(records) > offlineQueueCap {
		return nil, fmt.Errorf("bypass queue is full")
	}
	if plain {
		if err := writeBypassFile(path, records); err != nil {
			return nil, err
		}
	}
	return records, nil
}

func writeBypassFile(path string, records []BypassRecord) error {
	if records == nil {
		records = []BypassRecord{}
	}
	return writeRecord(path, records)
}

// appendBypass stores one record. The record past the cap is not written.
func appendBypass(path string, record BypassRecord) error {
	records, err := readBypassFile(path)
	if err != nil {
		return err
	}
	if len(records) >= offlineQueueCap {
		return fmt.Errorf("bypass queue is full")
	}
	return writeBypassFile(path, append(records, record))
}

// flushBypassFile hands the records to upload and clears the file only after
// the upload returns nil. A missing upload or a failed upload leaves the file.
func flushBypassFile(path string, upload func([]BypassRecord) error) error {
	records, err := readBypassFile(path)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return nil
	}
	if upload == nil {
		return fmt.Errorf("bypass upload is not configured")
	}
	if err := upload(records); err != nil {
		return err
	}
	return writeBypassFile(path, nil)
}
