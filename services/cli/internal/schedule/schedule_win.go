package schedule

import (
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

const (
	ScanTaskName     = "TelaraScan"
	ReceiverTaskName = "TelaraReceiver"
)

const scanStartBoundary = "2020-01-01T09:00:00"

func xmlText(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func taskXML(description, exe, arguments, triggers, settings string) string {
	return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>` + xmlText(description) + `</Description>
  </RegistrationInfo>
  <Triggers>
` + triggers + `  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
` + settings + `  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>` + xmlText(exe) + `</Command>
      <Arguments>` + xmlText(arguments) + `</Arguments>
    </Exec>
  </Actions>
</Task>
`
}

func scanTaskXML(exe string) string {
	triggers := `    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>
    <CalendarTrigger>
      <StartBoundary>` + scanStartBoundary + `</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>
    </CalendarTrigger>
`
	return taskXML("Telara device scan", exe, "scan --quiet", triggers, "    <StartWhenAvailable>true</StartWhenAvailable>\n")
}

func receiverTaskXML(exe string) string {
	settings := `    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>
`
	return taskXML("Telara device receiver", exe, "receiver run", "    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>\n", settings)
}

func createTask(name, xmlBody string) (Status, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Status{Platform: "windows"}, err
	}
	dir := filepath.Join(home, ".telara", "tasks")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Status{Platform: "windows"}, err
	}
	path := filepath.Join(dir, name+".xml")
	encoded := []byte{0xff, 0xfe}
	for _, unit := range utf16.Encode([]rune(xmlBody)) {
		encoded = binary.LittleEndian.AppendUint16(encoded, unit)
	}
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		return Status{Platform: "windows"}, err
	}
	if out, err := runCommand("schtasks", "/Create", "/TN", name, "/XML", path, "/F"); err != nil {
		return Status{Platform: "windows", Path: path}, fmt.Errorf("Could not create the scheduled task: %s", strings.TrimSpace(string(out)))
	}
	return Status{Installed: true, Platform: "windows", Path: path}, nil
}

func deleteTask(name string) error {
	if !taskState(name).Installed {
		return nil
	}
	if out, err := runCommand("schtasks", "/Delete", "/TN", name, "/F"); err != nil {
		return fmt.Errorf("Could not delete the scheduled task: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func taskState(name string) Status {
	out, err := runCommand("schtasks", "/Query", "/TN", name)
	if err != nil {
		return Status{Platform: "windows", Detail: strings.TrimSpace(string(out))}
	}
	return Status{Installed: true, Platform: "windows", Path: name}
}
