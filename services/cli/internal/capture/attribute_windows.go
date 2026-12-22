//go:build windows

package capture

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

func identifyForPlatform(conn net.Conn) (int, recordedCaller, error) {
	local, remote, err := connEndpoints(conn)
	if err != nil {
		return 0, recordedCaller{}, err
	}
	lookup := func() (int, int, error) {
		pid, err := tcpOwner(context.Background(), remote, local)
		return pid, os.Getuid(), err
	}
	pid, uid, err := lookup()
	if err != nil {
		return 0, recordedCaller{}, err
	}
	return identifyPeerChain(pid, uid, windowsView{}, lookup)
}

func tcpOwner(ctx context.Context, client, server *net.TCPAddr) (int, error) {
	clientIP, serverIP := client.IP.To4(), server.IP.To4()
	if clientIP == nil || serverIP == nil {
		return 0, fmt.Errorf("capture peer is not an IPv4 loopback connection")
	}
	get := windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")
	const familyIPv4, ownerPIDConnections, established = 2, 4, 5
	size := uint32(0)
	table := []byte(nil)
	for attempt := 0; ; attempt++ {
		var first *byte
		if len(table) > 0 {
			first = &table[0]
		}
		status, _, _ := get.Call(uintptr(unsafe.Pointer(first)), uintptr(unsafe.Pointer(&size)), 0, familyIPv4, ownerPIDConnections, 0)
		if status == 0 && first != nil {
			break
		}
		if (status != 0 && windows.Errno(status) != windows.ERROR_INSUFFICIENT_BUFFER) || attempt == 16 || ctx.Err() != nil {
			return 0, fmt.Errorf("capture could not read the whole TCP table: %w", windows.Errno(status))
		}
		table = make([]byte, size)
	}
	const rowSize = 24
	count := int(binary.LittleEndian.Uint32(table))
	port := func(b []byte) int { return int(binary.BigEndian.Uint16(b)) }
	for i := range count {
		row := table[4+i*rowSize:]
		if binary.LittleEndian.Uint32(row) == established &&
			net.IP(row[4:8]).Equal(clientIP) && port(row[8:]) == client.Port &&
			net.IP(row[12:16]).Equal(serverIP) && port(row[16:]) == server.Port {
			if pid := int(binary.LittleEndian.Uint32(row[20:])); pid != os.Getpid() {
				return pid, nil
			}
		}
	}
	return 0, fmt.Errorf("capture peer process was not found")
}

type windowsView struct{}

func openProcess(pid int) (windows.Handle, error) {
	return windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
}

func (windowsView) lineage(pid int) (int, uint64, error) {
	process, err := openProcess(pid)
	if err != nil {
		return 0, 0, err
	}
	defer windows.CloseHandle(process)
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(process, &created, &exited, &kernel, &user); err != nil {
		return 0, 0, err
	}
	var basic windows.PROCESS_BASIC_INFORMATION
	if err := windows.NtQueryInformationProcess(process, windows.ProcessBasicInformation, unsafe.Pointer(&basic), uint32(unsafe.Sizeof(basic)), nil); err != nil {
		return 0, 0, err
	}
	return int(basic.InheritedFromUniqueProcessId), uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime), nil
}

func (windowsView) executable(pid int) (string, error) {
	process, err := openProcess(pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(process)
	buffer := make([]uint16, 32768)
	size := uint32(len(buffer))
	if err := windows.QueryFullProcessImageName(process, 0, &buffer[0], &size); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buffer[:size]), nil
}

func (windowsView) command(pid int) ([]string, error) {
	process, err := openProcess(pid)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(process)
	const commandLineInformation = 60
	var needed uint32
	_ = windows.NtQueryInformationProcess(process, commandLineInformation, nil, 0, &needed)
	if needed == 0 {
		return nil, fmt.Errorf("capture command line is unavailable")
	}
	buffer := make([]byte, needed)
	if err := windows.NtQueryInformationProcess(process, commandLineInformation, unsafe.Pointer(&buffer[0]), needed, &needed); err != nil {
		return nil, err
	}
	line := (*windows.NTUnicodeString)(unsafe.Pointer(&buffer[0])).String()
	args, err := windows.DecomposeCommandLine(line)
	if err != nil || len(args) == 0 {
		return args, err
	}
	if ext := filepath.Ext(args[0]); strings.EqualFold(ext, ".exe") {
		args[0] = args[0][:len(args[0])-len(ext)]
	}
	return args, nil
}

func (windowsView) isInit() bool { return false }

var windowsSignatures sync.Map

type windowsFileVersion struct {
	path           string
	size, modified int64
}

func (windowsView) identify(_ int, path string) (codeIdentity, error) {
	info, err := os.Stat(path)
	if err != nil {
		return codeIdentity{}, err
	}
	version := windowsFileVersion{path, info.Size(), info.ModTime().UnixNano()}
	if cached, ok := windowsSignatures.Load(version); ok {
		return cached.(codeIdentity), nil
	}
	hash, err := hashFile(path)
	if err != nil {
		return codeIdentity{}, err
	}
	signer, err := executableSigner(path)
	if err != nil {
		return codeIdentity{}, err
	}
	id := signedIdentity(signer, strings.ToLower(filepath.Base(path)), hash)
	windowsSignatures.Store(version, id)
	return id, nil
}

func executableSigner(path string) (string, error) {
	if verifyFile(path) == nil {
		return embeddedSigner(path)
	}
	catalog, err := signingCatalog(path)
	if err != nil || catalog == "" {
		return "", err
	}
	if verifyFile(catalog) != nil {
		return "", nil
	}
	return embeddedSigner(catalog)
}

func verifyFile(path string) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	file := &windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: name}
	data := &windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(file),
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		ProvFlags:                       windows.WTD_CACHE_ONLY_URL_RETRIEVAL,
	}
	result := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	return result
}

func embeddedSigner(path string) (string, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	var store, message windows.Handle
	flags := uint32(windows.CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED | windows.CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED)
	if err := windows.CryptQueryObject(windows.CERT_QUERY_OBJECT_FILE, unsafe.Pointer(name), flags,
		windows.CERT_QUERY_FORMAT_FLAG_BINARY, 0, nil, nil, nil, &store, &message, nil); err != nil {
		return "", fmt.Errorf("capture read signature of %s: %w", path, err)
	}
	defer windows.CertCloseStore(store, 0)
	crypt32 := windows.NewLazySystemDLL("crypt32.dll")
	defer crypt32.NewProc("CryptMsgClose").Call(uintptr(message))
	const signerCertInfo, findSubjectCert = 7, 0x000b0000
	get := crypt32.NewProc("CryptMsgGetParam")
	var size uint32
	if ok, _, callErr := get.Call(uintptr(message), signerCertInfo, 0, 0, uintptr(unsafe.Pointer(&size))); ok == 0 || size == 0 {
		return "", fmt.Errorf("capture read signer of %s: %w", path, callErr)
	}
	info := make([]byte, size)
	if ok, _, callErr := get.Call(uintptr(message), signerCertInfo, 0, uintptr(unsafe.Pointer(&info[0])), uintptr(unsafe.Pointer(&size))); ok == 0 {
		return "", fmt.Errorf("capture read signer of %s: %w", path, callErr)
	}
	found, err := windows.CertFindCertificateInStore(store, windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING,
		0, findSubjectCert, unsafe.Pointer(&info[0]), nil)
	if err != nil {
		return "", fmt.Errorf("capture find signer certificate of %s: %w", path, err)
	}
	defer windows.CertFreeCertificateContext(found)
	cert, err := x509.ParseCertificate(unsafe.Slice(found.EncodedCert, found.Length))
	if err != nil {
		return "", err
	}
	if len(cert.Subject.Organization) == 1 {
		return cert.Subject.Organization[0], nil
	}
	if cert.Subject.CommonName == "" {
		return "", errors.New("capture signer certificate names nobody")
	}
	return cert.Subject.CommonName, nil
}

func signingCatalog(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	wintrust := windows.NewLazySystemDLL("wintrust.dll")
	for _, algorithm := range []string{"SHA256", "SHA1"} {
		name, err := windows.UTF16PtrFromString(algorithm)
		if err != nil {
			return "", err
		}
		var admin uintptr
		if ok, _, callErr := wintrust.NewProc("CryptCATAdminAcquireContext2").Call(uintptr(unsafe.Pointer(&admin)), 0, uintptr(unsafe.Pointer(name)), 0, 0); ok == 0 {
			return "", fmt.Errorf("capture open catalog database: %w", callErr)
		}
		release := func() { _, _, _ = wintrust.NewProc("CryptCATAdminReleaseContext").Call(admin, 0) }
		hash := make([]byte, 64)
		size := uint32(len(hash))
		if ok, _, callErr := wintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2").Call(admin, file.Fd(), uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&hash[0])), 0); ok == 0 {
			release()
			return "", fmt.Errorf("capture hash %s: %w", path, callErr)
		}
		catalog, _, _ := wintrust.NewProc("CryptCATAdminEnumCatalogFromHash").Call(admin, uintptr(unsafe.Pointer(&hash[0])), uintptr(size), 0, 0)
		if catalog == 0 {
			release()
			continue
		}
		var info struct {
			size uint32
			file [windows.MAX_PATH]uint16
		}
		info.size = uint32(unsafe.Sizeof(info))
		ok, _, callErr := wintrust.NewProc("CryptCATCatalogInfoFromContext").Call(catalog, uintptr(unsafe.Pointer(&info)), 0)
		_, _, _ = wintrust.NewProc("CryptCATAdminReleaseCatalogContext").Call(admin, catalog, 0)
		release()
		if ok == 0 {
			return "", fmt.Errorf("capture read catalog of %s: %w", path, callErr)
		}
		return windows.UTF16ToString(info.file[:]), nil
	}
	return "", nil
}
