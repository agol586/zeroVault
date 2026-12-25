package main

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <bsm/audit.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>

// Both ends pin their peer to the signed executable shipped in the same bundle.
static int verifyApp(int fd, const char *path) {
    uid_t uid; gid_t gid;
    audit_token_t token; socklen_t size = sizeof(token);
    if(getpeereid(fd,&uid,&gid) || uid != getuid() || getsockopt(fd,SOL_LOCAL,LOCAL_PEERTOKEN,&token,&size) || size != sizeof(token)) return 0;
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL,(const UInt8*)path,strlen(path),true);
    CFDataRef bytes = CFDataCreate(NULL,(UInt8*)&token,sizeof(token));
    const void *k[] = { kSecGuestAttributeAudit }, *v[] = { bytes };
    CFDictionaryRef attrs = CFDictionaryCreate(NULL,k,v,1,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    SecStaticCodeRef expected = NULL, actual = NULL;
    SecCodeRef peer = NULL, self = NULL;
    CFDictionaryRef info = NULL, peerInfo = NULL, selfInfo = NULL;
    int ok = SecStaticCodeCreateWithPath(url,kSecCSDefaultFlags,&expected)==0 &&
        SecStaticCodeCheckValidity(expected,kSecCSCheckNestedCode | kSecCSStrictValidate,NULL)==0 &&
        SecCodeCopyGuestWithAttributes(NULL,attrs,kSecCSDefaultFlags,&peer)==0 &&
        SecCodeCheckValidity(peer,kSecCSDefaultFlags,NULL)==0 &&
        SecCodeCopyStaticCode(peer,kSecCSDefaultFlags,&actual)==0 &&
        SecCodeCopySigningInformation(expected,kSecCSSigningInformation,&info)==0 &&
        SecCodeCopySigningInformation(actual,kSecCSSigningInformation,&peerInfo)==0 &&
        SecCodeCopySelf(kSecCSDefaultFlags,&self)==0 &&
        SecCodeCopySigningInformation(self,kSecCSSigningInformation,&selfInfo)==0;
    if(ok) {
        CFTypeRef hash = CFDictionaryGetValue(info,kSecCodeInfoUnique);
        CFTypeRef other = CFDictionaryGetValue(peerInfo,kSecCodeInfoUnique);
        CFTypeRef selfTeam = CFDictionaryGetValue(selfInfo,kSecCodeInfoTeamIdentifier);
        CFTypeRef peerTeam = CFDictionaryGetValue(peerInfo,kSecCodeInfoTeamIdentifier);
        int sameTeam = (!selfTeam && !peerTeam) || (selfTeam && peerTeam && CFEqual(selfTeam,peerTeam));
        ok = sameTeam && hash && other && CFEqual(hash,other);
    }
    if(info) CFRelease(info); if(peerInfo) CFRelease(peerInfo); if(selfInfo) CFRelease(selfInfo);
    if(actual) CFRelease(actual); if(expected) CFRelease(expected); if(peer) CFRelease(peer); if(self) CFRelease(self);
    CFRelease(url); CFRelease(bytes); CFRelease(attrs);
    return ok;
}
*/
import "C"
import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"unsafe"
)

func verifyServer(conn *net.UnixConn) error {
	path, err := os.Executable()
	if err != nil {
		return err
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	bundle := filepath.Clean(filepath.Join(filepath.Dir(path), "..", ".."))
	name := C.CString(bundle)
	defer C.free(unsafe.Pointer(name))
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	matched := false
	if err = raw.Control(func(fd uintptr) { matched = C.verifyApp(C.int(fd), name) != 0 }); err != nil {
		return err
	}
	if !matched {
		return errors.New("ZeroVault server signature mismatch; use the zv binary bundled with the app")
	}
	return nil
}
