/*
 * Copyright (c) 2006-2007,2011-2013 Apple Inc. All Rights Reserved.
 * 
 * @APPLE_LICENSE_HEADER_START@
 * 
 * This file contains Original Code and/or Modifications of Original Code
 * as defined in and that are subject to the Apple Public Source License
 * Version 2.0 (the 'License'). You may not use this file except in
 * compliance with the License. Please obtain a copy of the License at
 * http://www.opensource.apple.com/apsl/ and read it before using this
 * file.
 * 
 * The Original Code and all software distributed under the License are
 * distributed on an 'AS IS' basis, WITHOUT WARRANTY OF ANY KIND, EITHER
 * EXPRESS OR IMPLIED, AND APPLE HEREBY DISCLAIMS ALL SUCH WARRANTIES,
 * INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE, QUIET ENJOYMENT OR NON-INFRINGEMENT.
 * Please see the License for the specific language governing rights and
 * limitations under the License.
 * 
 * @APPLE_LICENSE_HEADER_END@
 */

//
// cskernel - Kernel implementation of the Code Signing Host Interface.
//
// The kernel host currently supports only UNIX processes as guests.
// It tracks then by their pid. Perhaps one day we'll get a more stable
// means of tracking processes that doesn't involve reusing identifiers.
//
// The kernel host could represent non-process guests one day. One candidate
// are Kernel Extensions.
//
#include "cskernel.h"
#include "csprocess.h"
#include "kerneldiskrep.h"
#include "machorep.h"
#include <bsm/libbsm.h>
#include <kern/cs_blobs.h>
#include <security_utilities/cfmunge.h>

namespace Security {
namespace CodeSigning {


//
// The running-kernel singletons
//
ModuleNexus<KernelCode::Globals> KernelCode::globals;

KernelCode::Globals::Globals()
{
	code = new KernelCode;
	staticCode = new KernelStaticCode;
}

KernelCode::KernelCode()
	: SecCode(NULL)
{
}

KernelStaticCode::KernelStaticCode()
	: SecStaticCode(new KernelDiskRep())
{
}


//
// Identify our guests (UNIX processes) by attribute.
// We support either pid or audit token (which contains the pid). If we get both,
// we record them both and let the kernel sort them out.
// Note that we don't actually validate the pid here; if it's invalid, we'll notice
// when we look for its executable later.
//
SecCode *KernelCode::locateGuest(CFDictionaryRef attributes)
{
#if TARGET_OS_OSX
	CFNumberRef pidNumber = NULL;
	CFDataRef auditData = NULL;
	cfscan(attributes, "{%O=%NO}", kSecGuestAttributePid, &pidNumber);
	cfscan(attributes, "{%O=%XO}", kSecGuestAttributeAudit, &auditData);
	if (pidNumber == NULL && auditData == NULL)
		MacOSError::throwMe(errSecCSUnsupportedGuestAttributes);

	// Extract information from pid and audit token as presented. We need at least one.
	if (auditData && CFDataGetLength(auditData) != sizeof(audit_token_t))
		MacOSError::throwMe(errSecCSInvalidAttributeValues);
	pid_t pid = 0;
	audit_token_t* audit = NULL;
	if (pidNumber)
		pid = cfNumber<pid_t>(pidNumber);
	if (auditData)
		audit = (audit_token_t*)CFDataGetBytePtr(auditData);
	if (audit && pid == 0)
		pid = audit_token_to_pid(*audit);

	return (new ProcessCode(pid, audit))->retain();
#else
    MacOSError::throwMe(errSecCSUnimplemented);
#endif
}


//
// We map guests to disk by the path of their executable. What the kernel knows of a process
// is the signature of the runner that loaded the guest, so there is no dynamic identity.
//
SecStaticCode *KernelCode::identifyGuest(SecCode *iguest, CFDataRef *cdhash)
{
	if (ProcessCode *guest = dynamic_cast<ProcessCode *>(iguest)) {
		SecPointer<SecStaticCode> code = new ProcessStaticCode(DiskRep::bestGuess(guest->executablePath()));
		CODESIGN_GUEST_IDENTIFY_PROCESS(guest, guest->pid(), code);
		return code.yield();
	}
	MacOSError::throwMe(errSecCSNoSuchCode);
}


//
// The guest has the status that the kernel gives to a process when it executes such code.
//
SecCodeStatus KernelCode::getGuestStatus(SecCode *iguest)
{
	if (ProcessCode *guest = dynamic_cast<ProcessCode *>(iguest)) {
		try {
			guest->executablePath();
		} catch (const UnixError &) {
			MacOSError::throwMe(errSecCSNoSuchCode);	// the process is gone
		}
		SecStaticCode *code = guest->staticCode();
		if (!code->isSigned())
			return 0;
		return CS_VALID | CS_SIGNED | (code->codeDirectory(false)->flags & CS_ALLOWED_MACHO);
	} else
		MacOSError::throwMe(errSecCSNoSuchCode);
}


//
// The flags of the process belong to the runner
//
void KernelCode::changeGuestStatus(SecCode *iguest, SecCodeStatusOperation operation, CFDictionaryRef arguments)
{
	if (dynamic_cast<ProcessCode *>(iguest) == NULL)
		MacOSError::throwMe(errSecCSNoSuchCode);
	if (operation != kSecCodeOperationNull)
		MacOSError::throwMe(errSecCSUnimplemented);
}


//
// The StaticCode for the running kernel is explicit.
// We can't ask our own host for it, naturally.
//
void KernelCode::identify()
{
	mStaticCode.take(globals().staticCode->retain());
	// the kernel isn't currently signed, so we don't get a cdHash for it
}


} // CodeSigning
} // Security
