/*
 * Copyright (c) 2006,2011,2013-2014 Apple Inc. All Rights Reserved.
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
// csprocess - UNIX process implementation of the Code Signing Host Interface
//
#include "csprocess.h"
#include "cskernel.h"
#include <bsm/libbsm.h>
#include <libproc.h>
#include <sys/param.h>	// MAXPATHLEN

namespace Security {
namespace CodeSigning {


//
// Construct a running process representation
//
ProcessCode::ProcessCode(pid_t pid, const audit_token_t* token)
	: SecCode(KernelCode::active()), mPid(pid)
{
	if (token)
		mAudit = new audit_token_t(*token);
	else
		mAudit = NULL;
}


//
// The path of the program that the process executes.
// Pass the audit token if we have it, or just the pid if we don't.
//
std::string ProcessCode::executablePath() const
{
	if (mAudit && audit_token_to_pid(*mAudit) != mPid)
		MacOSError::throwMe(errSecCSNoSuchCode);
	char path[2 * MAXPATHLEN];	// reasonable upper limit
	int length = mAudit ? ::proc_pidpath_audittoken(mAudit, path, sizeof(path))
		: ::proc_pidpath(mPid, path, sizeof(path));
	if (length <= 0)
		UnixError::throwMe();
	return path;
}


} // CodeSigning
} // Security
