/*
 * Copyright (c) 2018 Apple Inc. All Rights Reserved.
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
#include "SecAssessment.h"
#include "notarization.h"
#include <security_utilities/unix++.h>

namespace Security {
namespace CodeSigning {

bool
isNotarized(const Requirement::Context *context)
{
	if (context && (context->directory || context->packageChecksum)) {
		MacOSError::throwMe(errSecCSUnimplemented);
	}
	return false;
}

CFDataRef
copyStapledTicketInBundle(const std::string& path)
{
	int fd = 0;
	struct stat st;
	uint8_t *ticketData = NULL;
	size_t ticketLength = 0;
	size_t bytesRead = 0;
	CFRef<CFDataRef> data;
	std::string ticketLocation = path + "/Contents/CodeResources";

	secinfo("notarization", "Extracting ticket from bundle: %s", path.c_str());

	fd =  open(ticketLocation.c_str(), O_RDONLY);
	if (fd < 0) {
		// Only print an error if the file exists, otherwise its an expected early exit case.
		if (errno != ENOENT) {
			secerror("cannot open stapled file for reading: %d", errno);
		}
		goto lb_exit;
	}

	if (fstat(fd, &st)) {
		secerror("unable to stat stapling file: %d", errno);
		goto lb_exit;
	}

	if ((st.st_mode & S_IFREG) != S_IFREG) {
		secerror("stapling is not a regular file");
		goto lb_exit;
	}

	if (st.st_size <= INT_MAX) {
		ticketLength = (size_t)st.st_size;
	} else {
		secerror("ticket size was too large: %lld", st.st_size);
		goto lb_exit;
	}

	ticketData = (uint8_t*)malloc(ticketLength);
	if (ticketData == NULL) {
		secerror("unable to allocate data for ticket");
		goto lb_exit;
	}

	bytesRead = read(fd, ticketData, ticketLength);
	if (bytesRead != ticketLength) {
		secerror("unable to read entire ticket from bundle");
		goto lb_exit;
	}

	data.take(makeCFDataMalloc(ticketData, ticketLength));
	if (data.get() == NULL) {
		secerror("unable to create cfdata for notarization");
		goto lb_exit;
	}

lb_exit:
	if (fd) {
		close(fd);
	}
	return data.yield();
}

}
}
