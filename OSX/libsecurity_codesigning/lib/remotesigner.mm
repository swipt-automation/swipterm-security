/*
 * Copyright (c) 2022 Apple Inc. All Rights Reserved.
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

#import "remotesigner.h"
#import <security_utilities/cfmunge.h>

#import <Security/CMSEncoder.h>
#import <Security/CMSPrivate.h>
#import <Security/SecIdentityPriv.h>
#import <Security/SecItem.h>
#import <Security/SecKeyPriv.h>


namespace Security {
namespace CodeSigning {

//
// The private key of a remote signer, which signs digests with the handler.
//
struct RemoteKey {
	SecCodeRemoteSignHandler handler;
	CFRef<SecKeyRef> publicKey;
	bool failed;
};

static OSStatus
initRemoteKey(SecKeyRef key, const uint8_t *remoteKey, CFIndex, SecKeyEncoding)
{
	key->key = (void *)remoteKey;
	return errSecSuccess;
}

static size_t
remoteKeyBlockSize(SecKeyRef key)
{
	return SecKeyGetBlockSize(((RemoteKey *)key->key)->publicKey);
}

static CFDictionaryRef
copyRemoteKeyAttributes(SecKeyRef key)
{
	CFRef<CFDictionaryRef> attributes = SecKeyCopyAttributes(((RemoteKey *)key->key)->publicKey);
	CFMutableDictionaryRef remoteAttributes = CFDictionaryCreateMutableCopy(NULL, 0, attributes);
	CFDictionarySetValue(remoteAttributes, kSecAttrKeyClass, kSecAttrKeyClassPrivate);
	return remoteAttributes;
}

static SecKeyRef
copyRemotePublicKey(SecKeyRef key)
{
	return (SecKeyRef)CFRetain(((RemoteKey *)key->key)->publicKey);
}

static CFTypeRef
copyRemoteKeyResult(SecKeyRef key, SecKeyOperationType operation, SecKeyAlgorithm algorithm, CFArrayRef,
					SecKeyOperationMode mode, CFTypeRef digest, CFTypeRef, CFErrorRef *)
{
	if (operation != kSecKeyOperationTypeSign ||
		!(CFEqual(algorithm, kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA256) ||
		  CFEqual(algorithm, kSecKeyAlgorithmECDSASignatureDigestX962SHA256))) {
		return kCFNull;
	}
	if (mode == kSecKeyOperationModeCheckIfSupported) {
		return kCFBooleanTrue;
	}
	RemoteKey *remoteKey = (RemoteKey *)key->key;
	CFDataRef signature = remoteKey->handler((CFDataRef)digest, kSecCodeSignatureHashSHA256, algorithm);
	remoteKey->failed = signature == NULL;
	return signature;
}

static const SecKeyDescriptor remoteKeyDescriptor = {
	.version = kSecKeyDescriptorVersion,
	.name = "RemoteSigner",
	.init = initRemoteKey,
	.blockSize = remoteKeyBlockSize,
	.copyDictionary = copyRemoteKeyAttributes,
	.copyPublicKey = copyRemotePublicKey,
	.copyOperationResult = copyRemoteKeyResult,
};

OSStatus
doRemoteSigning(const CodeDirectory *cd,
				CFDictionaryRef hashDict,
				CFArrayRef hashList,
				CFAbsoluteTime signingTime,
				CFArrayRef certificateChain,
				SecCodeRemoteSignHandler signHandler,
				CFDataRef *outputCMS)
{
	// Verify all inputs are valid.
	if (cd == NULL || cd->length() == 0) {
		secerror("Remote signing requires valid code directory.");
		return errSecParam;
	} else if (outputCMS == NULL) {
		secerror("Remote signing requires output CMS parameter.");
		return errSecParam;
	} else if (hashDict == NULL) {
		secerror("Remote signing requires hash dictionary.");
		return errSecParam;
	} else if (hashList == NULL) {
		secerror("Remote signing requires hash list.");
		return errSecParam;
	} else if (signHandler == NULL) {
		secerror("Remote signing requires signing block.");
		return errSecParam;
	} else if (certificateChain == NULL || CFArrayGetCount(certificateChain) == 0) {
		secerror("Unable to perform remote signing with no certificates: %@", certificateChain);
		return errSecParam;
	}

	SecCertificateRef leaf = (SecCertificateRef)CFArrayGetValueAtIndex(certificateChain, 0);
	RemoteKey remoteKey = { signHandler, SecCertificateCopyKey(leaf), false };
	if (!remoteKey.publicKey) {
		return errSecCSCMSConstructionFailed;
	}
	CFRef<SecKeyRef> key = SecKeyCreate(NULL, &remoteKeyDescriptor, (const uint8_t *)&remoteKey, sizeof(remoteKey), kSecKeyEncodingRaw);
	CFRef<SecIdentityRef> identity = SecIdentityCreate(NULL, leaf, key);

	CFRef<CFMutableArrayRef> issuers = CFArrayCreateMutableCopy(NULL, 0, certificateChain);
	CFArrayRemoveValueAtIndex(issuers, 0);

	CFRef<CMSEncoderRef> cms;
	MacOSError::check(CMSEncoderCreate(&cms.aref()));
	MacOSError::check(CMSEncoderSetCertificateChainMode(cms, kCMSCertificateSignerOnly));
	MacOSError::check(CMSEncoderAddSupportingCerts(cms, issuers));
	MacOSError::check(CMSEncoderAddSigners(cms, identity));
	MacOSError::check(CMSEncoderSetSignerAlgorithm(cms, kCMSEncoderDigestAlgorithmSHA256));
	MacOSError::check(CMSEncoderSetHasDetachedContent(cms, true));

	if (signingTime != 0) {
		MacOSError::check(CMSEncoderAddSignedAttributes(cms, kCMSAttrSigningTime));
		MacOSError::check(CMSEncoderSetSigningTime(cms, signingTime));
	}

	MacOSError::check(CMSEncoderAddSignedAttributes(cms, kCMSAttrAppleCodesigningHashAgilityV2));
	MacOSError::check(CMSEncoderSetAppleCodesigningHashAgilityV2(cms, hashDict));

	CFTemp<CFDictionaryRef> v1HashDict("{cdhashes=%O}", hashList);
	CFRef<CFDataRef> hashAgilityV1Attribute = makeCFData(v1HashDict.get());
	MacOSError::check(CMSEncoderAddSignedAttributes(cms, kCMSAttrAppleCodesigningHashAgility));
	MacOSError::check(CMSEncoderSetAppleCodesigningHashAgility(cms, hashAgilityV1Attribute));

	MacOSError::check(CMSEncoderUpdateContent(cms, cd, cd->length()));
	OSStatus status = CMSEncoderCopyEncodedContent(cms, outputCMS);
	return remoteKey.failed ? errSecCSRemoteSignerFailed : status;
}

}
}
