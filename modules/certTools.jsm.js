/*
 * certTools.jsm.js
 *
 * Version: 2026-11-28
 *
 * Copyright (c) 2026 dodmi
 *
 * This software is licensed under the terms of the MIT License.
 *
 * The above copyright and license notice shall be
 * included in all copies or substantial portions of the Software.
 */

// options for ESLint
/* global Components, Services, atob */
/* global Logging, stringEqual, encodeSVGtoBase64, fetchWebResource, blobToArrayBuffer, copy */
/* exported EXPORTED_SYMBOLS, getHash, getFingerprint, getCommonName, getValidNotAfter, getValidNotBefore, getEndEntitityCert, getRootCACert, getBimiHashData, getBimiSVGData, getAlternativeDomainNames, getLogoTypeData, convertB64CerttoPEM, convertPEMtoB64Cert, convertPEMtoB64CertArray, createX509CertObj, testBIMICert, testPEMformat, testCertValidity, testChainValidity */

"use strict";

var EXPORTED_SYMBOLS = [
	"getHash",
	"getFingerprint",
	"getCommonName",
	"getValidNotBefore",
	"getValidNotAfter",
	"getEndEntitityCert",
	"getRootCACert",
	"getBimiHashData",
	"getBimiSVGData",
	"getAlternativeDomainNames",
	"getLogoTypeData",

	"convertPEMtoB64CertArray",
	"convertPEMtoB64Cert",
	"convertB64CerttoPEM",

	"createX509CertObj",

	"testBIMICert",
	"testCertValidity",
	"testChainValidity",
	"testPEMformat"
];

// @ts-expect-error
const Cu = Components.utils;

Cu.import("resource://gre/modules/Services.jsm");

Cu.import("resource://dkim_verifier/logging.jsm.js");
Cu.import("resource://dkim_verifier/helper.jsm.js");

var RSA = {};
RSA.navigator = {};
RSA.navigator.appName = "Netscape";
RSA.exports = {};
RSA.module = { exports: RSA.exports };
Services.scriptloader.loadSubScript("resource://dkim_verifier_3p/rsasign/jsrsasign-all.js", RSA, "UTF-8");

// @ts-expect-error
const log = Logging.getLogger("CERTTOOLS");

/**
 * Computes the hash for a given string value and using algorithm and returns the hex value
 *
 * @param {String} str a value
 * @param {String} hashAlgorithm: "md2", "md5", "sha1", "sha256", "sha384", "sha512"
 * @param {String} outputFormat: "bin", "hex", "b64"
 * @returns {String}
 * @throws {Error}
 */
let getHash = function(str, hashAlgorithm, outputFormat) {
	/*
	 * Converts a string to an array bytes
	 * characters >255 have their hi-byte silently ignored.
	 */
	function rstr2byteArray(str) {
		const res = new Array(str.length);
		for (let i = 0; i < str.length; i++) {
			res[i] = str.charCodeAt(i) & 0xFF;
		}
		return res;
	}

	// return the two-digit hexadecimal code for a byte
	function toHexString(charCode) {
		return ("0" + charCode.toString(16)).slice(-2);
	}

	const hasher = Components.classes["@mozilla.org/security/hash;1"].createInstance(Components.interfaces.nsICryptoHash);
	hasher.initWithString(hashAlgorithm);
	const data = rstr2byteArray(str);
	hasher.update(data, data.length);

	switch (outputFormat) {
		case "bin":
			return hasher.finish(false);
		case "hex":
			// true for base-64, false for binary data output
			var hash = hasher.finish(false);
			// convert the binary hash data to a hex string.
			hash = hash.split("").map(e => toHexString(e.charCodeAt(0))).join("");
			return hash;
		case "b64":
			// true for base-64, false for binary data output
			return hasher.finish(true);
		default:
			throw new Error("unsupported hash output selected");
	}
};

/**
 * Takes a Base64 encoded cert, returns the certificates fingerprint
 *
 * @param {String} certString
 * @returns {String}
 */
let getFingerprint = function(certString) {
	const b64Cert = testPEMformat(certString) ? convertPEMtoB64Cert(certString) : certString;
	const rawFP = getHash(atob(b64Cert), "sha256", "hex");
	const fpMatcher = rawFP.toUpperCase().match(/.{2,2}/g);
	if (fpMatcher) {
		return fpMatcher.join(':');
	}
	return "";
};

/**
 * Takes a Base64 encoded cert, returns the common name
 *
 * @param {String} certString
 * @returns {String}
 */
let getCommonName = function(certString) {
	const cert = createX509CertObj(certString);
	const cnMatcher = cert.getSubjectString().match(/\/CN=([^/]+)/);
	return cnMatcher.length >= 1 ? cnMatcher[1] : "";
};

/**
 * Takes a Base64 encoded cert, returns notBefore
 *
 * @param {String} certString
 * @returns {Date}
 */
let getValidNotBefore = function(certString) {
	const cert = createX509CertObj(certString);
	return RSA.zulutodate(cert.getNotBefore());
};

/**
 * Takes a Base64 encoded cert, returns notAfter
 *
 * @param {String} certString
 * @returns {Date}
 */
let getValidNotAfter = function(certString) {
	const cert = createX509CertObj(certString);
	return RSA.zulutodate(cert.getNotAfter());
};

/**
 * Takes a cert string, returns true, if it PEM certificate headers and footers, else false
 *
 * @param {String} certString
 * @returns {Boolean}
 */
let testPEMformat = function(certString) {
	return certString.match(/-----BEGIN [A-Z0-9 ]+-----/) !== null
			&& certString.match(/-----END [A-Z0-9 ]+-----/) !== null;
};

/**
 * Takes a PEM cert (also chain) string and returns an array of cleaned Base64 certificate strings (one for each certificate)
 * PEM: Base64 encoded certificate(s) with
 * -----BEGIN CERTIFICATE----- / -----END CERTIFICATE----- marker
 *
 * @param {String} certString PEM cert(s) string
 * @returns {String[]} Array of Base64 encoded certificate strings
 */
let convertPEMtoB64CertArray = function(certString) {
	if (!certString) { return []; }
	let dataStart = certString.match(/-----BEGIN [A-Z0-9 ]+-----/);
	if (dataStart === null || dataStart.index === undefined) { return []; }
	certString = certString.substring(dataStart.index);
	certString = certString.replace(/-----BEGIN [A-Z0-9 ]+-----/g, '----');
	certString = certString.replace(/-----END [A-Z0-9 ]+-----/g, '----');
	certString = certString.replace(/\s+/g, '');
	const res = [];
	for (const cert of certString.split('----')) {
		if (cert.trim()) {
			res.push(cert);
		}
	}
	return res;
};

/**
 * Takes a PEM cert string and returns a stripped Base64 string
 * PEM: Base64 encoded certificate(s) with
 * -----BEGIN CERTIFICATE----- / -----END CERTIFICATE----- marker
 *
 * @param {String} certString PEM cert(s) string
 * @returns {String} Base64 encoded certificate string
 */
let convertPEMtoB64Cert = function(certString) {
	return convertPEMtoB64CertArray(certString)[0];
};

/**
 * Checks and sanitizes a certificate input string and creates a X509 cert object for rsasign
 *
 * @param {String} certString
 * @returns {Object|undefined}
 */
let createX509CertObj = function(certString) {
	const b64Cert = !testPEMformat(certString) ? convertB64CerttoPEM(certString) : certString;
	const certObj = new RSA.X509();
	try {
		certObj.readCertPEM(b64Cert);
	} catch (error) {
		log.error("The certificate data is corrupt", error);
		return undefined;
	}
	return certObj;
};

/**
 * Takes a Bas64 cert string and returns PEM string
 * PEM: Base64 encoded certificate with
 * -----BEGIN CERTIFICATE----- / -----END CERTIFICATE----- marker
 *
 * @param {String} certString Base64 cert String
 * @returns {String} PEM cert String
 */
let convertB64CerttoPEM = function(certString) {
	if (testPEMformat(certString)) { return certString; }
	let wrappedString = "-----BEGIN CERTIFICATE-----\n";
	while (certString.length >= 64) {
		wrappedString += certString.substring(0, 64) + "\n";
		certString = certString.substring(64);
	}
	if (certString.length > 0) { wrappedString += certString + "\n"; }
	wrappedString += "-----END CERTIFICATE-----\n";
	return wrappedString;
};

/**
 * Takes an array of B64 encoded certs and returns the end entity certificate
 *
 * @param {String[]} certArray
 * @returns {String|null}
 */
let getEndEntitityCert = function(certArray) {
	for (const cert of certArray) {
		let certObj = createX509CertObj(cert);
		// an end entity is not a CA
		if (certObj
			&& (!certObj.getExtBasicConstraints()
				|| !certObj.getExtBasicConstraints().cA)
			) {
			return cert;
		}
	}
	return null;
};

/**
 * Takes an array of B64 encoded certs and returns the ROOT ca certificate (if included)
 *
 * @param {String[]} certArray
 * @returns {String|null}
 */
let getRootCACert = function(certArray) {
	for (const cert of certArray) {
		let certObj = createX509CertObj(cert);
		// an end entity is not a CA, a root CA is self signed
		if (certObj
			&& certObj.getExtBasicConstraints()
			&& certObj.getExtBasicConstraints().cA
			&& certObj.getIssuerString() === certObj.getSubjectString()
			) {
			return cert;
		}
	}
	return null;
};

/**
 * Takes a Base64 cert and a domain name and checks, if the cert is a BIMI cert for this domain
 *
 * @param {String} bimiCert
 * @param {String} domain
 * @returns {Boolean}
 */
let testBIMICert = function(bimiCert, domain) {
	const BIMI_KEY_USAGE_OID = "1.3.6.1.5.5.7.3.31";
	const BIMI_LOGOTYPE_OID = "1.3.6.1.5.5.7.1.12";
	const BIMI_TYPE_OID = "1.3.6.1.4.1.53087.1.13";
	// we need a certificate as stripped PEM (Base64 cert string)
	const certObj = createX509CertObj(bimiCert);
	if (!certObj) { return false; }
	let isBIMI = false;
	let isValidForDomain = false;
	// Check for ExtendedKeyUsage => BIMI
	for (const ext of certObj.getExtExtKeyUsage().array) {
		if (stringEqual(ext, BIMI_KEY_USAGE_OID)) {
			isBIMI = true;
			break;
		}
	}
	// Get Common Name and BIMI logo Type
	let cn = certObj.getSubject().array.filter(el => stringEqual(el[0].type, "CN"));
	if (cn) { cn = cn[0][0].value; }
	let type = certObj.getSubject().array.filter(el => stringEqual(el[0].type, BIMI_TYPE_OID));
	if (type) { type = type[0][0].value; }
	if (isBIMI && type && certObj.getCriticalExtV(BIMI_LOGOTYPE_OID)) {
		// The certificate has the correct extendedKeyUsage and contains the needed information
		log.debug(`Certificate "${cn}" is a valid BIMI certificate of type ${type} and contains logo information`);
	} else {
		isBIMI = false;
	}
	// Check domain is in SAN field
	for (const altName of certObj.getExtSubjectAltName().array) {
		let dnsDomain = altName.dns;
		let testDomain = domain;
		// *. means just one level in certificates
		if (dnsDomain.startsWith("*.")) {
			dnsDomain = dnsDomain.substring(2);
			testDomain = testDomain.substring(testDomain.indexOf(".") + 1);
		}
		if (stringEqual(dnsDomain, testDomain)) {
			isValidForDomain = true;
			break;
		}
	}
	if (!isBIMI) {
		log.debug(`Certificate "${cn}" is not a BIMI certificate`);
	}
	if (!isValidForDomain) {
		log.debug(`Certificate "${cn}" is not valid for domain ${domain}`);
	}
	return isBIMI && isValidForDomain;
};

/**
 * Extracts all alternative domains from the certificate
 *
 * @param {String} bimiCert
 * @returns {String[]}
 */
let getAlternativeDomainNames = function(bimiCert) {
	const certObj = createX509CertObj(bimiCert);
	if (!certObj) { return []; }
	let san = [];
	for (const altName of certObj.getExtSubjectAltName().array) {
		san.push(altName.dns.toLowerCase());
	}
	return san;
};

/**
 * Returns the logotype data of a BIMI cert
 *
 * For information about the Logotype extension, look at
 * See https://datatracker.ietf.org/doc/html/rfc3709.html
 *
 * @param {String} bimiCert
 * @returns {Object|undefined} LogoTypeData
 */
 let getLogoTypeData = function(bimiCert) {
	const BIMI_LOGOTYPE_OID = "1.3.6.1.5.5.7.1.12";
	const certObj = createX509CertObj(bimiCert);
	if (!certObj) { return undefined; }
	let logoExtHex = certObj.getCriticalExtV(BIMI_LOGOTYPE_OID);
	if (!logoExtHex) { return undefined; }
	const logoExt = RSA.ASN1HEX.parse(logoExtHex[0]);
	// Check, if we have direct embedded logo information
	if (logoExt.seq[0].tag.tag.toLowerCase() !== "a2" || // subjectLogo
		logoExt.seq[0].tag.obj.tag.tag.toLowerCase() !== "a0") { // direct LogotypeData
		return undefined;
	}
	// path to the logo information
	return logoExt.seq[0].tag.obj.tag.obj.seq[0]; // image data
};

/**
 * Extracts embedded SVG images from BIMI certs
 *
 * For information about the Logotype extension, look at
 * See https://datatracker.ietf.org/doc/html/rfc3709.html
 *
 * @param {String} bimiCert
 * @returns {String[]}
 */
let getBimiSVGData = function(bimiCert) {
	const logotypeDataSets = getLogoTypeData(bimiCert);
	if (!logotypeDataSets) { return []; }
	let svgImgs = [];
	try {
		// loop through all image sets here
		for (const resourceSet of logotypeDataSets.seq) {
			for (const resource of resourceSet.seq) {
				if (resource.seq && resource.seq[0].ia5str) {
					let imageData = resource.seq[0].ia5str.str;
					// remove data:image/svg+xml;base64,
					imageData = imageData.substring(imageData.indexOf("64,")+3);
					let b64SVG = encodeSVGtoBase64(imageData);
					if (b64SVG) {
						svgImgs.push(b64SVG);
						log.debug("Found logo in certificate");
					}
				}
			}
		}
	} catch (error) {
		log.debug("Logotype structure of certificate is not supported");
	}
	return svgImgs;
};

/**
 * Extracts embedded BIMI control hashes from BIMI certs
 *
 * For information about the Logotype extension, look at
 * See https://datatracker.ietf.org/doc/html/rfc3709.html
 *
 * @param {String} bimiCert
 * @returns {HashData[]}
 */
let getBimiHashData = function(bimiCert) {
	const logotypeDataSets = getLogoTypeData(bimiCert);
	if (!logotypeDataSets) { return []; }
	let hashObj = [];
	try {
		// loop through all image sets here
		for (const resourceSet of logotypeDataSets.seq) {
			for (const resource of resourceSet.seq) {
				if (resource.seq && resource.seq[0].seq) {
					let algo = resource.seq[0].seq[0].seq[0].oid;
					let hash = resource.seq[0].seq[1].octstr.hex;
					log.debug("Found logo hash in certificate");
					hashObj.push({algo: algo, hash: hash});
				}
			}
		}
	} catch (error) {
		log.debug("Logotype structure of certificate is not supported");
	}
	return hashObj;
};

/**
 * Takes a base 64 cert and checks, if the current time is in the validity period
 *
 * @param {String} cert b64 string
 * @param {Boolean} checkCRL
 * @param {String|null} caCert b64 string of the crl signing CA or null
 * @returns {Promise<Boolean>} true if the certificate is valid concerning the current time
 */
let testCertValidity = async function testCertValidity(cert, checkCRL, caCert) {
	const now = Date.now();
	const certObj = createX509CertObj(cert);
	const caCertObj = caCert ? createX509CertObj(caCert) : null;
	if (!certObj
		|| getValidNotAfter(cert).getTime() < now
		|| getValidNotBefore(cert).getTime() > now
	) { return false; }
	// if we don't check the revocation state, we're done here
	if (!checkCRL) { return true; }

	const crlUrls = certObj.getExtCRLDistributionPointsURI();
	if (!crlUrls) {
		log.warn("Certificate '" + getCommonName(cert) + "' doesn't contain CRL information");
		return true;
	}
	for (const crlUrl of crlUrls) {
		try {
			const crlDataBlob = await fetchWebResource(crlUrl);
			const crlData = await blobToArrayBuffer(crlDataBlob);
			const crlHexData = RSA.ArrayBuffertohex(crlData);
			const crl = new RSA.X509CRL(crlHexData);
			if (caCertObj && !crl.verifySignature(caCertObj.getPublicKey())) {
				log.warn("The CRL signature is not valid");
				return false;
			}
			if (crl.findRevCert(convertB64CerttoPEM(cert))) {
				log.warn("The certificate has been revoked: " + getCommonName(cert));
				return false;
			}
			return true;
		} catch (error) {
			log.error(error);
		}
	}
	log.warn("Could not retrieve CRL data for certificate '" + getCommonName(cert) + "'");
	return true;
};

/**
 * Takes a cert array and an array of trusted CAs and checks,
 * - if cert array contains a certificate chain, which ends at a trusted CA
 * - if the current time is in the validity period
 *
 * Remark: Native Thunderbird mechanisms don't work, as they check validity depending on keyUsage
 * and the BIMI OID 1.3.6.1.5.5.7.3.31 is unknown to Thunderbird, so it will always fail
 *
 * @param {String[]} certArray array with Base64 cert strings
 * @param {String[]} caCerts array with Base64 cert strings for trusted CAs
 * @param {Boolean} checkCRL
 * @returns {Promise<Boolean>} true if the certificate chain is deemed valid and trusted
 */
let testChainValidity = async function testChainValidity(certArray, caCerts, checkCRL) {
	const certCandidateArray = copy(certArray);
	const certChain = [];

	const rootCA = getRootCACert(certArray);
	const endEntity = getEndEntitityCert(certCandidateArray);
	if (endEntity === null) { return false; }
	certChain.push(endEntity);
	let currentCertObj = createX509CertObj(endEntity);
	let lastCertObj = null;
	try {
		// walk up the certificate chain
		// do this, while a new issuing ca is found
		while (lastCertObj !== currentCertObj) {
			lastCertObj = currentCertObj;
			const currentIssuer = currentCertObj.getIssuerString();
			for (let i=0; i<certCandidateArray.length; i++) {
				const testCandidate = createX509CertObj(certCandidateArray[i]);
				if (testCandidate.getSubjectString() === currentIssuer
					 && currentCertObj.verifySignature(testCandidate.getPublicKey())
					) {
					currentCertObj = testCandidate;
					certChain.push(certCandidateArray[i]);
					certCandidateArray.splice(i, 1);
					break;
				}
			}
		}
		// check if the top certificate issued by a trusted CA
		for (let i=0; i<caCerts.length; i++) {
			let testCAObj = createX509CertObj(caCerts[i]);
			const currentIssuer = currentCertObj.getIssuerString();
			if (testCAObj.getSubjectString() === currentIssuer
				 && currentCertObj.verifySignature(testCAObj.getPublicKey())
				) {
				currentCertObj = testCAObj;
				if (!rootCA) {
					// the root CA was not part of the given certArray, so push it to the chain
					certChain.push(caCerts[i]);
				}
				break;
			}
		}
	} catch (error) {
		log.error("Error building and certificate chain: " + error);
		return false;
	}
	// now, we should be at a CA cert of the trusted list, so test it
	if (!caCerts.some(ca => createX509CertObj(ca).hex === currentCertObj.hex)) {
		log.debug(`Issuing CA ${getCommonName(RSA.hextob64(currentCertObj.hex))} / ${getFingerprint(RSA.hextob64(currentCertObj.hex))} is NOT TRUSTED!`);
		return false;
	}
	// currentCertObj is in the trusted CA list, check if the chain is valid
	const caCert = RSA.hextob64(currentCertObj.hex);
	// Walk up the chain, each CRL should be signed by the issuing CA
	for (let i=0; i<certChain.length-1; i++) {
		if (!await testCertValidity(certChain[i], checkCRL, certChain[i+1])) {
			log.warn(`${getCommonName(certChain[i])} is expired or revoked: ${getValidNotBefore(certChain[i]).toLocaleString()} - ${getValidNotAfter(certChain[i]).toLocaleString()}`);
			return false;
		}
	}
	// The root CA does not contain crl information, as it would need to certify it's own revocation in case...
	if (!await testCertValidity(caCert, false, null)) {
		log.warn(`${getCommonName(caCert)} is expired: ${getValidNotBefore(caCert).toLocaleString()} - ${getValidNotAfter(caCert).toLocaleString()}`);
		return false;
	}
	log.debug(`Trusted Certificate: ${getCommonName(caCert)} >> ${getCommonName(endEntity)}`);
	return true;
};
