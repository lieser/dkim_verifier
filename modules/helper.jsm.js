/*
 * helper.jsm.js
 *
 * Version: 2.1.0 (13 January 2019)
 *
 * Copyright (c) 2013-2019 Philippe Lieser
 *
 * This software is licensed under the terms of the MIT License.
 *
 * The above copyright and license notice shall be
 * included in all copies or substantial portions of the Software.
 */

// options for ESLint
/* global Components, FileUtils, NetUtil, FileReader, Services, btoa, atob, setTimeout */
/* global Logging */
/* exported EXPORTED_SYMBOLS, addrIsInDomain, addrIsInDomain2, domainIsInDomain, getBaseDomainFromAddr, getDomainFromAddr, getLocalPartFromAddr, encodeBase64Url, encodeSVGtoBase64, PREF, readStringFrom, fetchWebResource, blobToArrayBuffer, blobToText, stringEndsWith, stringEqual, copy, toType, tryGetString, tryGetFormattedString, writeStringToTmpFile, DKIM_SigError, DKIM_TempError, DKIM_Error, sleep */

"use strict";

var EXPORTED_SYMBOLS = [
	"Deferred",
	"dkimStrings",
	"addrIsInDomain",
	"addrIsInDomain2",
	"domainIsInDomain",
	"getBaseDomainFromAddr",
	"getDomainFromAddr",
	"getLocalPartFromAddr",
	"encodeBase64Url",
	"encodeSVGtoBase64",
	"PREF",
	"readStringFrom",
	"fetchWebResource",
	"blobToArrayBuffer",
	"blobToText",
	"stringEndsWith",
	"stringEqual",
	"copy",
	"toType",
	"tryGetString",
	"tryGetFormattedString",
	"writeStringToTmpFile",
	"DKIM_SigError",
	"DKIM_TempError",
	"DKIM_Error",
	"sleep"
];

const Cr = Components.results;
// @ts-expect-error
const Cu = Components.utils;

Cu.import("resource://gre/modules/FileUtils.jsm");
Cu.import("resource://gre/modules/NetUtil.jsm");
Cu.import("resource://gre/modules/Services.jsm");
Cu.import("resource://gre/modules/Timer.jsm");
Cu.import("resource://services-common/utils.js");

Cu.import("resource://dkim_verifier/logging.jsm.js");


// @ts-expect-error
var log = Logging.getLogger("Helper");

const PREF = {
	DNS: {
		RESOLVER: {
			JSDNS: 1,
			LIBUNBOUND: 2,
			DOH: 3,
		}
	},
	ENABLE: {
		DEFAULT: 0,
		TRUE: 1,
		FALSE: 2,
	},
	TREATAS: {
		ERROR: 0,
		WARNING: 1,
		NOTHING: 2,
	},
	KEY: {
		STORING: {
			DISABLED: 0,
			STORE: 1,
			COMPARE: 2,
		}
	},
	POLICY: {
		SIGN_RULES: {
			AUTO_ADD_RULE: {
				FOR: {
					FROM: 0,
					SUBDOMAIN: 1,
					BASE_DOMAIN: 2,
				}
			}
		},
		UNSIGNED_HEADERS_WARNING_MODE: {
			RELAXED : 10,
			RECOMMENDED : 20,
			STRICT : 30
		}
	},
	SHOW: {
		NEVER: 0,
		DKIM_VALID: 10,
		DKIM_VALID_ALL: 20,
		DKIM_SIGNED: 30,
		AUTH_RES: 33,
		EMAIL: 40,
		MSG: 50,
	},
	STATUSBARPANEL: {
		RESULT: {
			STYLE: {
				TEST: 1,
				ICON: 2,
			}
		}
	},
	BIMI: {
		OFF: 0,
		MAIL: 1,
		MAIL_ONLINE: 2,
	}
};

/**
 * Deferred Promise
 * @class
 * @template T
 * @property {Promise<T>} promise
 * @property {Function} resolve
 *           Function to call to resolve promise
 * @property {Function} reject
 *           Function to call to reject promise
 */
class Deferred {
	constructor() {
		this.promise = new Promise((resolve, reject) => {
			this.resolve = resolve;
			this.reject = reject;
		});
		return this;
	}
}

class Stringbundle {
	/**
	 * DKIM stringbundle with the same access methods as XUL:stringbundle
	 *
	 * @constructor
	 * @param {string} propertiesPath
	 */
	constructor(propertiesPath) {
		this.stringbundle = Services.strings.createBundle(propertiesPath);

		/** @type {nsIStringBundle["GetStringFromName"]} */
		this.getString = this.stringbundle.GetStringFromName;

		/**
		 * @param {string} key
		 * @param {(string|string[])[]} strArray
		 * @returns {string}
		 */
		this.getFormattedString = function (key, strArray) {
			return this.stringbundle.formatStringFromName(key, strArray, strArray.length);
		};
	}
}
var dkimStrings = new Stringbundle("chrome://dkim_verifier/locale/dkim.properties");

/**
 * Returns true if e-mail address is from domain or a subdomain of it.
 *
 * @param {String} addr
 * @param {String} domain
 *
 * @returns {Boolean}
 */
function addrIsInDomain(addr, domain) {
	return stringEndsWith(addr, "@" + domain) ||
		stringEndsWith(addr, "." + domain);
}

/**
 * Returns true if e-mail address is from the domain or a subdomain of it or if
 * the domain is a subdomain of the e-mail address.
 *
 * @param {String} addr
 * @param {String} domain
 *
 * @returns {Boolean}
 */
function addrIsInDomain2(addr, domain) {
	return stringEndsWith(addr, "@" + domain) ||
		stringEndsWith(addr, "." + domain) ||
		stringEndsWith(domain, "." + getDomainFromAddr(addr));
}

/**
 * Returns true if domain1 is the same or a subdomain of domain2.
 *
 * @param {String} domain1
 * @param {String} domain2
 *
 * @returns {Boolean}
 */
function domainIsInDomain(domain1, domain2) {
	return stringEqual(domain1, domain2) ||
		stringEndsWith(domain1, "." + domain2);
}

/**
 * Returns the base domain for an e-mail address; that is, the public suffix
 * with a given number of additional domain name parts.
 *
 * @param {String} addr
 * @param {Number} [aAdditionalParts=0]
 *
 * @returns {String}
 */
function getBaseDomainFromAddr(addr, aAdditionalParts=0) {
	// var fullDomain = addr.substr(addr.lastIndexOf("@")+1);
	const nsiURI = Services.io.newURI("http://" + addr, null, null);
	const eTLDService = Components.classes["@mozilla.org/network/effective-tld-service;1"].
							getService(Components.interfaces.nsIEffectiveTLDService);
	let res;
	try {
		res = eTLDService.getBaseDomain(nsiURI, aAdditionalParts);
	} catch (e) {
		// domains like "blogspot.co.uk", "blogspot.com", "googlecode.com"
		// are on the public suffix list, but should be valid base domains
		// because e-mails may be send from them
		if (e.result === Cr.NS_ERROR_INSUFFICIENT_DOMAIN_LEVELS && aAdditionalParts === 0) {
			// add "invalid" subdomain to avoid error
			const invalidSub = "invalid.";
			const host = invalidSub + nsiURI.asciiHost;
			res = eTLDService.getBaseDomainFromHost(host, 0);
			// remove "invalid" subdomain from result
			res = res.substr(invalidSub.length);
		}
	}
	return res;
}

/**
 * Returns the full domain for an e-mail address
 *
 * @param {String} addr
 *
 * @returns {String}
 */
function getDomainFromAddr(addr) {
	return addr.substr(addr.lastIndexOf("@") + 1);
}

/**
 * Returns the local part for an e-mail address
 *
 * @param {String} addr
 *
 * @returns {String}
 */
function getLocalPartFromAddr(addr) {
	return addr.slice(0, addr.indexOf("@"));
}

/**
 * Base 64 Encoding with URL and Filename Safe Alphabet.
 *
 * Defined in <https://datatracker.ietf.org/doc/html/rfc4648#section-5>.
 *
 * @param {Uint8Array} data
 * @param {boolean} omitPadding
 * @returns {string}
 */
function encodeBase64Url(data, omitPadding) {
	// Starting with TB 133 this could be replaced with Uint8Array.prototype.toBase64().
	// https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Uint8Array/toBase64
	let encoded = btoa(String.fromCodePoint(...data)).replace(new RegExp(/\+/, "g"), "-").replace(new RegExp(/\//, "g"), "_");
	if (omitPadding) {
		encoded = encoded.replace(new RegExp("=", "g"), "");
	}
	return encoded;
}

/**
 * Returns a Base64 encoded SVG image or null if the input can't be converted
 * Supports RAW SVG text and SVGZ
 *
 * @param {string} input
 * @returns {string|null}
 */
function encodeSVGtoBase64(input) {
	let binaryString = input;
	// if input is base64, convert to binaryString
	if (input.match(/^[A-Za-z0-9+/]*={0,2}$/) && input.length % 4 === 0) {
		binaryString = atob(binaryString);
	}
	// simple test, since some images are SVGZ, which can't be displayed
	const bytes = new Uint8Array(binaryString.length);
	for (let i = 0; i < binaryString.length; i++) {
		bytes[i] = binaryString.charCodeAt(i);
	}
	if (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) {
		const GZIP = {};
		Services.scriptloader.loadSubScript("resource://dkim_verifier_3p/pako/pako_inflate.es5.js", GZIP, "UTF-8");
		let svgText = GZIP.pako.inflate(bytes, { to: 'string' });
		if (svgText && svgText.toLowerCase().includes("</svg>")) {
			return btoa(svgText);
		}
	} else {
		// assuming raw SVG image
		if (binaryString && binaryString.toLowerCase().includes("</svg>")) {
			return btoa(binaryString);
		}
	}
	return null;
}

/**
 * Reads from a source asynchronously into a String.
 *
 * Based on https://developer.mozilla.org/en-US/docs/Code_snippets/File_I_O#Asynchronously
 *
 * @param {String} aSource The source to read from.
 *
 * @returns {Promise<String>}
 * @throws {Error}
 */
function readStringFrom(aSource) {
	log.trace("readStringFrom begin");

	/** @type {IDeferred<string>} */
	const defer = new Deferred();

	NetUtil.asyncFetch({
		uri: aSource,
		loadUsingSystemPrincipal: true
	}, function(inputStream, status) {
		if (!Components.isSuccessCode(status)) {
			// Handle error!
			defer.reject(new Error(`readStringFrom: nsresult: ${status}`));
			// defer.reject(Object.keys(Components.results).find(o=>o[status] === value));
			log.trace("readStringFrom nsresult: " + status);
			return;
		}

		// The source data is contained within inputStream.
		// You can read it into a string with
		const data = NetUtil.readInputStreamToString(inputStream, inputStream.available());
		defer.resolve(data);
		log.trace("readStringFrom begin");
	});

	return defer.promise;
}

/**
 * Fetches data from an URL and returns a data blob
 *
 * @param {String} url The resource to download
 * @returns {Promise<Blob|null>}
 */
function fetchWebResource(url) {
	return new Promise((resolve, reject) => {
		// @ts-expect-error
		const XMLHttpRequest = Components.Constructor("@mozilla.org/xmlextras/xmlhttprequest;1", "nsIXMLHttpRequest");
		const xhr = new XMLHttpRequest();
		xhr.responseType = "blob";
		xhr.open("GET", url);

		xhr.onload = function() {
			if (this.status >= 200 && this.status < 300) {
				resolve(this.response);
			} else {
				log.error("HTTP error " + this.status + ": " + this.statusText);
				// eslint-disable-next-line prefer-promise-reject-errors
				reject(null);
			}
		};

		xhr.onerror = function() {
			log.error("Error while trying to fetch data from " + url);
			// eslint-disable-next-line prefer-promise-reject-errors
			reject(null);
		};

		xhr.send();
	});
}

/*
 * decodes a data blob to an UTF8-String
 *
 * @param {Blob} data blob (downloaded with fetchAsBlob)
 * @returns {Promise<String|null>}
 */
function blobToText(blob) {
	return new Promise((resolve, reject) => {
		let reader = new FileReader();
		reader.onload = () => resolve(reader.result);
		// eslint-disable-next-line prefer-promise-reject-errors
		reader.onerror = () => reject(null);
		reader.readAsText(blob, "UTF-8");
	});
}

/*
 * decodes a data blob to an ArrayBuffer
 *
 * @param {Blob} data blob (downloaded with fetchAsBlob)
 * @returns {Promise<arrayBuffer|null>}
 */
function blobToArrayBuffer(blob) {
	return new Promise((resolve, reject) => {
		let reader = new FileReader();
		reader.onload = () => resolve(reader.result);
		// eslint-disable-next-line prefer-promise-reject-errors
		reader.onerror = () => reject(null);
		reader.readAsArrayBuffer(blob);
	});
}

/**
 * Returns true if str ends with x.
 * Comparison is done case insensitive.
 *
 * @param {String} str
 * @param {String} x
 *
 * @returns {Boolean}
 */
function stringEndsWith(str, x) {
	const index = str.toLowerCase().lastIndexOf(x.toLowerCase());
	return index >= 0 && index === str.length - x.length;
}

/**
 * Returns true if str1 is equal str2.
 * Comparison is done case insensitive.
 *
 * @param {String} str1
 * @param {String} str2
 *
 * @returns {Boolean}
 */
function stringEqual(str1, str2) {
	return str1.toLowerCase() === str2.toLowerCase();
}

/**
 * Deep copy an object. Only works with basic types.
 *
 * @param {Object} src
 * @returns {Object}
 */
function copy(src) {
	return JSON.parse(JSON.stringify(src));
}

/**
 * Get the type an object as a string.
 *
 * From https://javascriptweblog.wordpress.com/2011/08/08/fixing-the-javascript-typeof-operator/
 *
 * @param {any} obj
 *
 * @returns {String}
 * @throws {Error}
 */
function toType(obj) {
	const typeMatch = Object.prototype.toString.call(obj).match(/\s([a-zA-Z]+)/);
	if (!typeMatch || !typeMatch[1]) {
		throw new Error(`Failed to get type for ${obj}`);
	}
	return typeMatch[1];
}

/**
 * try to get string from stringbundle
 *
 * @param {Stringbundle} stringbundle
 * @param {string|undefined} name
 *
 * @returns {String|null}
 */
function tryGetString(stringbundle, name) {
	if (!name) {
		return null;
	}

	try {
		return stringbundle.getString(name);
	} catch (ex) {
		log.warn("Couldn't get translation for: '" + name + "'");
		return null;
	}
}

/**
 * try to get formatted string from stringbundle
 *
 * @param {Stringbundle} stringbundle
 * @param {String} name
 * @param {(string|string[])[]} [params]
 *
 * @returns {String|null}
 */
function tryGetFormattedString(stringbundle, name, params = []) {
	if (!name) {
		return null;
	}

	try {
		return stringbundle.getFormattedString(name, params);
	} catch (ex) {
		log.warn("Couldn't get translation for: '" + name + "' and parameters: '" + params.join(", ") + "'");
		return null;
	}
}

/**
 * Writes a String to a file in the operating system's temporary files directory.
 *
 * Based on https://developer.mozilla.org/en-US/docs/Code_snippets/File_I_O#Write_a_string
 *
 * @param {String} string
 * @param {String} fileName
 * @returns {void}
 */
function writeStringToTmpFile(string, fileName) {
	const file = Components.classes["@mozilla.org/file/directory_service;1"].
					getService(Components.interfaces.nsIProperties).
					get("TmpD", Components.interfaces.nsIFile);
	file.append(fileName);

	// file is nsIFile, data is a string

	// You can also optionally pass a flags parameter here. It defaults to
	// FileUtils.MODE_WRONLY | FileUtils.MODE_CREATE | FileUtils.MODE_TRUNCATE;
	const oStream = FileUtils.openSafeFileOutputStream(file);

	const converter = Components.classes["@mozilla.org/intl/scriptableunicodeconverter"].
						createInstance(Components.interfaces.nsIScriptableUnicodeConverter);
	converter.charset = "UTF-8";
	const iStream = converter.convertToInputStream(string);

	// The last argument (the callback) is optional.
	NetUtil.asyncCopy(iStream, oStream, function(status) {
		if (!Components.isSuccessCode(status)) {
			// Handle error!
			log.debug("writeStringToTmpFile nsresult: " + status);
			return;
		}

		// Data has been written to the file.
		log.debug("DKIM: wrote file to " + file.path);
	});
}

/**
 * Sleep for <ms> milliseconds.
 *
 * @param {number} ms
 * @returns {Promise<void>}
 */
function sleep(ms) {
	return new Promise(resolve => { setTimeout(resolve, ms); });
}

/**
 * DKIM signature error (PERMFAIL).
 *
 * User visible errors that occur during DKIM signature verification,
 * that are considered permanent failures.
 */
class DKIM_SigError extends Error {
	/**
	 * @constructor
	 *
	 * @param {String} errorType
	 * @param {any[]} [errorStrParams]
	 */
	constructor(errorType, errorStrParams = []) {
		super(tryGetFormattedString(dkimStrings, errorType, errorStrParams) ||
			errorType ||
			dkimStrings.getString("DKIM_SIGERROR_DEFAULT"));
		this.name = dkimStrings.getString("DKIM_SIGERROR") + " (" + errorType + ")";
		this.errorType = errorType;
		this.errorStrParams = errorStrParams;
		// @ts-expect-error
		this.stack = this.stack.substring(this.stack.indexOf('\n') + 1);
	}
}

/**
 * Temporary DKIM signature error (TEMPFAIL).
 *
 * User visible errors that are considered temporary failures.
 */
class DKIM_TempError extends Error {
	/**
	 * @constructor
	 *
	 * @param {String} errorType
	 * @param {any[]} [errorStrParams]
	 */
	constructor(errorType, errorStrParams = []) {
		super(tryGetFormattedString(dkimStrings, errorType, errorStrParams) ||
			errorType ||
			dkimStrings.getString("DKIM_INTERNALERROR_DEFAULT"));
		this.name = dkimStrings.getString("DKIM_INTERNALERROR") + " (" + errorType + ")";
		this.errorType = errorType;
		this.errorStrParams = errorStrParams;
		// @ts-expect-error
		this.stack = this.stack.substring(this.stack.indexOf('\n') + 1);
	}
}

/**
 * General error.
 *
 * Errors that are not directly shown to the user,
 * but are still expected to potentially occur if bad input is given.
 *
 * Errors that should normally not occur, and indicate a programming error,
 * are thrown as the builtin Error type.
 *
 */
class DKIM_Error extends Error {
	/**
	 * @constructor
	 *
	 * @param {String} message
	 */
	constructor(message) {
		super(message);
		this.name = this.constructor.name;
		// @ts-expect-error
		this.stack = this.stack.substring(this.stack.indexOf('\n') + 1);
	}
}