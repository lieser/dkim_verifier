/**
 * Brand Indicators for Message Identification (BIMI).
 * https://datatracker.ietf.org/doc/draft-brand-indicators-for-message-identification/04/
 *
 * BIMI implementation for a Mail User Agent (MUA).
 * - Gets the BIMI logo based on the information the receiving
 * Mail Transfer Agent (MTA) writes into the headers of the message.
 * - Gets the BIMI logo from DNS if it's protected with a trusted certificate
 *
 * This is not a complete implementation of BIMI.
 *
 * Copyright (c) 2023 Philippe Lieser
 *
 * This software is licensed under the terms of the MIT License.
 *
 * The above copyright and license notice shall be
 * included in all copies or substantial portions of the Software.
 */

// options for ESLint
/* global Components, Services, Sqlite */
/* global Logging, rfcParser, DNS */
/* global Deferred, toType, stringEqual, readStringFrom, PREF, getDomainFromAddr, getBaseDomainFromAddr, getLocalPartFromAddr, encodeSVGtoBase64, fetchWebResource, blobToText */
/* exported EXPORTED_SYMBOLS, BIMI, BIMIDB */

/**
 * @typedef {Object} BimiRecord
 * @property {String} version version of the BimiRecord structure
 * @property {String} bimiVersion the v tag of the BIMI DNS record
 * @property {String} location the l tag of the BIMI DNS record
 * @property {String} [authorization]  the a tag of the BIMI DNS record
 * @property {String[]} localPartSelectors a list of BIMI selectors to compare to the localpart of the from address
 */

/**
 * @typedef {Object} HashData
 * @property {String} algo
 * @property {String} hash
 */

"use strict";

var EXPORTED_SYMBOLS = [
	"BIMI", "BIMIDB"
];

// @ts-expect-error
const Cc = Components.classes;
// @ts-expect-error
const Ci = Components.interfaces;
// @ts-expect-error
const Cu = Components.utils;

Cu.import("resource://gre/modules/Services.jsm");
Cu.import("resource://gre/modules/Sqlite.jsm");

Cu.import("resource://dkim_verifier/logging.jsm.js");
Cu.import("resource://dkim_verifier/arhParser.jsm.js");
Cu.import("resource://dkim_verifier/rfcParser.jsm.js");
Cu.import("resource://dkim_verifier/dnsWrapper.jsm.js");
Cu.import("resource://dkim_verifier/helper.jsm.js");
// @ts-expect-error
let CERTTOOLS = {};
Cu.import("resource://dkim_verifier/certTools.jsm.js", CERTTOOLS);

// @ts-expect-error
let DKIM = {};
Cu.import("resource://dkim_verifier/dkimPolicy.jsm.js", DKIM);

// @ts-expect-error
const PREF_BRANCH = "extensions.dkim_verifier.bimi.";
// @ts-expect-error
var prefs = Services.prefs.getBranch(PREF_BRANCH);

let BIMI = (function() {

	const log = Logging.getLogger("BIMI");

	/**
	 * Parses a BIMI DNS record
	 *
	 * @param {String} bimiRecord BIMI DNS record
	 * @returns {BimiRecord|null} Parsed BIMI DNS record
	 */
	let _parseBimiRecord = function(bimiRecord) {

		/** @type {BimiRecord} */
		const res = {
			version: "1.0",
			bimiVersion: "",
			location: "",
			localPartSelectors: []
		};

		const parsedObj = rfcParser.parseTagValueList(bimiRecord);
		if (!(toType(parsedObj) === "Map")) {
			log.error(`unexpected return value from parseTagValueList: ${parsedObj}`);
			return res;
		}

		/** @type {Map} */
		// @ts-expect-error
		const parsedMap = parsedObj;
		if (parsedMap.has("v"))		{ res.bimiVersion = parsedMap.get("v"); } else { return null; }
		if (parsedMap.has("l"))		{ res.location = parsedMap.get("l"); } else { return null; }
		if (parsedMap.has("a"))		{ res.authorization = parsedMap.get("a"); }
		if (parsedMap.has("lps"))	{
										let lps = parsedMap.get("lps").toLowerCase().split(',');
										lps = lps.map(e => e.trim());
										res.localPartSelectors = lps;
									}
		log.debug(res.toSource());
		return res;
	};

	/**
	  * Get BIMI selector header and return the selector or "default"
	  * https://bimigroup.org/how-and-why-to-implement-bimi-selectors/
	  *
	  * @param {Map<string, string[]>} headers
	  * @param {dkimSigResultV2} dkimSigResult (containing signed headers)
	  * @returns {String} bimiSelector
	  */
	let _getBimiSelector = function(headers, dkimSigResult) {
		const headerName = "bimi-selector";
		let bimiSelector = "default";

		const bimiSelectorHeaders = headers.get(headerName) || [];
		if (bimiSelectorHeaders.length === 0) {
			log.debug("Message contains no BIMI-Selector header, using default selector");
			return bimiSelector;
		}
		if (bimiSelectorHeaders.length > 1) {
			// This seems to be no risk, as we require and check the certificate of the BIMI record
			log.warn("Message contains more than one BIMI-Selector header, using first selector");
		}
		if (!dkimSigResult.signedHeaders || !dkimSigResult.signedHeaders.includes(headerName)) {
			log.warn("The BIMI-Selector header is not signed by DKIM, using default selector");
			return bimiSelector;
		}
		let bimiSelectorHdr = bimiSelectorHeaders[0];
		bimiSelectorHdr = bimiSelectorHdr.replace(new RegExp(`^${headerName}[ \t]*:`,"i"), "");
		bimiSelectorHdr = bimiSelectorHdr.trim();

		try {
			const parsedObj = rfcParser.parseTagValueList(bimiSelectorHdr);
			if (!(toType(parsedObj) === "Map")) {
				log.error(`unexpected return value from parseTagValueList: ${parsedObj}`);
			}

			/** @type {Map} */
			// @ts-expect-error
			const parsedMap = parsedObj;
			if (parsedMap.has("v") &&
				parsedMap.get("v") === "BIMI1"
				&& parsedMap.has("s")) {
				log.debug("Special BIMI selector: " + parsedMap.get("s"));
				bimiSelector = parsedMap.get("s");
			}
		} catch (error) {
			log.debug("Error getting special BIMI selector: " + error);
		}
		return bimiSelector;
	};

	/*
	 * Tries to fetch a BIMI record from DNS
	 * @param {string} selector
	 * @param {string} domain
	 * @return {Promise<BimiRecord|undefined>}
	 */
	let _fetchBimiRecord = async function _fetchBimiRecord(selector, domain) {
		try {
			let dnsResult = await DNS.resolve(`${selector}._bimi.${domain}`, "TXT");
			if (dnsResult && dnsResult.data) {
				let bimiRecord = dnsResult.data[0];
				return _parseBimiRecord(bimiRecord);
			}
		} catch (error) {
			log.error(`Error resolving ${selector}._bimi.${domain}`);
		}
		return undefined;
	};

	/*
	 * Normalizes a local part for building a BIMI selector
	 * @param {string} localpart
	 * @return {string|null}
	 */
	let _normalizeLocalPart = function _normalizeLocalPart(localpart) {
		let normalizedLocalPart = localpart.split('+')[0];
		normalizedLocalPart = normalizedLocalPart.replace(/[_.]+/g, '-');
		normalizedLocalPart = normalizedLocalPart.replace(/^-+|-+$/g,'');
		if (normalizedLocalPart.length >= 64
			|| !normalizedLocalPart.match(/^[a-zA-Z0-9-]+$/)
			) { normalizedLocalPart = null; }
		log.debug("Normalized local part is: " + normalizedLocalPart);
		return normalizedLocalPart;
	};

	/*
	 * Returns the BIMI record for a combination of selector, normalized local part and domain
	 * @param {string} bimiSelector
	 * @param {string|null} normalizedLocalPart
	 * @param {string} domain
	 * @return {Promise<BimiRecord|undefined>}
	 */
	let _determineBimiRecord = async function _determineBimiRecord(bimiSelector, normalizedLocalPart, domain) {
		let parsedBimiRecord = await _fetchBimiRecord(bimiSelector, domain);
		// Check for local part selectors and use them
		if (parsedBimiRecord
			&& normalizedLocalPart
			&& parsedBimiRecord.localPartSelectors.includes(normalizedLocalPart)
			) {
			let parsedBimiRecordLocalpart = await _fetchBimiRecord(normalizedLocalPart, domain);
			// BIMI specification has a fall back if the local part record doesn't exist
			if (parsedBimiRecordLocalpart) { parsedBimiRecord = parsedBimiRecordLocalpart; }
		}
		return parsedBimiRecord;
	};

	/*
	 * Computes a hash of "text" using the algo from hashElement
	 * and compares it to the hash in hashElement
	 *
	 * @param {String} text cleartext to compare the hash
	 * @param {Object} hashElement has the properties algo and hash
	 * @returns {Boolean}
	 */
	let _compareHash = function(text, hashElement) {
		return stringEqual(CERTTOOLS.getHash(text, hashElement.algo, "hex"), hashElement.hash);
	};

	/**
	 * Checks requirements for BIMI certs
	 * @param {String[]} b64Certs array of cert strings
	 * @param {String} domain domain to check, if it's included in the BIMI cert's SAN field
	 * @returns {Promise<boolean>}
	 */
	 let _checkCertRequirements = async function _checkCertRequirements(b64Certs, domain) {
		const bimiCert = CERTTOOLS.getEndEntitityCert(b64Certs);
		const caCert = CERTTOOLS.getRootCACert(b64Certs);
		const trustedCAs = await BIMIDB.getTrustedCAs();
		if (caCert && !trustedCAs.includes(caCert) && prefs.getBoolPref("addUnknownCAs")) {
			BIMIDB.addCA(caCert, false);
			return false;
		}
		return bimiCert
				&& CERTTOOLS.testBIMICert(bimiCert, domain)
				&& CERTTOOLS.testChainValidity(b64Certs, trustedCAs, prefs.getBoolPref("checkRevocation"));
	 };

	let that = {
		/**
		 * Decides, if dkimVerifier should try to show a BIMI icon
		 *
		 * @param {dkimSigResultV2[]} dkimSigResults
		 * @param {String} from
		 * @returns {Promise<Boolean>}
		 */
		checkBasicRequirementsForBIMI: async function checkBasicRequirementsForBIMI(dkimSigResults, from) {
			// BIMI enabled, there's a valid dkim signature
			// There's no favicon or BIMI logo should replace internal favicon
			return prefs.getIntPref("enable") > PREF.BIMI.OFF
					&& dkimSigResults.length > 0
					&& dkimSigResults[0].result === "SUCCESS"
					&& toType(dkimSigResults[0].sdid) === "String"
					&& (!Services.prefs.getBoolPref("extensions.dkim_verifier.display.favicon.preferInternalIcon")
						// @ts-expect-error
						|| await DKIM.Policy.getFavicon(dkimSigResults[0].sdid, dkimSigResults[0].auid, from) === undefined
						);
		},

		/**
		* Try to get the BIMI logo if available.
		*
		* @param {Map<string, string[]>} headers
		* @param {ARHResinfo[]} arhBIMI - Trusted ARHs containing a BIMI result.
		* @returns {string|undefined}
		*/
		getBimiIndicatorFromHeader: function (headers, arhBIMI) {
			// Assuming:
			// 1. We only get ARHs that can be trusted (i.e. from the receiving MTA).
			// 2. If the receiving MTA does not supports BIMI,
			//    we will not see an ARH with a BIMI result (because of 1)
			// 3. If the receiving MTA supports BIMI,
			//    it will make sure we only see his BIMI-Indicator headers (as required by the RFC).
			//
			// Given the above, it should be safe to trust the BIMI logo from the BIMI-Indicator header
			// if we have a passing BIMI result there the MTA claims to have checked the Authority Evidence.

			const hasAuthorityPassBIMI = arhBIMI.some(
				arh => arh.method === "bimi" &&
					arh.result === "pass" &&
					arh.properties.policy.authority === "pass"
			);
			if (!hasAuthorityPassBIMI) {
				return undefined;
			}

			const bimiIndicators = headers.get("bimi-indicator") || [];
			if (bimiIndicators.length > 1) {
				log.warn("Message contains more than one BIMI-Indicator header");
				return undefined;
			}
			let bimiIndicator = bimiIndicators[0];
			if (!bimiIndicator) {
				log.warn("Message contains an ARH with passing BIMI but does not have a BIMI-Indicator header");
				return undefined;
			}

			// TODO: If in the future we support ARC we might want to check the policy.indicator-hash

			// Remove header name and new line at end
			bimiIndicator = bimiIndicator.slice("bimi-indicator:".length, -"\r\n".length);
			// Remove all whitespace
			bimiIndicator = bimiIndicator.replace(new RegExp(`${rfcParser.get("FWS")}`, "g"), "");

			return bimiIndicator;
		},

		/**
		* Try to get the BIMI logo if available.
		*
		* @param {dkimSigResultV2[]} dkimSigResults - result of the dkim verification
		* @param {Object} msg
		* @returns {Promise<String|null>}
		*/
		getBimiIndicatorOnline: async function getBimiIndicatorOnline(dkimSigResults, msg) {
			let domain = getDomainFromAddr(msg.from).toLowerCase();
			let fromAddrLocal = _normalizeLocalPart(getLocalPartFromAddr(msg.from).toLowerCase());

			// Lookup BIMI logo in cache
			log.debug("Try to get BIMI logo for " + domain);
			let cachedBimiIndicator = await BIMIDB.getBimiIndicator(fromAddrLocal, domain);
			if (cachedBimiIndicator) {
				log.debug("Got BIMI logo from database");
				return cachedBimiIndicator;
			}

			// Lookup Online
			if (prefs.getIntPref("enable") < PREF.BIMI.MAIL_ONLINE) { return null; }
			let orgDomain = null;
			let bimiSelector = _getBimiSelector(msg.headerFields, dkimSigResults[0]);

			let parsedBimiRecord = await _determineBimiRecord(bimiSelector, fromAddrLocal, domain);
			if (!parsedBimiRecord) {
				orgDomain = getBaseDomainFromAddr(msg.from).toLowerCase();
				parsedBimiRecord = await _determineBimiRecord(bimiSelector, fromAddrLocal, orgDomain);
			}

			// Only try to get the indicator if authorization information is present
			// BIMI logos may only be fetched via HTTPS
			// and an empty location specifies, that no logo should be displayed
			if (!parsedBimiRecord
				|| !parsedBimiRecord.authorization
				|| parsedBimiRecord.location === ""
				|| !parsedBimiRecord.location.toLowerCase().startsWith("https://")
				) { return null; }

			let pemCertChain = [];
			try {
				const dataBlob = await fetchWebResource(parsedBimiRecord.authorization);
				pemCertChain = await blobToText(dataBlob);
			} catch (error) {
				log.error(error);
			}

			// Testing certificates...
			const b64Certs = CERTTOOLS.convertPEMtoB64CertArray(pemCertChain);
			if (! await _checkCertRequirements(b64Certs, orgDomain ? orgDomain : domain)) {	return null; }

			// Fetching BIMI logo from certificate
			const bimiCert = CERTTOOLS.getEndEntitityCert(b64Certs);
			let result = null;
			const svgData = CERTTOOLS.getBimiSVGData(bimiCert);
			if (svgData.length > 0) {
				result = svgData[0];
			}

			// Fetching BIMI logo from internet and compare to hash
			const svgHash = CERTTOOLS.getBimiHashData(bimiCert);
			if (!result && svgHash.length > 0) {
				try {
					const dataBlob = await fetchWebResource(parsedBimiRecord.location);
					const bimiIndicator = await blobToText(dataBlob);
					if (svgHash.some(entry => _compareHash(bimiIndicator, entry))) {
						result = encodeSVGtoBase64(bimiIndicator);
					}
				} catch (error) {
					log.error(error);
				}
			}

			if (result && fromAddrLocal && prefs.getBoolPref("cacheIndicators")) {
				let validTill = CERTTOOLS.getValidNotAfter(bimiCert);
				BIMIDB.addBimiIndicator(fromAddrLocal, domain, result, validTill);
			}

			return result;
		}
	};
	return that;
}());

let BIMIDB = (function() {

	const log = Logging.getLogger("BIMI.DB");
	const BIMI_DB_NAME = "dkimBimi.sqlite";
	let dbInitialized = false;
	// Deferred<boolean>
	/** @type {IDeferred<boolean>} */
	let dbInitializedDefer = new Deferred();

	/**
	 * init DB
	 * May be called more then once
	 *
	 * @returns {Promise<boolean>} initialized
	 * @throws {Error}
	 */
	let _initDB = function() {

		if (dbInitialized) {
			return dbInitializedDefer.promise;
		}
		dbInitialized = true;

		let promise = (async () => {

			Logging.addAppenderTo("Sqlite.Connection." + BIMI_DB_NAME, "sql.");

			const conn = await Sqlite.openConnection({path: BIMI_DB_NAME});
			try {
				// get version numbers
				await conn.execute(
					"CREATE TABLE IF NOT EXISTS version (\n" +
					"  name TEXT PRIMARY KEY NOT NULL,\n" +
					"  version INTEGER NOT NULL\n" +
					");"
				);

				const sqlRes = await conn.execute(
					"SELECT * FROM version;"
				);
				const versionTable = { certs: 0, identifiers: 0, indicators: 0, caData: 0 };
				sqlRes.forEach(function(element /*, index, array*/ ) {
					switch(element.getResultByName("name")) {
						case "TableCerts":
							versionTable.certs = element.getResultByName("version");
							break;
						case "TableIdentifiers":
							versionTable.identifiers = element.getResultByName("version");
							break;
						case "TableIndicators":
							versionTable.indicators = element.getResultByName("version");
							break;
						case "DataCA":
							versionTable.caData = element.getResultByName("version");
							break;
						default:
							log.warn("Version table contains unknown entry: " + element.getResultByName("name"));
					}
				});

				// table certs
				if (versionTable.certs === 0) {
					// create table
					await conn.execute(
						"CREATE TABLE IF NOT EXISTS certs (\n" +
						"  commonName TEXT NOT NULL,\n" +
						"  fingerprint TEXT NOT NULL,\n" +
						"  expiresOn INTEGER NOT NULL,\n" +
						"  trusted INTEGER NOT NULL,\n" +
						"  internal INTEGER NOT NULL,\n" +
						"  data TEXT NOT NULL,\n" +
						"  PRIMARY KEY (fingerprint)\n" +
						");"
					);
					// add version number
					await conn.execute(
						"INSERT INTO version (name, version)" +
						"VALUES ('TableCerts', 1);"
					);
					versionTable.certs = 1;
				}
				if (versionTable.certs > 1) {
					throw new Error("unsupported version for table 'certs'");
				}

				// table indicators
				if (versionTable.indicators === 0) {
					// create table
					await conn.execute(
						"CREATE TABLE IF NOT EXISTS indicators (\n" +
						"  idx INTEGER NOT NULL,\n" +
						"  insertedAt TEXT NOT NULL,\n" +
						"  lastUsedAt TEXT NOT NULL,\n" +
						"  validTill TEXT NOT NULL,\n" +
						"  data TEXT NOT NULL,\n" +
						"  PRIMARY KEY (idx)\n" +
						");"
					);
					// add version number
					await conn.execute(
						"INSERT INTO version (name, version)" +
						"VALUES ('TableIndicators', 1);"
					);
					versionTable.indicators = 1;
				}
				if (versionTable.Indicators > 1) {
					throw new Error("unsupported version for table 'indicators'");
				}

				// table identifiers
				if (versionTable.identifiers === 0) {
					// create table
					await conn.execute(
						"CREATE TABLE IF NOT EXISTS identifiers (\n" +
						"  identifier TEXT NOT NULL,\n" +
						"  domain TEXT NOT NULL,\n" +
						"  indicator INTEGER NOT NULL,\n" +
						"  PRIMARY KEY (identifier, domain),\n" +
						"  FOREIGN KEY (indicator) REFERENCES indicators(idx)\n" +
						");"
					);
					// add version number
					await conn.execute(
						"INSERT INTO version (name, version)" +
						"VALUES ('TableIdentifiers', 1);"
					);
					versionTable.identifiers = 1;
				}
				if (versionTable.identifiers > 1) {
					throw new Error("unsupported version for table 'identifiers'");
				}

				// import extensions BIMI CA certs
				// read CAs from file
				const jsonStr = await readStringFrom("resource://dkim_verifier_data/bimiCAs.json");
				const bimiCAs = JSON.parse(jsonStr);
				// check data version
				// get timestamp of extension file
				let currentDataVersion = (new Date).getTime();
				const extensionFile = Cc["@mozilla.org/file/directory_service;1"].getService(Ci.nsIProperties).get("ProfD", Components.interfaces.nsIFile);
				extensionFile.append("extensions");
				extensionFile.append("dkim_verifier@pl.xpi");
				if (extensionFile.exists()) {
					currentDataVersion = extensionFile.lastModifiedTime;
				}
				if (versionTable.caData < currentDataVersion) {
					log.debug("Update BIMI CAs after update");
					// create new internal CA objects
					let newInternalCAs = bimiCAs.CAList.map(
						function (b64cert) {
							if (!CERTTOOLS.createX509CertObj(b64cert)) { return null; }
							return {
								"cn" : CERTTOOLS.getCommonName(b64cert),
								"fingerprint" : CERTTOOLS.getFingerprint(b64cert),
								"notAfter" : CERTTOOLS.getValidNotAfter(b64cert).getTime(),
								"b64cert" : b64cert
							};
						}
					);
					newInternalCAs = newInternalCAs.filter(el => el !== null);
					// delete old internal CAs
					await conn.execute("DELETE FROM certs WHERE internal = 1;");
					// insert new internal CAs
					await conn.execute(
						"INSERT OR REPLACE INTO certs (commonName, fingerprint, expiresOn, trusted, internal, data)\n" +
						"VALUES (:cn, :fingerprint, :notAfter, 1, 1, :b64cert);",
						newInternalCAs
					);
					// update data version number
					await conn.execute(
						"INSERT OR REPLACE INTO version (name, version)\n" +
						"VALUES ('DataCA', :version);",
						{"version": currentDataVersion}
					);
				}
			} finally {
				await conn.close();
			}

			dbInitializedDefer.resolve(true);
			log.debug("DB initialized");
			return true;
		})();
		promise.then(null, function onReject(exception) {
			// Failure! We can inspect or report the exception.
			log.fatal(exception);
			dbInitializedDefer.reject(exception);
		});
		return dbInitializedDefer.promise;
	};

	_initDB();

	let that = {
		/**
		 * Gets all trusted, not expired from the database
		 *
		 * @returns {Promise<String[]>}
		 */
		getTrustedCAs: async function getTrustedCAs() {
			// wait for DB init
			await _initDB();
			const conn = await Sqlite.openConnection({path: BIMI_DB_NAME});

			let sqlRes = [];
			try {
				sqlRes = await conn.execute(
					"SELECT data FROM certs\n" +
					"WHERE\n" +
					"  trusted = 1 AND\n" +
					"  expiresOn >= :now;",
					{ "now": Date.now() }
				);
			} finally {
				await conn.close();
			}

			let trustedCAs = [];
			for(const res of sqlRes) {
				trustedCAs.push(res.getResultByName("data"));
			}
			log.debug(`Found ${trustedCAs.length} BIMI CAs`);
			return trustedCAs;
		},

		/**
		 * Gets a specific CA certificate
		 *
		 * @param {String} fingerprint
		 * @returns {Promise<String|null>}
		 */
		getCA: async function getCA(fingerprint) {
			// wait for DB init
			await _initDB();
			const conn = await Sqlite.openConnection({path: BIMI_DB_NAME});

			let sqlRes = [];
			try {
				sqlRes = await conn.execute(
					"SELECT data FROM certs\n" +
					"WHERE\n" +
					"  fingerprint = :fingerprint;",
					{ "fingerprint": fingerprint }
				);
			} finally {
				await conn.close();
			}
			if (sqlRes.length > 0) {
				return sqlRes[0].getResultByName("data");
			}
			return null;
		},

		/**
		 * Adds a certificate to the database
		 *
		 * @param {String} certString Base64 encoded certificate string
		 * @param {Boolean} trust
		 * @returns {Promise<void>}
		 */
		addCA: async function addCA(certString, trust) {
			// wait for DB init
			await _initDB();
			const conn = await Sqlite.openConnection({path: BIMI_DB_NAME});
			const b64Cert = CERTTOOLS.testPEMformat(certString) ? CERTTOOLS.convertPEMtoB64Cert(certString) : certString;
			if (!CERTTOOLS.createX509CertObj(b64Cert)) { return; }
			try {
				let sqlRes = await conn.execute(
					"SELECT data FROM certs\n" +
					"WHERE\n" +
					"  data = :certData;",
					{ "certData": b64Cert }
				);
				// test if certificate is already in DB (then do nothing to not change the trust value or internal certs)
				if (!sqlRes || sqlRes.length === 0) {
					await conn.execute(
						"INSERT INTO certs (commonName, fingerprint, expiresOn, trusted, internal, data)\n" +
						"VALUES (:cn, :fingerprint, :notAfter, :trust, 0, :b64cert);",
						{
							"cn": CERTTOOLS.getCommonName(b64Cert),
							"fingerprint": CERTTOOLS.getFingerprint(b64Cert),
							"notAfter": CERTTOOLS.getValidNotAfter(b64Cert).getTime(),
							"trust": trust ? 1 : 0,
							"b64cert": b64Cert
						}
					);
					log.debug(`Added CA with fingerprint ${CERTTOOLS.getFingerprint(b64Cert)}`);
				} else {
					log.debug(`CA was already in database`);
				}
			} finally {
				await conn.close();
			}
		},

		/**
		 * Removes a certificate from the database
		 *
		 * @param {String} fingerprint Fingerprint of the certificate
		 * @returns {Promise<void>}
		 */
		removeCA: async function removeCA(fingerprint) {
			// wait for DB init
			await _initDB();
			const conn = await Sqlite.openConnection({path: BIMI_DB_NAME});

			try {
				await conn.execute(
					"DELETE FROM certs WHERE\n" +
					"  fingerprint = :fingerprint AND\n" +
					"  internal = 0;",
					{ "fingerprint": fingerprint.toUpperCase() }
				);
				log.debug(`Removed CA with fingerprint ${fingerprint}`);
			} finally {
				await conn.close();
			}
		},

		/**
		 * Sets the certificate trust
		 *
		 * @param {String} fingerprint Fingerprint of the certificate
		 * @param {Boolean} trust
		 * @returns {Promise<void>}
		 */
		setCATrust: async function setCATrust(fingerprint, trust) {
			// wait for DB init
			await _initDB();
			const conn = await Sqlite.openConnection({path: BIMI_DB_NAME});

			try {
				await conn.execute(
					"UPDATE certs\n" +
					"  SET trusted = :trust\n" +
					"WHERE\n" +
					"  fingerprint = :fingerprint AND\n" +
					"  internal = 0;",
					{ "trust": trust ? 1 : 0, "fingerprint": fingerprint.toUpperCase() }
				);
				log.debug(`Updated trust for CA with fingerprint ${fingerprint}`);
			} finally {
				await conn.close();
			}
		},

		/**
		 * Gets a BIMI logo from the database
		 *
		 * @param {String} identifier
		 * @param {String} domain
		 * @returns {Promise<String|null>}
		 */
		getBimiIndicator: async function getBimiIndicator(identifier, domain) {
			// wait for DB init
			await _initDB();
			const conn = await Sqlite.openConnection({path: BIMI_DB_NAME});

			let bimiIndicator = null;
			let sqlRes = [];
			try {
				sqlRes = await conn.execute(
					"SELECT indicators.data, indicators.idx, indicators.insertedAt, indicators.validTill FROM\n" +
					"identifiers INNER JOIN indicators ON identifiers.indicator = indicators.idx\n" +
					"WHERE\n" +
					"  identifiers.identifier = :identifier" +
					"  AND identifiers.domain = :domain;",
					{ "identifier": identifier.toLowerCase(), "domain": domain.toLowerCase() }
				);
				if (sqlRes.length > 0) {
					bimiIndicator = sqlRes[0].getResultByName("data");
					await conn.executeCached(
						"UPDATE indicators\n" +
						"  SET lastUsedAt = DATE('now')\n" +
						"WHERE\n" +
						"  idx = :index;",
						{ "index": sqlRes[0].getResultByName("idx") }
					);
					log.debug(`Found BIMI logo for ${identifier}@${domain}`);
					let inserted = new Date(sqlRes[0].getResultByName("insertedAt"));
					let validTill = new Date(sqlRes[0].getResultByName("validTill"));
					let today = new Date();
					let insertedSince = (today.getFullYear() - inserted.getFullYear()) * 12 + today.getMonth() - inserted.getMonth();
					if (today > validTill
						|| (prefs.getIntPref("updateInterval") > 0
							&& insertedSince > prefs.getIntPref("updateInterval")
							)
						) {
						bimiIndicator = null;
						log.debug("BIMI logo is outdated, triggering refresh...");
					}
				}
			} finally {
				await conn.close();
			}
			return bimiIndicator;
		},

		/**
		 * Adds a BIMI logo to the database
		 *
		 * @param {String} identifier
		 * @param {String} domain
		 * @param {String} bimiIndicator
		 * @param {Date} validTill
		 * @returns {Promise<void>}
		 */
		addBimiIndicator: async function addBimiIndicator(identifier, domain, bimiIndicator, validTill) {
			// wait for DB init
			await _initDB();
			const conn = await Sqlite.openConnection({path: BIMI_DB_NAME});

			try {
				let indIdx = -1;
				let validTillStr = validTill.getFullYear() + "-" + (validTill.getMonth()+1) + "-" + validTill.getDate();
				let sqlRes = [];
				// test if image is already in DB
				sqlRes = await conn.execute(
					"SELECT idx FROM indicators\n" +
					"WHERE\n" +
					"  data = :indicator;",
					{ "indicator": bimiIndicator }
				);
				if (sqlRes.length > 0) {
					indIdx = sqlRes[0].getResultByName("idx");
					// update existing BIMI logo
					await conn.execute(
						"UPDATE indicators\n" +
						"  SET data = :data,\n" +
						"      insertedAt = DATE('now'),\n" +
						"      lastUsedAt = DATE('now'),\n" +
						"      validTill = :validTill\n" +
						"WHERE\n" +
						"  idx = :index;",
						{ "index": indIdx, "data": bimiIndicator, "validTill": validTillStr }
					);
					log.debug("Updated BIMI logo");
				} else {
					// get next index
					sqlRes = await conn.execute(
						"SELECT MAX(idx) FROM indicators;"
					);
					if (sqlRes.length > 0) {
						indIdx = sqlRes[0].getResultByName("MAX(idx)") + 1;
					} else {
						indIdx = 1;
					}
					// inserting new BIMI logo
					await conn.execute(
						"INSERT INTO indicators (idx, insertedAt, lastUsedAt, validTill, data)\n" +
						"VALUES (:index, DATE('now'), DATE('now'), :validTill, :data);",
						{ "index": indIdx, "data": bimiIndicator, "validTill": validTillStr }
					);
					log.debug("Added new BIMI logo to database");
				}
				// update domain info
				if (indIdx >= 0) {
					await conn.execute(
						"INSERT OR REPLACE INTO identifiers (identifier, domain, indicator)\n" +
						"VALUES (:identifier, :domain, :index);",
						{ "identifier": identifier.toLowerCase(), "domain": domain.toLowerCase(), "index": indIdx }
					);
				}
			} finally {
				await conn.close();
			}
		},
		/**
		 * Removes a BIMI logo from the database
		 *
		 * @param {String} identifier
		 * @param {String} domain
		 * @returns {Promise<void>}
		 */
		removeBimiIndicator: async function removeBimiIndicator(identifier, domain) {
			// wait for DB init
			await _initDB();
			const conn = await Sqlite.openConnection({path: BIMI_DB_NAME});

			try {
				let indIdx = -1;
				let sqlRes = [];
				sqlRes = await conn.execute(
					"SELECT indicator FROM identifiers\n" +
					"WHERE\n" +
					"  identifier = :identifier" +
					"  AND domain = :domain;",
					{ "identifier": identifier.toLowerCase(), "domain": domain.toLowerCase() }
				);
				if (sqlRes.length > 0) { indIdx = sqlRes[0].getResultByName("indicator"); }
				await conn.execute(
					"DELETE FROM identifiers WHERE\n" +
					"  identifier = :identifier" +
					"  AND domain = :domain;",
					{ "identifier": identifier.toLowerCase(), "domain": domain.toLowerCase() }
				);
				log.debug(`Removed logo for ${identifier}@${domain}`);
				let otherDomains = await conn.execute(
					"SELECT domain FROM identifiers\n" +
					"WHERE\n" +
					"  indicator = :index;",
					{ "index": indIdx }
				);
				if (indIdx !== -1 && otherDomains.length === 0) {
					// there are no other domains using this indicator
					await conn.execute(
						"DELETE FROM indicators WHERE\n" +
						"  idx = :index;",
						{ "index": indIdx }
					);
					log.debug("BIMI logo is not associated with any domains, removed logo");
				}
			} finally {
				await conn.close();
			}
		}
	};

	return that;
}());
