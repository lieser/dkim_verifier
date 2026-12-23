/**
 * Copyright (c) 2020-2025 Philippe Lieser
 *
 * This software is licensed under the terms of the MIT License.
 *
 * The above copyright and license notice shall be
 * included in all copies or substantial portions of the Software.
 */

// @ts-check
///<reference path="../RuntimeMessage.d.ts" />
///<reference path="../experiments/dkimHeader.d.ts" />
/* eslint-disable unicorn/prefer-top-level-await */

import * as Conversations from "../modules/conversation.mjs.js";
import KeyStore, { KeyDb } from "../modules/dkim/keyStore.mjs.js";
import SignRules, { initSignRulesProxy } from "../modules/dkim/signRules.mjs.js";
import AuthVerifier from "../modules/authVerifier.mjs.js";
import Logging from "../modules/logging.mjs.js";
import MsgParser from "../modules/msgParser.mjs.js";
import prefs from "../modules/preferences.mjs.js";

const log = Logging.getLogger("background");

/**
 * Initialize the add-on.
 *
 * @returns {Promise<void>}
 */
async function init() {
	await Logging.initLogLevelFromPrefs();

	await prefs.init();

	initSignRulesProxy();

	KeyDb.initProxy();
}
const isInitialized = init();
isInitialized.catch(error => log.fatal("Initializing failed with:", error));

/**
 * A cache of the current results displayed in the tabs.
 * Needed for the actions triggered by the user in the display header.
 */
/** @type {Map.<number, import("../modules/authVerifier.mjs.js").AuthResult|null>} */
const displayedResultsCache = new Map();
browser.tabs.onRemoved.addListener((tabId) => {
	displayedResultsCache.delete(tabId);
});

/** @enum {number} */
const SHOW = /** @type {const} */ ({
	NEVER: 0,
	DKIM_VALID: AuthVerifier.DKIM_RES.SUCCESS, // 10
	DKIM_VALID_ALL: AuthVerifier.DKIM_RES.TEMPFAIL, // 20
	DKIM_SIGNED: AuthVerifier.DKIM_RES.PERMFAIL, // 30
	AUTH_RES: 33,
	EMAIL: AuthVerifier.DKIM_RES.NOSIG, // 40
	MSG: 50,
});

const verifier = new AuthVerifier();

/**
 * Verify a message in a specific tab and display the result.
 *
 * @param {number} tabId
 * @param {browser.messages.MessageHeader} message
 * @returns {Promise<void>}
 */
// eslint-disable-next-line complexity
async function verifyMessage(tabId, message) {
	try {
		// show from tooltip if not completely disabled
		if (prefs.showDKIMFromTooltip > SHOW.NEVER) {
			browser.dkimHeader.showFromTooltip(tabId, message.id, true);
		}

		const res = await verifier.verify(message);
		if (!res.dkim[0]) {
			throw new Error("Result does not contain a DKIM result.");
		}
		displayedResultsCache.set(tabId, res);
		const warnings = res.dkim[0].warnings_str ?? [];
		/** @type {Parameters<typeof browser.dkimHeader.setDkimHeaderResult>[5]} */
		const arh = {};
		if (res.arh && res.arh.dkim && res.arh.dkim[0]) {
			arh.dkim = res.arh.dkim[0].result_str;
		}
		if (res.spf && res.spf[0]) {
			arh.spf = res.spf[0].result;
		}
		if (res.dmarc && res.dmarc[0]) {
			arh.dmarc = res.dmarc[0].result;
		}

		const messageStillDisplayed = await browser.dkimHeader.setDkimHeaderResult(
			tabId,
			message.id,
			res.dkim[0].result_str,
			warnings,
			res.dkim[0].favicon ?? "",
			arh
		);
		if (!messageStillDisplayed) {
			log.debug("Showing of DKIM result skipped because message is no longer displayed");
			return;
		}

		let showDKIMHeader = prefs.showDKIMHeader >= res.dkim[0].res_num;
		if (!showDKIMHeader && prefs.showDKIMHeader >= SHOW.AUTH_RES && (res.spf || res.dmarc)) {
			showDKIMHeader = true;
		}
		browser.dkimHeader.showDkimHeader(tabId, message.id, showDKIMHeader);

		if (prefs.showDKIMFromTooltip > SHOW.NEVER && prefs.showDKIMFromTooltip < res.dkim[0].res_num) {
			browser.dkimHeader.showFromTooltip(tabId, message.id, false);
		}

		if (prefs.colorFrom) {
			switch (res.dkim[0].res_num) {
				case AuthVerifier.DKIM_RES.SUCCESS: {
					if (!res.dkim[0].warnings_str || res.dkim[0].warnings_str.length === 0) {
						browser.dkimHeader.highlightFromAddress(tabId, message.id, prefs["color.success.text"], prefs["color.success.background"]);
					} else {
						browser.dkimHeader.highlightFromAddress(tabId, message.id, prefs["color.warning.text"], prefs["color.warning.background"]);
					}
					break;
				}
				case AuthVerifier.DKIM_RES.TEMPFAIL: {
					browser.dkimHeader.highlightFromAddress(tabId, message.id, prefs["color.tempfail.text"], prefs["color.tempfail.background"]);
					break;
				}
				case AuthVerifier.DKIM_RES.PERMFAIL: {
					browser.dkimHeader.highlightFromAddress(tabId, message.id, prefs["color.permfail.text"], prefs["color.permfail.background"]);
					break;
				}
				case AuthVerifier.DKIM_RES.PERMFAIL_NOSIG:
				case AuthVerifier.DKIM_RES.NOSIG: {
					browser.dkimHeader.highlightFromAddress(tabId, message.id, prefs["color.nosig.text"], prefs["color.nosig.background"]);
					break;
				}
				default: {
					throw new Error(`unknown res_num: ${res.dkim[0].res_num}`);
				}
			}
		}
	} catch (error) {
		// The tab can be closed while we are still verifying the message
		if (error instanceof Error && error.message.startsWith("Invalid tab ID:")) {
			log.debug("Showing of DKIM result skipped because the tab was closed", error);
			return;
		}
		log.fatal("Unexpected error during verifyMessage", error);
		browser.dkimHeader.showDkimHeader(tabId, message.id, true);
		browser.dkimHeader.setDkimHeaderResult(
			tabId, message.id, browser.i18n.getMessage("DKIM_INTERNALERROR_NAME"), [], "", {});
	}
}

/**
 * Triggered then a new message is viewed.
 * Will start the verification if needed.
 */
browser.messageDisplay.onMessageDisplayed.addListener(async (tab, message) => {
	if (!tab.id) {
		console.warn(`onMessageDisplayed called for message ${message.id} without a tab id`);
		return;
	}
	try {
		await isInitialized;
		if (await Conversations.isConversationView(tab)) {
			// Conversation view is handled in onMessagesDisplayed
			return;
		}
		displayedResultsCache.delete(tab.id);

		// Nothing to verify if msg is RSS feed or news
		const account = message.folder?.accountId ? await browser.accounts.get(message.folder.accountId) : null;
		if (account && (account.type === "rss" || account.type === "nntp")) {
			browser.dkimHeader.showDkimHeader(tab.id, message.id, prefs.showDKIMHeader >= SHOW.MSG);
			browser.dkimHeader.setDkimHeaderResult(
				tab.id, message.id, browser.i18n.getMessage("NOT_EMAIL"), [], "", {});
			displayedResultsCache.set(tab.id, null);
			return;
		}

		// If we already know that the header should be shown, show it now
		if (prefs.showDKIMHeader >= SHOW.EMAIL) {
			browser.dkimHeader.showDkimHeader(tab.id, message.id, true);
		} else {
			const { headers } = await browser.messages.getFull(message.id);
			if (headers && Object.keys(headers).includes("dkim-signature") && prefs.showDKIMHeader >= SHOW.DKIM_SIGNED) {
				browser.dkimHeader.showDkimHeader(tab.id, message.id, true);
			}
		}

		await verifyMessage(tab.id, message);
	} catch (error) {
		log.fatal("Unexpected error during onMessageDisplayed", error);
		browser.dkimHeader.showDkimHeader(tab.id, message.id, true);
		browser.dkimHeader.setDkimHeaderResult(
			tab.id, message.id, browser.i18n.getMessage("DKIM_INTERNALERROR_NAME"), [], "", {});
	}
});

/**
 * Triggered then multiple new message are viewed.
 * Will start the verification for Conversations if needed.
 */
browser.messageDisplay.onMessagesDisplayed.addListener(async (tab, messages) => {
	try {
		await isInitialized;
		if (await Conversations.isConversationView(tab)) {
			for (const message of messages) {
				await Conversations.verifyMessage(message);
			}
		}
		// Normal Thunderbird view ("classic") is handled in onMessageDisplayed
	} catch (error) {
		log.fatal("Unexpected error during onMessagesDisplayed", error);
	}
});

/**
 * User actions triggered in the mail header.
 */
class DisplayAction {
	/**
	 * Determinate which user actions should be enabled.
	 *
	 * @param {number} tabId
	 * @returns {RuntimeMessage.DisplayAction.queryResultStateResult}
	 */
	// eslint-disable-next-line complexity
	static queryResultState(tabId) {
		const res = displayedResultsCache.get(tabId);
		const keyStored = prefs["key.storing"] !== KeyStore.KEY_STORING.DISABLED &&
			res?.dkim[0]?.sdid !== undefined && res?.dkim[0].selector !== undefined;
		/** @type {RuntimeMessage.DisplayAction.queryResultStateResult} */
		const state = {
			reverifyDKIMSignature: res !== null,
			policyAddUserException:
				res?.dkim[0]?.errorType === "DKIM_POLICYERROR_MISSING_SIG" ||
				res?.dkim[0]?.errorType === "DKIM_POLICYERROR_WRONG_SDID" || (
					res?.dkim[0]?.warnings !== undefined &&
					res?.dkim[0].warnings.findIndex((e) => {
						return e.name === "DKIM_POLICYERROR_WRONG_SDID";
					}) !== -1
				),
			markKeyAsSecure: keyStored && res?.dkim[0]?.keySecure === false,
			updateKey: keyStored,
			dkim: res?.dkim ?? [],
		};
		return state;
	}

	/**
	 * Reverify a message in a specific tab and display the result.
	 *
	 * @param {number} tabId
	 * @param {browser.messages.MessageHeader} message
	 * @returns {Promise<void>}
	 */
	static async #reverifyMessage(tabId, message) {
		browser.dkimHeader.reset(tabId, message.id);
		AuthVerifier.resetResult(message);
		await verifyMessage(tabId, message);
	}

	/**
	 * Reverify the DKIM signature.
	 *
	 * @param {number} tabId
	 * @returns {Promise<void>}
	 */
	static async reverifyDKIMSignature(tabId) {
		const message = await browser.messageDisplay.getDisplayedMessage(tabId);
		if (message) {
			await DisplayAction.#reverifyMessage(tabId, message);
		}
	}

	/**
	 * Add a user exception to the from address and reverify the message.
	 *
	 * @param {number} tabId
	 * @returns {Promise<void>}
	 * @throws {DKIM_Error}
	 */
	static async policyAddUserException(tabId) {
		const message = await browser.messageDisplay.getDisplayedMessage(tabId);
		if (!message) {
			return;
		}

		const from = MsgParser.parseAuthor(message.author);
		await SignRules.addException(from);

		await DisplayAction.#reverifyMessage(tabId, message);
	}

	/**
	 * Mark the DKIM key as secure and reverify the message.
	 *
	 * @param {number} tabId
	 * @returns {Promise<void>}
	 */
	static async markKeyAsSecure(tabId) {
		const res = displayedResultsCache.get(tabId);
		const sdid = res?.dkim[0]?.sdid;
		const selector = res?.dkim[0]?.selector;
		if (sdid === undefined || selector === undefined) {
			log.error("Can not mark key as secure, result does not contain an sdid or selector", res);
			return;
		}
		await KeyDb.markAsSecure(sdid, selector);

		const message = await browser.messageDisplay.getDisplayedMessage(tabId);
		if (message) {
			await DisplayAction.#reverifyMessage(tabId, message);
		}
	}

	/**
	 * Update the DKIM key and reverify the message.
	 *
	 * @param {number} tabId
	 * @returns {Promise<void>}
	 */
	static async updateKey(tabId) {
		const res = displayedResultsCache.get(tabId);
		for (const dkimResult of res?.dkim ?? []) {
			await KeyDb.delete(null, dkimResult.sdid, dkimResult.selector);
		}

		const message = await browser.messageDisplay.getDisplayedMessage(tabId);
		if (message) {
			await DisplayAction.#reverifyMessage(tabId, message);
		}
	}
}

/**
 * Handel the actions triggered by the user in the display header.
 */
browser.runtime.onMessage.addListener((runtimeMessage, sender /*, sendResponse*/) => {
	if (sender.id !== "dkim_verifier@pl") {
		return;
	}
	if (typeof runtimeMessage !== "object" || runtimeMessage === null) {
		return;
	}
	/** @type {RuntimeMessage.Messages} */
	const request = runtimeMessage;
	if (request.module !== "DisplayAction") {
		return;
	}
	if (request.method === "queryResultState") {
		// eslint-disable-next-line consistent-return
		return Promise.resolve(DisplayAction.queryResultState(request.parameters.tabId));
	}
	if (request.method === "reverifyDKIMSignature") {
		const promise = DisplayAction.reverifyDKIMSignature(request.parameters.tabId);
		promise.catch(error => log.error("Display action reverifyDKIMSignature failed", error));
		// eslint-disable-next-line consistent-return
		return promise;
	}
	if (request.method === "policyAddUserException") {
		const promise = DisplayAction.policyAddUserException(request.parameters.tabId);
		promise.catch(error => log.error("Display action policyAddUserException failed", error));
		// eslint-disable-next-line consistent-return
		return promise;
	}
	if (request.method === "markKeyAsSecure") {
		const promise = DisplayAction.markKeyAsSecure(request.parameters.tabId);
		promise.catch(error => log.error("Display action markKeyAsSecure failed", error));
		// eslint-disable-next-line consistent-return
		return promise;
	}
	if (request.method === "updateKey") {
		const promise = DisplayAction.updateKey(request.parameters.tabId);
		promise.catch(error => log.error("Display action updateKey failed", error));
		// eslint-disable-next-line consistent-return
		return promise;
	}
	log.error("DisplayAction receiver got unknown request.", request);
	throw new Error("DisplayAction receiver got unknown request.");
});
