/**
 * Copyright (c) 2020-2023;2025 Philippe Lieser
 *
 * This software is licensed under the terms of the MIT License.
 *
 * The above copyright and license notice shall be
 * included in all copies or substantial portions of the Software.
 */

// @ts-check
/* eslint-disable jsdoc/reject-any-type */

import expect from "../helpers/chaiUtils.mjs.js";
import { fileURLToPath } from "node:url";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const SRC = readFileSync(fileURLToPath(new URL("../../experiments/dkimHeader.js", import.meta.url)), "utf8");

/**
 * Load experiments/dkimHeader.js in a sandbox and return its registered window listener.
 *
 * @returns {{ listener: { onLoadWindow: (window: any) => void, onUnloadWindow: (window: any) => void } }}
 */
function loadExperiment() {
	/** @type {any} */
	let listener;
	const ExtensionSupport = {
		openWindows: [],
		/**
		 * @param {string} _id
		 * @param {{ onLoadWindow: (window: any) => void, onUnloadWindow: (window: any) => void }} cfg
		 */
		registerWindowListener(_id, cfg) {
			listener = cfg;
		},
		unregisterWindowListener: () => undefined,
	};
	const sandbox = {
		ChromeUtils: {
			/**
			 * @param {string} name
			 * @returns {object}
			 */
			importESModule(name) {
				return name.includes("ExtensionSupport") ? { ExtensionSupport } : { ExtensionParent: {} };
			},
		},
		ExtensionCommon: {
			ExtensionAPI: class { },
		},
		console: {
			log: () => undefined,
			warn: () => undefined,
			error: () => undefined,
		},
		dkimHeader: /** @type {any} */ (undefined),
	};
	vm.runInNewContext(SRC, sandbox, { filename: "experiments/dkimHeader.js" });
	const extension = {
		id: "dkim_verifier@pl",
		localeData: {
			/**
			 * @returns {string}
			 */
			localizeMessage() {
				return "Validating…";
			},
		},
		callOnClose: () => undefined,
	};
	const api = new sandbox.dkimHeader(extension);
	expect(api).to.exist;
	return { listener };
}

/**
 * Build a top-level window whose message browser holds the given inner window.
 *
 * @param {{ contentWindow: any }} messageBrowser
 * @returns {any}
 */
function createTopWindow(messageBrowser) {
	const mailBrowser = {
		contentDocument: {
			/**
			 * @param {string} id
			 * @returns {object | null}
			 */
			getElementById(id) {
				return id === "messageBrowser" ? messageBrowser : null;
			},
		},
	};
	return {
		document: {
			/**
			 * @param {string} id
			 * @returns {object | null}
			 */
			getElementById(id) {
				return id === "mail3PaneTabBrowser1" ? mailBrowser : null;
			},
		},
	};
}

describe("dkimHeader [unittest]", function () {
	it("waits for the message window load before registering gMessageListeners", function () {
		const { listener } = loadExperiment();

		/** @type {(() => void) | undefined} */
		let loadHandler;
		const innerWindow = {
			document: { readyState: "loading" },
			/**
			 * @param {string} type
			 * @param {() => void} handler
			 * @param {any} options
			 */
			addEventListener(type, handler, options) {
				if (type === "load" && options?.once) {
					loadHandler = handler;
				}
			},
			gMessageListeners: /** @type {object[] | undefined} */ (undefined),
		};
		const topWindow = createTopWindow({ contentWindow: innerWindow });

		expect(() => listener.onLoadWindow(topWindow)).to.not.throw();
		expect(loadHandler).to.be.a("function");

		innerWindow.gMessageListeners = [];
		innerWindow.document.readyState = "complete";
		loadHandler?.();
		expect(innerWindow.gMessageListeners).to.have.lengthOf(1);

		expect(() => listener.onUnloadWindow(topWindow)).to.not.throw();
		expect(innerWindow.gMessageListeners).to.have.lengthOf(0);
	});

	it("unregisters without gMessageListeners before the message window loads", function () {
		const { listener } = loadExperiment();

		/** @type {(() => void) | undefined} */
		let loadHandler;
		const innerWindow = {
			document: { readyState: "loading" },
			/**
			 * @param {string} type
			 * @param {() => void} handler
			 * @param {any} options
			 */
			addEventListener(type, handler, options) {
				if (type === "load" && options?.once) {
					loadHandler = handler;
				}
			},
			gMessageListeners: /** @type {object[] | undefined} */ (undefined),
		};
		const topWindow = createTopWindow({ contentWindow: innerWindow });

		listener.onLoadWindow(topWindow);
		expect(() => listener.onUnloadWindow(topWindow)).to.not.throw();
		loadHandler?.();
		expect(innerWindow.gMessageListeners).to.equal(undefined);
	});
});
