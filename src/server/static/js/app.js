(() => {
  "use strict";

  const toastContainer = document.getElementById("toast-container");
  const toastQueue = [];
  const activeToasts = new Map();
  const TOAST_DURATIONS = {
    success: Number(toastContainer?.dataset.toastDuration ?? 3) * 1000,
    info: Number(toastContainer?.dataset.toastDuration ?? 3) * 1000,
    warning: Number(toastContainer?.dataset.toastWarningDuration ?? 5) * 1000,
    error: 0,
  };
  let nextToastID = 0;

  const dismissToast = (id) => {
    const entry = activeToasts.get(id);
    if (!entry) {
      const queuedIndex = toastQueue.findIndex((toast) => toast.id === id);
      if (queuedIndex >= 0) toastQueue.splice(queuedIndex, 1);
      return;
    }
    if (entry.removing) return;
    window.clearTimeout(entry.timer);
    entry.removing = true;
    entry.element.classList.add("toast-removing");
    const durationValue = getComputedStyle(document.documentElement).getPropertyValue("--component-toast-animation-duration").trim();
    const durationAmount = Number.parseFloat(durationValue) || 0;
    const removalDelay = durationValue.endsWith("s") && !durationValue.endsWith("ms") ? durationAmount * 1000 : durationAmount;
    window.setTimeout(() => {
      activeToasts.delete(id);
      entry.element.remove();
      showQueuedToast();
    }, removalDelay);
  };

  const dismissAllToasts = () => {
    for (const id of activeToasts.keys()) dismissToast(id);
    toastQueue.length = 0;
  };

  const showQueuedToast = () => {
    while (toastContainer && toastQueue.length && activeToasts.size < 5) {
      const queued = toastQueue.shift();
      showToast(queued.message, queued.type, queued.id);
    }
  };

  const showToast = (message, type = "info", queuedID = "") => {
    const normalizedType = Object.prototype.hasOwnProperty.call(TOAST_DURATIONS, type) ? type : "info";
    const id = queuedID || `toast-${++nextToastID}`;
    if (!toastContainer) return id;
    if (activeToasts.size >= 5) {
      toastQueue.push({ id, message: String(message), type: normalizedType });
      return id;
    }

    const toast = document.createElement("div");
    toast.className = `toast toast-${normalizedType}`;
    toast.setAttribute("role", "alert");
    toast.setAttribute("aria-live", "polite");
    const icon = document.createElement("span");
    icon.className = "toast-icon";
    icon.setAttribute("aria-hidden", "true");
    icon.textContent = { success: "✓", error: "✗", warning: "⚠", info: "ℹ" }[normalizedType];
    const text = document.createElement("span");
    text.className = "toast-message";
    text.textContent = String(message);
    const close = document.createElement("button");
    close.type = "button";
    close.className = "toast-close";
    close.setAttribute("aria-label", toastContainer.dataset.dismissLabel || "Dismiss notification");
    close.textContent = "×";
    const progress = document.createElement("span");
    progress.className = "toast-progress";
    progress.setAttribute("aria-hidden", "true");
    toast.append(icon, text, close);
    if (TOAST_DURATIONS[normalizedType] > 0) toast.append(progress);
    toastContainer.prepend(toast);

    const entry = { element: toast, remaining: TOAST_DURATIONS[normalizedType], started: Date.now(), timer: 0 };
    activeToasts.set(id, entry);
    const startTimer = () => {
      if (entry.remaining <= 0) return;
      entry.started = Date.now();
      entry.timer = window.setTimeout(() => dismissToast(id), entry.remaining);
    };
    toast.addEventListener("mouseenter", () => {
      if (entry.timer) {
        window.clearTimeout(entry.timer);
        entry.timer = 0;
        entry.remaining = Math.max(0, entry.remaining - (Date.now() - entry.started));
      }
    });
    toast.addEventListener("mouseleave", startTimer);
    close.addEventListener("click", () => dismissToast(id));
    toast.addEventListener("click", (event) => {
      if (event.target !== close) dismissToast(id);
    });
    startTimer();
    return id;
  };

  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape" || activeToasts.size === 0) return;
    event.preventDefault();
    dismissToast(activeToasts.keys().next().value);
  });
  window.showToast = showToast;
  window.dismissToast = dismissToast;
  window.dismissAllToasts = dismissAllToasts;

  let bootTimer = window.setTimeout(() => {
    let recovered = false;
    try {
      recovered = window.sessionStorage.getItem("casanon_recovered") === "1";
      if (!recovered) window.sessionStorage.setItem("casanon_recovered", "1");
    } catch {
      recovered = true;
    }
    if (recovered) {
      const title = document.createElement("h1");
      title.textContent = document.querySelector('meta[name="offline-heading"]')?.content || "This page could not be loaded";
      const message = document.createElement("p");
      message.textContent = document.querySelector('meta[name="offline-message"]')?.content || "The page could not recover. Reload it to try again.";
      const retry = document.createElement("a");
      retry.href = window.location.href;
      retry.textContent = document.querySelector('meta[name="offline-reload"]')?.content || "Reload";
      document.body.replaceChildren(title, message, retry);
      return;
    }
    Promise.allSettled([
      navigator.serviceWorker ? navigator.serviceWorker.getRegistrations().then((registrations) => Promise.all(registrations.map((registration) => registration.unregister()))) : Promise.resolve(),
      window.caches ? window.caches.keys().then((keys) => Promise.all(keys.map((key) => window.caches.delete(key)))) : Promise.resolve(),
    ]).finally(() => window.location.reload());
  }, 10000);
  if (document.readyState === "complete") window.clearTimeout(bootTimer);
  else window.addEventListener("load", () => window.clearTimeout(bootTimer), { once: true });

  const offlineIndicator = document.getElementById("offline-indicator");
  if (offlineIndicator) {
    const updateOfflineState = () => {
      offlineIndicator.hidden = navigator.onLine;
    };
    window.addEventListener("online", updateOfflineState);
    window.addEventListener("offline", updateOfflineState);
    updateOfflineState();
  }

  const installButton = document.querySelector("[data-install-action]");
  if (installButton) {
    let installPrompt = null;
    window.addEventListener("beforeinstallprompt", (event) => {
      event.preventDefault();
      installPrompt = event;
      installButton.hidden = false;
    });
    installButton.addEventListener("click", async () => {
      if (!installPrompt) return;
      const prompt = installPrompt;
      installPrompt = null;
      installButton.hidden = true;
      await prompt.prompt();
    });
    window.addEventListener("appinstalled", () => {
      installPrompt = null;
      installButton.hidden = true;
    });
  }

  const form = document.querySelector(".theme-toggle-form");
  const renderedBuild = document.querySelector('meta[name="build-stamp"]')?.content || "";
  let hasDirtyForm = false;
  let formSubmitting = false;
  const submitLoadingLabels = new Map([
    ["save", "Saving..."],
    ["search", "Searching..."],
    ["submit", "Submitting..."],
    ["create", "Creating..."],
    ["delete", "Deleting..."],
    ["send", "Sending..."],
    ["sign in", "Logging in..."],
    ["login", "Logging in..."],
    ["register", "Registering..."],
    ["upload", "Uploading..."],
    ["download", "Downloading..."],
    ["import", "Importing..."],
  ]);
  const submitLabel = (button) => button.tagName === "INPUT" ? button.value : button.textContent.trim();
  const setSubmitButtonBusy = (button, busy) => {
    if (busy) {
      button.dataset.idleText ??= submitLabel(button);
      if (button.classList.contains("btn")) {
        button.style.setProperty("--btn-hold-width", `${button.getBoundingClientRect().width}px`);
      }
      button.setAttribute("aria-busy", "true");
      button.setAttribute("aria-disabled", "true");
      const key = button.dataset.idleText.toLowerCase();
      const loadingText = button.dataset.loadingText || submitLoadingLabels.get(key) || "Submitting...";
      if (button.tagName === "INPUT") button.value = loadingText;
      else button.textContent = loadingText;
      return;
    }
    if (button.dataset.idleText !== undefined) {
      if (button.tagName === "INPUT") button.value = button.dataset.idleText;
      else button.textContent = button.dataset.idleText;
      delete button.dataset.idleText;
    }
    button.removeAttribute("aria-busy");
    button.removeAttribute("aria-disabled");
    button.style.removeProperty("--btn-hold-width");
  };
  const setFormBusy = (submittedForm, busy) => {
    Array.from(submittedForm.elements)
      .filter((element) => element.type === "submit")
      .forEach((button) => setSubmitButtonBusy(button, busy));
    if (busy) submittedForm.dataset.submissionInFlight = "true";
    else delete submittedForm.dataset.submissionInFlight;
  };
  document.addEventListener("input", (event) => {
    if (event.target.closest("form")) hasDirtyForm = true;
  });
  document.addEventListener("change", (event) => {
    if (event.target.closest("form")) hasDirtyForm = true;
  });
  document.addEventListener("submit", (event) => {
    if (!(event.target instanceof HTMLFormElement)) return;
    if (event.target.dataset.submissionInFlight === "true") {
      event.preventDefault();
      event.stopImmediatePropagation();
      return;
    }
    formSubmitting = true;
    setFormBusy(event.target, true);
  }, true);
  window.addEventListener("pageshow", (event) => {
    if (!event.persisted) return;
    document.querySelectorAll("form[data-submission-in-flight='true']").forEach((submittedForm) => {
      setFormBusy(submittedForm, false);
    });
    formSubmitting = false;
  });
  if (form) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      formSubmitting = true;
      const values = new URLSearchParams(new FormData(form));
      const requestedTheme = values.get("theme");
      let timeout;

      try {
        const controller = new AbortController();
        timeout = window.setTimeout(() => controller.abort(), 30000);
        const response = await fetch(form.action, {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8" },
          body: values.toString(),
          redirect: "follow",
          signal: controller.signal,
        });
        window.clearTimeout(timeout);
        formSubmitting = false;
        const responseBuild = response.headers.get("X-Build");
        if (renderedBuild && responseBuild && responseBuild !== renderedBuild) {
          window.location.reload();
          return;
        }
        const destination = new URL(response.url, window.location.href);
        if (!response.ok || destination.searchParams.has("consent_required") || !["dark", "light", "auto"].includes(requestedTheme)) {
          setFormBusy(form, false);
          return;
        }

        setFormBusy(form, false);
        hasDirtyForm = false;
        window.dispatchEvent(new Event("casanon:form-safe"));
        document.documentElement.classList.remove("theme-dark", "theme-light", "theme-auto");
        document.documentElement.classList.add(`theme-${requestedTheme}`);
        const nextTheme = requestedTheme === "dark" ? "light" : requestedTheme === "light" ? "auto" : "dark";
        form.querySelector('input[name="theme"]').value = nextTheme;
        const button = form.querySelector("button");
        button.textContent = nextTheme;
        button.setAttribute("aria-label", `Switch to ${nextTheme} theme`);
        button.title = `Switch to ${nextTheme} theme`;
      } catch {
        window.clearTimeout(timeout);
        formSubmitting = false;
        HTMLFormElement.prototype.submit.call(form);
      }
    });
  }

  for (const button of document.querySelectorAll(".copy-button[data-copy-target], .copy-btn[data-js-copy]")) {
    button.addEventListener("click", async () => {
      const target = button.dataset.copyTarget ? document.getElementById(button.dataset.copyTarget) : null;
      const value = button.dataset.copy ?? target?.textContent.trim();
      if (!value || !navigator.clipboard?.writeText) {
        if (target) {
          const selection = window.getSelection();
          const range = document.createRange();
          range.selectNodeContents(target);
          selection.removeAllRanges();
          selection.addRange(range);
        }
        return;
      }
      try {
        await navigator.clipboard.writeText(value);
        button.dataset.originalLabel ??= button.textContent;
        button.textContent = "✓ Copied!";
        button.classList.add("is-copied");
        window.setTimeout(() => {
          button.textContent = button.dataset.originalLabel;
          button.classList.remove("is-copied");
        }, 2000);
      } catch {
        const selection = window.getSelection();
        const range = document.createRange();
        range.selectNodeContents(target);
        selection.removeAllRanges();
        selection.addRange(range);
      }
    });
  }

  const appCachePrefixes = ["Casanon-", "casanon-"];
  const isInstalledApp = () => window.matchMedia("(display-mode: standalone)").matches || window.navigator.standalone === true;
  const workerRequired = document.querySelector('meta[name="service-worker"][content="required"]') !== null;
  const removeServiceWorkers = async () => {
    if (navigator.serviceWorker?.getRegistrations) {
      try {
        const rootScope = new URL("/", window.location.origin).href;
        const registrations = await navigator.serviceWorker.getRegistrations();
        await Promise.all(registrations.filter((registration) => registration.scope === rootScope).map((registration) => registration.unregister()));
      } catch {
        // Registration storage can be unavailable; cache cleanup still runs.
      }
    }
    if (window.caches?.keys) {
      try {
        const names = await window.caches.keys();
        await Promise.all(names.filter((name) => appCachePrefixes.some((prefix) => name.startsWith(prefix))).map((name) => window.caches.delete(name)));
      } catch {
        // Cache Storage can be unavailable; public pages remain usable without offline caches.
      }
    }
  };
  if (!isInstalledApp() && !workerRequired) {
    window.addEventListener("load", () => removeServiceWorkers(), { once: true });
  }
  if ("serviceWorker" in navigator && (isInstalledApp() || workerRequired)) {
    const hadController = Boolean(navigator.serviceWorker.controller);
    let updateAccepted = false;
    let reloading = false;
    let waitingRegistration = null;
    let activeRegistration = null;
    let ignoreLateControllerChange = false;
    const workerReloadGuard = "casanon-worker-update-reload";
    try {
      ignoreLateControllerChange = window.sessionStorage.getItem(workerReloadGuard) === "1";
      window.sessionStorage.removeItem(workerReloadGuard);
    } catch {
      // Session storage is optional; the per-page reload guard still applies.
    }

    const reloadOnce = () => {
      if (reloading) return;
      reloading = true;
      if (updateAccepted) {
        try {
          window.sessionStorage.setItem(workerReloadGuard, "1");
        } catch {
          // Session storage is optional; the per-page reload guard still applies.
        }
      }
      window.location.reload();
    };

    navigator.serviceWorker.addEventListener("controllerchange", () => {
      if (updateAccepted) {
        reloadOnce();
      } else if (ignoreLateControllerChange) {
        return;
      } else if (hadController) {
        if (!isInstalledApp() && (hasDirtyForm || formSubmitting)) waitingRegistration = activeRegistration;
        else if (isInstalledApp() && (hasDirtyForm || formSubmitting)) showUpdateNotification(activeRegistration);
        else reloadOnce();
      }
    });

    const strings = Object.fromEntries(
      [
        "title",
        "heading",
        "message",
        "unavailable-title",
        "unavailable-heading",
        "unavailable-message",
        "reload",
      ].map((key) => [key.replaceAll("-", "_"), document.querySelector(`meta[name="offline-${key}"]`)?.content || ""]),
    );
    const writeOfflineStrings = async () => {
      try {
        const cache = await caches.open("Casanon-offline-strings");
        const pageLanguage = document.documentElement.lang || "en";
        const pageDirection = document.documentElement.dir || "ltr";
        await cache.put("/offline-strings.json", new Response(JSON.stringify({ lang: pageLanguage, dir: pageDirection, ...strings })));
      } catch {
        // The synthesized worker fallback has its own complete default strings.
      }
    };

    const postOfflineVariant = (registration) => {
      const variant = document.querySelector('meta[name="offline-variant"]')?.content;
      const worker = navigator.serviceWorker.controller || registration.active;
      if (variant && worker) worker.postMessage({ type: "OFFLINE_VARIANT", variant });
    };

    const hasActiveForm = () => hasDirtyForm || formSubmitting;
    const activateWaitingWorkerWhenSafe = () => {
      if (!isInstalledApp() && !hasActiveForm() && waitingRegistration) activateWaitingWorker(waitingRegistration);
    };
    window.addEventListener("casanon:form-safe", activateWaitingWorkerWhenSafe);

    const activateWaitingWorker = (registration) => {
      updateAccepted = true;
      const waitingWorker = registration?.waiting;
      if (!waitingWorker) {
        reloadOnce();
        return;
      }
      waitingWorker.postMessage({ type: "SKIP_WAITING" });
      window.setTimeout(reloadOnce, 5000);
    };

    const observedWorkers = new WeakSet();
    const observeInstallingWorker = (registration) => {
      const worker = registration.installing;
      if (!worker || observedWorkers.has(worker)) return;
      observedWorkers.add(worker);
      const workerInstalled = () => {
        if (worker.state === "installed" && navigator.serviceWorker.controller) showUpdateNotification(registration);
      };
      worker.addEventListener("statechange", workerInstalled);
      workerInstalled();
    };

    const showUpdateNotification = (registration) => {
      waitingRegistration = registration;
      if (!isInstalledApp()) {
        if (!hasActiveForm()) activateWaitingWorker(registration);
        return;
      }
      const dock = document.getElementById("banner-dock");
      if (!dock || dock.querySelector("[data-update-banner]")) return;
      const banner = document.createElement("div");
      banner.className = "site-banner site-banner-info";
      banner.setAttribute("data-update-banner", "");
      const label = document.createElement("span");
      label.className = "site-banner-text";
      label.textContent = dock.dataset.updateAvailable;
      const actions = document.createElement("div");
      actions.className = "site-banner-actions";
      const updateButton = document.createElement("button");
      updateButton.type = "button";
      updateButton.className = "btn btn-primary btn-sm";
      updateButton.textContent = dock.dataset.updateNow;
      updateButton.addEventListener("click", () => updateApp(waitingRegistration));
      const laterButton = document.createElement("button");
      laterButton.type = "button";
      laterButton.className = "btn btn-secondary btn-sm";
      laterButton.textContent = dock.dataset.updateLater;
      laterButton.addEventListener("click", () => banner.remove());
      actions.append(updateButton, laterButton);
      banner.append(label, actions);
      dock.append(banner);
    };

    const updateApp = (registration) => {
      activateWaitingWorker(registration);
    };

    window.addEventListener("load", async () => {
      try {
        const registration = await navigator.serviceWorker.register("/sw.js", { scope: "/", updateViaCache: "none" });
        activeRegistration = registration;
        await writeOfflineStrings();
        postOfflineVariant(registration);
        registration.update().catch(() => {});
        navigator.serviceWorker.ready.then(postOfflineVariant).catch(() => {});
        registration.addEventListener("updatefound", () => {
          observeInstallingWorker(registration);
        });
        if (registration.waiting) activateWaitingWorker(registration);
        else observeInstallingWorker(registration);
        window.setInterval(() => registration.update().catch(() => {}), 60 * 60 * 1000);
        document.addEventListener("visibilitychange", () => {
          if (document.visibilityState === "visible") registration.update().catch(() => {});
        });
        window.addEventListener("online", () => registration.update().catch(() => {}));
      } catch {
        // Service worker support is optional; the server-rendered site remains usable.
      }
    });
  }

  document.querySelectorAll("[data-geoip-preset]").forEach((select) => {
    select.addEventListener("change", () => {
      const selected = select.selectedOptions[0];
      const target = document.querySelector("[data-geoip-preset-target]")?.value;
      if (!selected?.dataset.countries || !target) return;
      const field = document.querySelector(`[name="${target}"]`);
      if (field) field.value = selected.dataset.countries.replaceAll(",", " ");
    });
  });

  const healthCountdown = document.getElementById("countdown");
  if (healthCountdown) {
    let seconds = Number.parseInt(healthCountdown.textContent ?? "30", 10);
    if (!Number.isFinite(seconds) || seconds < 1) seconds = 30;
    window.setInterval(() => {
      seconds = Math.max(0, seconds - 1);
      healthCountdown.textContent = String(seconds);
      if (seconds === 0) window.location.reload();
    }, 1000);
  }

  const passkeyButton = document.querySelector("[data-passkey-login]");
  if (passkeyButton) {
    const status = document.querySelector("[data-passkey-status]");
    const decodeBase64URL = (value) => {
      const padded = value.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
      return Uint8Array.from(window.atob(padded), (character) => character.charCodeAt(0)).buffer;
    };
    const encodeBase64URL = (value) => {
      const bytes = new Uint8Array(value);
      let binary = "";
      bytes.forEach((byte) => { binary += String.fromCharCode(byte); });
      return window.btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
    };
    const credentialJSON = (credential) => ({
      id: credential.id,
      rawId: encodeBase64URL(credential.rawId),
      type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment,
      clientExtensionResults: credential.getClientExtensionResults(),
      response: {
        authenticatorData: encodeBase64URL(credential.response.authenticatorData),
        clientDataJSON: encodeBase64URL(credential.response.clientDataJSON),
        signature: encodeBase64URL(credential.response.signature),
        userHandle: credential.response.userHandle ? encodeBase64URL(credential.response.userHandle) : null,
      },
    });
    passkeyButton.addEventListener("click", async () => {
      passkeyButton.disabled = true;
      if (status) status.textContent = "Waiting for your authenticator…";
      try {
        const headers = { "Content-Type": "application/json", "X-CSRF-Token": passkeyButton.dataset.csrf ?? "" };
        const challengeResponse = await fetch("/server/auth/passkey/challenge", { method: "POST", credentials: "same-origin", headers });
        const challengeEnvelope = await challengeResponse.json();
        if (!challengeResponse.ok || !challengeEnvelope.data?.public_key) throw new Error("Passkey sign-in is unavailable.");
        const options = challengeEnvelope.data.public_key;
        options.challenge = decodeBase64URL(options.challenge);
        if (options.allowCredentials) options.allowCredentials = options.allowCredentials.map((entry) => ({ ...entry, id: decodeBase64URL(entry.id) }));
        const credential = await navigator.credentials.get({ publicKey: options });
        if (!credential) throw new Error("No passkey was selected.");
        const verifyResponse = await fetch("/server/auth/passkey/verify", {
          method: "POST", credentials: "same-origin", headers,
          body: JSON.stringify({ challenge_id: challengeEnvelope.data.challenge_id, credential: credentialJSON(credential) }),
        });
        const result = await verifyResponse.json();
        if (!verifyResponse.ok || !result.redirect) throw new Error(result.error?.message ?? "Passkey sign-in failed.");
        window.location.assign(result.redirect);
      } catch (error) {
        if (status) status.textContent = error instanceof Error ? error.message : "Passkey sign-in failed.";
        passkeyButton.disabled = false;
      }
    });
  }

  const passkeyEnrollment = document.querySelector("[data-passkey-enrollment]");
  if (passkeyEnrollment) {
    const status = passkeyEnrollment.querySelector("[data-passkey-enrollment-status]");
    const recovery = passkeyEnrollment.querySelector("[data-passkey-recovery]");
    const decodeBase64URL = (value) => {
      const padded = value.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
      return Uint8Array.from(window.atob(padded), (character) => character.charCodeAt(0)).buffer;
    };
    const encodeBase64URL = (value) => {
      const bytes = new Uint8Array(value);
      let binary = "";
      bytes.forEach((byte) => { binary += String.fromCharCode(byte); });
      return window.btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
    };
    const setupButton = passkeyEnrollment.querySelector('button[type="submit"]');
    if (setupButton) setupButton.disabled = false;
    passkeyEnrollment.addEventListener("submit", async (event) => {
      event.preventDefault();
      const button = passkeyEnrollment.querySelector('button[type="submit"]');
      const password = passkeyEnrollment.querySelector('[name="current_password"]');
      const name = passkeyEnrollment.querySelector('[name="name"]');
      if (!status || !recovery || !button || !password || !name) return;
      button.disabled = true;
      recovery.replaceChildren();
      status.textContent = "Waiting for your authenticator…";
      const headers = { "Content-Type": "application/json", "X-CSRF-Token": passkeyEnrollment.dataset.csrf ?? "" };
      try {
        const setupResponse = await fetch(passkeyEnrollment.dataset.setup, {
          method: "POST", credentials: "same-origin", headers,
          body: JSON.stringify({ current_password: password.value }),
        });
        const setup = await setupResponse.json();
        if (!setupResponse.ok || !setup.data?.public_key) throw new Error(setup.error?.message ?? "Passkey setup is unavailable.");
        const options = setup.data.public_key;
        options.challenge = decodeBase64URL(options.challenge);
        options.user.id = decodeBase64URL(options.user.id);
        if (options.excludeCredentials) options.excludeCredentials = options.excludeCredentials.map((entry) => ({ ...entry, id: decodeBase64URL(entry.id) }));
        const credential = await navigator.credentials.create({ publicKey: options });
        if (!credential) throw new Error("No passkey was created.");
        const registration = {
          id: credential.id,
          rawId: encodeBase64URL(credential.rawId),
          type: credential.type,
          authenticatorAttachment: credential.authenticatorAttachment,
          clientExtensionResults: credential.getClientExtensionResults(),
          response: {
            attestationObject: encodeBase64URL(credential.response.attestationObject),
            clientDataJSON: encodeBase64URL(credential.response.clientDataJSON),
            transports: credential.response.getTransports ? credential.response.getTransports() : [],
          },
        };
        const registerResponse = await fetch(passkeyEnrollment.dataset.register, {
          method: "POST", credentials: "same-origin", headers,
          body: JSON.stringify({ challenge_id: setup.data.challenge_id, credential: registration, name: name.value }),
        });
        const result = await registerResponse.json();
        if (!registerResponse.ok || !Array.isArray(result.data?.recovery_keys) || !result.data?.acknowledgement_id) {
          throw new Error(result.error?.message ?? "Passkey registration failed.");
        }
        password.value = "";
        status.textContent = "Save these recovery keys before enabling the passkey. They will only be shown once.";
        const list = document.createElement("ul");
        list.setAttribute("aria-label", "Recovery keys");
        for (const key of result.data.recovery_keys) {
          const item = document.createElement("li");
          const code = document.createElement("code");
          code.textContent = key;
          item.append(code);
          list.append(item);
        }
        const form = document.createElement("form");
        form.className = "stack";
        form.method = "post";
        form.action = passkeyEnrollment.dataset.ack;
        const csrf = document.createElement("input");
        csrf.type = "hidden";
        csrf.name = "csrf_token";
        csrf.value = passkeyEnrollment.dataset.csrf ?? "";
        const acknowledgement = document.createElement("input");
        acknowledgement.type = "hidden";
        acknowledgement.name = "acknowledgement_id";
        acknowledgement.value = result.data.acknowledgement_id;
        const label = document.createElement("label");
        label.className = "checkbox-row";
        const checkbox = document.createElement("input");
        checkbox.type = "checkbox";
        checkbox.name = "acknowledged";
        checkbox.value = "yes";
        checkbox.required = true;
        label.append(checkbox, document.createTextNode(" I saved these recovery keys"));
        const acknowledgeButton = document.createElement("button");
        acknowledgeButton.className = "btn btn-primary";
        acknowledgeButton.type = "submit";
        acknowledgeButton.textContent = "Enable passkey";
        form.append(csrf, acknowledgement, label, acknowledgeButton);
        recovery.append(list, form);
        button.hidden = true;
      } catch (error) {
        status.textContent = error instanceof Error ? error.message : "Passkey registration failed.";
        button.disabled = false;
      }
    });
  }

  const recoveryKeyForm = document.querySelector("[data-recovery-key-passkey]");
  if (recoveryKeyForm) {
    const status = recoveryKeyForm.querySelector("[data-recovery-key-status]");
    const button = recoveryKeyForm.querySelector('button[type="submit"]');
    recoveryKeyForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!status || !button) return;
      button.disabled = true;
      status.textContent = recoveryKeyForm.dataset.waiting ?? "";
      const csrf = recoveryKeyForm.querySelector('[name="csrf_token"]')?.value ?? "";
      const headers = { "Content-Type": "application/json", "X-CSRF-Token": csrf };
      const decodeBase64URL = (value) => {
        const padded = value.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
        return Uint8Array.from(window.atob(padded), (character) => character.charCodeAt(0)).buffer;
      };
      const encodeBase64URL = (value) => {
        const bytes = new Uint8Array(value);
        let binary = "";
        bytes.forEach((byte) => { binary += String.fromCharCode(byte); });
        return window.btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
      };
      try {
        const challengeResponse = await fetch(recoveryKeyForm.dataset.challenge, { method: "POST", credentials: "same-origin", headers });
        const challengeEnvelope = await challengeResponse.json();
        if (!challengeResponse.ok || !challengeEnvelope.data?.public_key) {
          throw new Error(challengeEnvelope.error?.message ?? recoveryKeyForm.dataset.failure ?? "");
        }
        const options = challengeEnvelope.data.public_key;
        options.challenge = decodeBase64URL(options.challenge);
        if (options.allowCredentials) options.allowCredentials = options.allowCredentials.map((entry) => ({ ...entry, id: decodeBase64URL(entry.id) }));
        const credential = await navigator.credentials.get({ publicKey: options });
        if (!credential) throw new Error(recoveryKeyForm.dataset.failure ?? "");
        const assertion = {
          id: credential.id,
          rawId: encodeBase64URL(credential.rawId),
          type: credential.type,
          authenticatorAttachment: credential.authenticatorAttachment,
          clientExtensionResults: credential.getClientExtensionResults(),
          response: {
            authenticatorData: encodeBase64URL(credential.response.authenticatorData),
            clientDataJSON: encodeBase64URL(credential.response.clientDataJSON),
            signature: encodeBase64URL(credential.response.signature),
            userHandle: credential.response.userHandle ? encodeBase64URL(credential.response.userHandle) : null,
          },
        };
        recoveryKeyForm.querySelector('[name="challenge_id"]').value = challengeEnvelope.data.challenge_id;
        recoveryKeyForm.querySelector('[name="credential"]').value = JSON.stringify(assertion);
        HTMLFormElement.prototype.submit.call(recoveryKeyForm);
      } catch (error) {
        status.textContent = error instanceof Error && error.message ? error.message : recoveryKeyForm.dataset.failure ?? "";
        button.disabled = false;
      }
    });
  }
})();
