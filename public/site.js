/**
 * Plumber Frontend Logic: Navigation, Form, Tabs, Motion, and Badge Generator
 */
(() => {
  const $ = (id) => document.getElementById(id);
  const store = {
    get(k) {
      try {
        return localStorage.getItem(k);
      } catch {
        return null;
      }
    },
    set(k, v) {
      try {
        localStorage.setItem(k, v);
      } catch {}
    },
  };

  // 1. Animation preferences
  const motionBtn = $("motionToggle");
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  const movies = [...document.querySelectorAll("[data-movie]")];
  const decorativeMedia = [...document.querySelectorAll("[data-motion-animated]")];
  // Media loops play on first visit. CSS still honors the operating system's
  // reduced-motion preference for floating windows and scrolling effects.
  // A visitor can pause every loop with the persistent motion control.
  let explicitMotion = store.get("plumber-motion");
  const activeMedia = new Set();
  const visible = (media) => media.getClientRects().length > 0;
  const heroMedia = decorativeMedia.filter((media) => media.closest(".desktop-decoration"));
  function updateDecorativeMedia(media) {
    const paused = explicitMotion === "off";
    const nextSource = paused ? media.dataset.motionPoster : media.dataset.motionAnimated;
    if (nextSource && media.getAttribute("src") !== nextSource)
      media.setAttribute("src", nextSource);
  }
  function activateMedia(media) {
    if (!visible(media)) return;
    activeMedia.add(media);
    // Only visible hero clips are prioritized; everything farther down is deferred.
    if (media.closest(".desktop-decoration")) {
      media.loading = "eager";
      media.fetchPriority = "high";
    }
    updateDecorativeMedia(media);
  }
  // GIPHY is an external media source: fall back to a local still if it is unavailable.
  decorativeMedia.forEach((media) => {
    media.addEventListener("error", () => {
      const source = media.getAttribute("src");
      const fallback = media.dataset.giphyFallback;
      if (explicitMotion !== "off" && source === media.dataset.motionAnimated &&
          source?.endsWith("/200w.webp")) {
        media.setAttribute("src", source.replace("/200w.webp", "/200w.gif"));
      } else if (fallback && source !== fallback) {
        media.setAttribute("src", fallback);
      }
    });
  });
  function refreshMovies() {
    const globallyPaused = document.documentElement.dataset.motion === "off";
    movies.forEach((movie) => {
      const media = movie.querySelector(".demo-animation");
      const control = movie.querySelector("[data-demo-toggle]");
      if (!media || !control) return;
      const paused = globallyPaused || movie.dataset.paused === "true";
      const nextSource = paused ? media.dataset.poster : media.dataset.animated;
      if (nextSource && media.getAttribute("src") !== nextSource)
        media.setAttribute("src", nextSource);
      control.textContent = paused ? "▶ play demo" : "❚❚ pause demo";
      control.setAttribute("aria-pressed", String(paused));
      control.disabled = globallyPaused;
    });
  }
  movies.forEach((movie) => {
    movie.querySelector("[data-demo-toggle]")?.addEventListener("click", () => {
      movie.dataset.paused = movie.dataset.paused === "true" ? "false" : "true";
      refreshMovies();
    });
  });
  function applyMotion() {
    const paused = explicitMotion === "off";
    document.documentElement.dataset.motion = paused ? "off" : "on";
    if (motionBtn) {
      motionBtn.textContent = paused ? "Play GIFs & motion" : "Pause motion";
      motionBtn.setAttribute("aria-pressed", String(paused));
    }
    activeMedia.forEach(updateDecorativeMedia);
    refreshMovies();
  }
  if (motionBtn)
    motionBtn.addEventListener("click", () => {
      explicitMotion = document.documentElement.dataset.motion === "off" ? "on" : "off";
      store.set("plumber-motion", explicitMotion);
      applyMotion();
    });
  applyMotion();
  // Start visible hero media without waiting for an intersection callback.
  heroMedia.forEach(activateMedia);
  if ("IntersectionObserver" in window) {
    const mediaObserver = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting || !visible(entry.target)) return;
        activateMedia(entry.target);
        mediaObserver.unobserve(entry.target);
      });
    }, { rootMargin: "180px 0px", threshold: 0.01 });
    decorativeMedia.filter((media) => !activeMedia.has(media)).forEach((media) => mediaObserver.observe(media));
  } else {
    decorativeMedia.filter((media) => !activeMedia.has(media)).forEach(activateMedia);
  }
  // Responsive orientation/viewport changes reveal previously hidden hero clips.
  window.addEventListener("resize", () => {
    heroMedia.filter((media) => !activeMedia.has(media)).forEach(activateMedia);
  }, { passive: true });

  // Scroll-triggered reveal, progressively enhanced (all content visible without JS).
  if ("IntersectionObserver" in window && !reducedMotion.matches) {
    document.documentElement.classList.add("scroll-reveal-active");
    const reveal = new IntersectionObserver(
      (entries, observer) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("revealed");
            observer.unobserve(entry.target);
          }
        });
      },
      { rootMargin: "0px 0px -5% 0px", threshold: 0.12 },
    );
    document
      .querySelectorAll(".reveal-on-scroll")
      .forEach((item) => reveal.observe(item));
  }

  // 1b. Mobile Navigation Drawer
  const mobileToggle = $("mobileNavToggle");
  const navLinks = $("navLinks");

  if (mobileToggle && navLinks) {
    const setNavState = (open) => {
      navLinks.classList.toggle("mobile-open", open);
      mobileToggle.setAttribute("aria-expanded", String(open));
    };

    mobileToggle.addEventListener("click", () => {
      const isOpen = navLinks.classList.contains("mobile-open");
      setNavState(!isOpen);
    });

    // Close when tapping any link or action inside
    navLinks.addEventListener("click", (e) => {
      if (
        e.target.closest(".nav-link") ||
        e.target.closest("#motionToggle")
      ) {
        setNavState(false);
      }
    });

    // Close on click outside
    document.addEventListener("click", (e) => {
      if (
        !e.target.closest(".site-nav") &&
        navLinks.classList.contains("mobile-open")
      ) {
        setNavState(false);
      }
    });

    // Close on Escape
    window.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && navLinks.classList.contains("mobile-open")) {
        setNavState(false);
      }
    });
  }

  // 2. Modals (About & Changelog)
  function setupModal(triggerId, modalId, closeIds) {
    const trigger = $(triggerId);
    const modal = $(modalId);
    if (!trigger || !modal) return;

    const openModal = () => {
      modal.classList.add("open");
      $(closeIds[0])?.focus();
    };
    const closeModal = () => {
      modal.classList.remove("open");
      trigger.focus();
    };

    trigger.addEventListener("click", (e) => {
      e.preventDefault();
      openModal();
    });
    closeIds.forEach((id) => {
      const btn = $(id);
      if (btn) btn.addEventListener("click", closeModal);
    });

    modal.addEventListener("click", (e) => {
      if (e.target === modal) closeModal();
    });
    modal.addEventListener("keydown", (e) => {
      if (!modal.classList.contains("open")) return;
      if (e.key === "Escape") {
        e.stopPropagation();
        closeModal();
      } else if (e.key === "Tab") {
        const focusable = [
          ...modal.querySelectorAll("button:not([disabled]), a[href]"),
        ];
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    });
  }

  setupModal("aboutTrigger", "aboutModal", [
    "closeAboutBtn",
    "confirmAboutBtn",
  ]);
  setupModal("changelogTrigger", "changelogModal", [
    "closeChangelogBtn",
    "confirmChangelogBtn",
  ]);

  // 3. Toast Notifications
  let toastTimer;
  function showToast(message) {
    const t = $("toast");
    if (!t) return;
    t.textContent = message;
    t.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.remove("show"), 2200);
  }

  // 4. Copy Buttons on All Code Snippets
  document.querySelectorAll(".code-block").forEach((block) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn-utility copy-btn";
    btn.textContent = "Copy";
    btn.setAttribute("aria-label", "Copy code snippet to clipboard");
    btn.addEventListener("click", async () => {
      const text = block.querySelector("pre")?.textContent || "";
      try {
        await navigator.clipboard.writeText(text);
        showToast("Copied to clipboard");
      } catch {
        showToast("Select text manually to copy");
      }
    });
    block.appendChild(btn);
  });

  // 5. Tab Navigation (WAI-ARIA accessible pattern)
  document.querySelectorAll("[data-tabs]").forEach((container) => {
    const tabs = [...container.querySelectorAll('[role="tab"]')];
    const selectTab = (tab) => {
      tabs.forEach((t) => {
        const isSelected = t === tab;
        t.setAttribute("aria-selected", String(isSelected));
        t.tabIndex = isSelected ? 0 : -1;
        const panelId = t.getAttribute("aria-controls");
        const panel = $(panelId);
        if (panel) panel.hidden = !isSelected;
      });
      tab.focus();
    };

    tabs.forEach((tab, index) => {
      tab.addEventListener("click", () => selectTab(tab));
      tab.addEventListener("keydown", (e) => {
        if (e.key === "ArrowRight") {
          e.preventDefault();
          selectTab(tabs[(index + 1) % tabs.length]);
        } else if (e.key === "ArrowLeft") {
          e.preventDefault();
          selectTab(tabs[(index - 1 + tabs.length) % tabs.length]);
        }
      });
    });
  });

  // 6. GitHub Repository Parser
  const OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
  const REPO_RE = /^[A-Za-z0-9._-]{1,100}$/;

  function parseRepo(text) {
    const clean = text
      .trim()
      .replace(/^(?:https?:\/\/)?(?:www\.)?github\.com\//i, "");
    let [owner = "", repo = ""] = clean.split(/[/#?]/);
    repo = repo.replace(/\.git$/i, "");
    if (
      OWNER_RE.test(owner) &&
      REPO_RE.test(repo) &&
      repo !== "." &&
      repo !== ".."
    ) {
      return `${owner}/${repo}`;
    }
    return null;
  }

  // 7. Dynamic Badge Snippet Generator
  function updateBadgeSnippet(slug) {
    const origin = location.origin;
    const preview = $("badgePreview");
    const code = $("badgeCode");
    const label = $("badgeRepoLabel");

    if (preview) {
      if (preview.getAttribute("src") !== `/badge/${slug}`) preview.src = `/badge/${slug}`;
      preview.alt = `Plumber grade for ${slug}`;
    }
    if (label) label.textContent = slug;
    if (code) {
      code.textContent = `[![Plumber grade](${origin}/badge/${slug})](${origin}/r/${slug})`;
    }
  }

  const lastScanned =
    parseRepo(store.get("plumber-last-repo") || "") || "pallets/flask";
  updateBadgeSnippet(lastScanned);

  // 8. Scan Form Handler
  const form = $("scanForm");
  const input = $("repoInput");
  const statusArea = $("statusArea");
  const scanBtn = $("scanBtn");
  let isScanning = false;
  let activeInterval = null;
  let activeAbortController = null;

  function resetScanState() {
    isScanning = false;
    if (activeInterval) {
      clearInterval(activeInterval);
      activeInterval = null;
    }
    if (activeAbortController) {
      activeAbortController = null;
    }
    if (scanBtn) scanBtn.disabled = false;
    if (statusArea) statusArea.innerHTML = "";
  }

  // Handle browser Back / Forward cache (bfcache) navigation
  window.addEventListener("pageshow", () => {
    resetScanState();
  });

  async function triggerScan(slug) {
    if (isScanning) return;
    isScanning = true;
    if (scanBtn) scanBtn.disabled = true;

    const started = Date.now();
    statusArea.innerHTML = `
      <div class="status-pill retro-status-pill">
        <img src="${document.documentElement.dataset.motion === "off" ? "/gifs/vibegif/consolelog-spam-poster.webp" : "/gifs/vibegif/consolelog-spam.gif"}" class="ticker-gif" alt="Inspecting code" width="24" height="24">
        <span class="spinner retro-spinner" aria-hidden="true"></span>
        <span id="scanTimerLabel">Connecting to GitHub CDN... 0s</span>
      </div>
    `;

    const timerLabel = $("scanTimerLabel");
    if (activeInterval) clearInterval(activeInterval);
    activeInterval = setInterval(() => {
      const secs = Math.round((Date.now() - started) / 1000);
      const stage =
        secs < 3
          ? "Streaming repository tarball..."
          : secs < 6
            ? "Sandboxed extraction..."
            : "Inspecting code leaks & slop...";
      if (timerLabel) {
        timerLabel.textContent = `${stage} (${slug}) ${secs}s`;
      }
    }, 1000);

    const controller = new AbortController();
    activeAbortController = controller;
    const abortTimeout = setTimeout(() => controller.abort(), 65000);

    try {
      const response = await fetch(`/r/${slug}`, { signal: controller.signal });
      if (!response.ok) {
        let errData = {};
        try {
          errData = JSON.parse(response.headers.get("X-Plumber-Error") || "{}");
        } catch {}
        throw new Error(
          errData.message || `Scan failed with HTTP ${response.status}`,
        );
      }

      store.set("plumber-last-repo", slug);

      clearTimeout(abortTimeout);
      // Clean up scanning timers and state before navigating so bfcache retains an active form
      clearInterval(activeInterval);
      activeInterval = null;
      isScanning = false;
      if (scanBtn) scanBtn.disabled = false;

      // Route to the cached report
      location.href = `/r/${slug}`;
    } catch (err) {
      clearInterval(activeInterval);
      activeInterval = null;
      clearTimeout(abortTimeout);
      isScanning = false;
      if (scanBtn) scanBtn.disabled = false;

      const msg =
        err.name === "AbortError" ? "Scan timed out (over 65s)." : err.message;
      statusArea.innerHTML = `
        <div class="error-pill retro-error-pill">
          <b>Unable to complete scan:</b> <span id="scanErrorMessage"></span><br>
          <span style="font-size:11px;opacity:0.85">Very large repositories can be scanned locally with the Plumber CLI.</span>
        </div>
      `;
      $("scanErrorMessage").textContent = msg;
    }
  }

  if (form) {
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      const slug = parseRepo(input.value);
      if (!slug) {
        statusArea.innerHTML = `
          <div class="error-pill retro-error-pill">
            <b>Invalid repository format:</b> Please enter 'owner/repo' or paste a GitHub URL.
          </div>
        `;
        input.focus();
        return;
      }
      triggerScan(slug);
    });
  }

  // 9. Sample Repository Chips Click Handler (populates repository input)
  document.querySelectorAll("[data-sample]").forEach((pill) => {
    pill.addEventListener("click", () => {
      if (isScanning) return;
      resetScanState();
      const slug = pill.dataset.sample;
      if (input) {
        input.value = slug;
        input.focus();
      }
    });
  });
})();
