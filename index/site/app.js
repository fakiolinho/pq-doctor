(function () {
  var root = document.documentElement;
  var THEME_KEY = "pq-index-theme";
  var SIDEBAR_SCROLL_KEY = "pq-index-sidebar-scroll";
  var media = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;

  function readSidebarScroll() {
    try {
      var raw = window.sessionStorage.getItem(SIDEBAR_SCROLL_KEY);
      if (raw === null) return null;
      var value = parseInt(raw, 10);
      return isNaN(value) ? null : value;
    } catch (e) {
      return null;
    }
  }

  function writeSidebarScroll(value) {
    try {
      window.sessionStorage.setItem(SIDEBAR_SCROLL_KEY, String(Math.max(0, Math.round(value || 0))));
    } catch (e) {}
  }

  function restoreSidebarScroll() {
    var sidebar = document.getElementById("sidebar");
    if (!sidebar) return;
    var saved = readSidebarScroll();
    if (saved === null) return;
    if (Math.abs(sidebar.scrollTop - saved) > 1) sidebar.scrollTop = saved;
  }

  function initSidebarScrollPersistence() {
    var sidebar = document.getElementById("sidebar");
    if (!sidebar) return;
    restoreSidebarScroll();
    var scheduled = false;
    function save() {
      writeSidebarScroll(sidebar.scrollTop);
    }
    sidebar.addEventListener("scroll", function () {
      if (scheduled) return;
      scheduled = true;
      window.requestAnimationFrame(function () {
        scheduled = false;
        save();
      });
    }, { passive: true });
    sidebar.addEventListener("click", function (event) {
      var target = event.target;
      if (target && target.closest && target.closest("a.nav-item")) save();
    });
    window.addEventListener("pagehide", save);
    window.addEventListener("beforeunload", save);
    window.requestAnimationFrame(restoreSidebarScroll);
  }

  function storedChoice() {
    try {
      var value = localStorage.getItem(THEME_KEY);
      if (value === "light" || value === "dark" || value === "system") return value;
    } catch (e) {}
    return "system";
  }

  function resolveTheme(choice) {
    if (choice === "system") return media && media.matches ? "dark" : "light";
    return choice;
  }

  function applyTheme(choice) {
    root.setAttribute("data-theme", resolveTheme(choice));
    root.setAttribute("data-theme-choice", choice);
    Array.prototype.forEach.call(document.querySelectorAll(".theme-option[data-theme-choice]"), function (button) {
      button.setAttribute("aria-pressed", button.getAttribute("data-theme-choice") === choice ? "true" : "false");
    });
  }

  applyTheme(storedChoice());
  initSidebarScrollPersistence();
  if (media) {
    var onSystemChange = function () {
      if (storedChoice() === "system") applyTheme("system");
    };
    if (media.addEventListener) media.addEventListener("change", onSystemChange);
    else if (media.addListener) media.addListener(onSystemChange);
  }

  function copyText(button) {
    var target = button.getAttribute("data-copy-target");
    var el = target ? document.getElementById(target) : null;
    if (!el) {
      var container = button.closest(".code-block, .terminal, .raw-json, details");
      if (container) el = container.querySelector("pre code") || container.querySelector("pre");
    }
    if (!el) return;
    var text = el.textContent || "";
    function done() {
      button.textContent = "Copied";
      button.classList.add("copied");
      window.setTimeout(function () {
        button.textContent = "Copy";
        button.classList.remove("copied");
      }, 1600);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(function () {});
    } else {
      var area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      try {
        document.execCommand("copy");
        done();
      } catch (e) {}
      document.body.removeChild(area);
    }
  }

  function escapeCodeHtml(text) {
    return String(text)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  function highlightJson(text) {
    var out = "";
    var last = 0;
    var re = /"(?:\\.|[^"\\])*"(?=\s*:)|"(?:\\.|[^"\\])*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|\b(?:true|false|null)\b/g;
    var match;
    while ((match = re.exec(text)) !== null) {
      out += escapeCodeHtml(text.slice(last, match.index));
      var token = match[0];
      var cls;
      if (token.charAt(0) === '"') {
        cls = /^\s*:/.test(text.slice(re.lastIndex)) ? "nt" : "s2";
      } else if (token === "true" || token === "false" || token === "null") {
        cls = "kc";
      } else {
        cls = "mi";
      }
      out += '<span class="' + cls + '">' + escapeCodeHtml(token) + "</span>";
      last = re.lastIndex;
    }
    out += escapeCodeHtml(text.slice(last));
    return out;
  }

  function writeClipboard(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      try {
        var area = document.createElement("textarea");
        area.value = text;
        area.setAttribute("readonly", "");
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        var ok = document.execCommand("copy");
        document.body.removeChild(area);
        if (ok) resolve();
        else reject(new Error("copy failed"));
      } catch (e) {
        reject(e);
      }
    });
  }

  function ensureCodeCopyButtons() {
    Array.prototype.forEach.call(document.querySelectorAll("pre"), function (pre) {
      var codeBlock = pre.closest(".code-block");
      if (codeBlock && codeBlock.querySelector(".copy-btn")) return;
      var terminal = pre.closest(".terminal");
      if (terminal && terminal.querySelector(".copy-btn")) return;
      // The citation dialog has one shared Copy button; do not wrap its code panel in a second card.
      if (pre.closest(".cite-panel")) return;
      var block = document.createElement("div");
      block.className = "code-block code-auto";
      var wrapperTarget = pre;
      if (pre.parentElement && pre.parentElement.classList.contains("highlight")) {
        wrapperTarget = pre.parentElement;
      }
      var parent = wrapperTarget.parentNode;
      if (!parent) return;
      parent.insertBefore(block, wrapperTarget);
      block.appendChild(wrapperTarget);
      var button = document.createElement("button");
      button.type = "button";
      button.className = "copy-btn";
      button.textContent = "Copy";
      button.setAttribute("aria-label", "Copy code");
      block.appendChild(button);
    });
  }

  function prepareResponsiveTables() {
    Array.prototype.forEach.call(document.querySelectorAll(".table-wrap table"), function (table) {
      if (table.getAttribute("data-stack-ready") === "1") return;
      var headerRow = table.querySelector("thead tr");
      if (!headerRow) return;
      var headers = Array.prototype.map.call(headerRow.children, function (cell) {
        return (cell.textContent || "").trim();
      });
      if (!headers.length) return;
      Array.prototype.forEach.call(table.querySelectorAll("tbody tr"), function (row) {
        var column = 0;
        Array.prototype.forEach.call(row.children, function (cell) {
          var span = parseInt(cell.getAttribute("colspan") || "1", 10);
          if (isNaN(span) || span < 1) span = 1;
          var labels = headers.slice(column, column + span).filter(Boolean);
          if (labels.length) cell.setAttribute("data-label", labels.join(" / "));
          else cell.setAttribute("data-label", "");
          column += span;
        });
      });
      table.classList.add("stack-mobile");
      table.setAttribute("data-stack-ready", "1");
    });
  }

  document.addEventListener("click", function (event) {
    var target = event.target;
    if (!target || !target.closest) return;
    var button = target.closest(".copy-btn");
    if (button) copyText(button);
  });

  document.addEventListener("DOMContentLoaded", function () {
    applyTheme(storedChoice());
    restoreSidebarScroll();

    Array.prototype.forEach.call(document.querySelectorAll(".theme-option[data-theme-choice]"), function (button) {
      button.addEventListener("click", function () {
        var choice = button.getAttribute("data-theme-choice") || "system";
        applyTheme(choice);
        try {
          localStorage.setItem(THEME_KEY, choice);
        } catch (e) {}
      });
    });

    ensureCodeCopyButtons();
    prepareResponsiveTables();

    var citeDialog = document.getElementById("cite-dialog");
    var citeDataEl = document.getElementById("cite-data");
    var citeData = null;
    if (citeDialog && citeDataEl) {
      try {
        citeData = JSON.parse(citeDataEl.textContent || "{}");
      } catch (e) {
        citeData = null;
      }
    }
    if (citeDialog && citeData) {
      var citeTrigger = null;
      var citeRowId = null;
      var citeScope = "version";
      var citeTab = "plain";
      var citeTextEl = document.getElementById("cite-dialog-text");
      var citeCopyBtn = document.getElementById("cite-copy");
      var citeCopyStatus = document.getElementById("cite-copy-status");
      var citePanel = document.getElementById("cite-panel");
      var citeRowOption = document.getElementById("cite-scope-row-option");
      var citeRowInput = document.getElementById("cite-scope-row");
      var citeCloseBtn = document.getElementById("cite-dialog-close");
      var citeCopyTimer = null;

      function citeScopeItem(scope) {
        if (scope === "row") {
          return citeRowId && citeData.rows ? citeData.rows[citeRowId] : null;
        }
        return citeData.scopes ? citeData.scopes[scope] : null;
      }

      function updateCiteText() {
        if (!citeTextEl) return;
        var item = citeScopeItem(citeScope);
        var html = item ? item[citeTab + "Html"] : "";
        if (html) {
          citeTextEl.innerHTML = String(html);
        } else {
          citeTextEl.textContent = item ? String(item[citeTab] || "") : "";
        }
      }

      function setCiteScope(scope) {
        citeScope = scope;
        var radios = citeDialog.querySelectorAll('input[name="cite-scope"]');
        Array.prototype.forEach.call(radios, function (radio) {
          radio.checked = radio.value === scope;
        });
        updateCiteText();
      }

      function setCiteTab(tab) {
        citeTab = tab;
        var tabs = citeDialog.querySelectorAll("[data-cite-tab]");
        Array.prototype.forEach.call(tabs, function (button) {
          var selected = button.getAttribute("data-cite-tab") === tab;
          button.setAttribute("aria-selected", selected ? "true" : "false");
          button.setAttribute("tabindex", selected ? "0" : "-1");
        });
        if (citePanel) {
          citePanel.setAttribute("aria-labelledby", "cite-tab-" + tab);
        }
        updateCiteText();
      }

      function resetCiteCopy() {
        if (citeCopyTimer) window.clearTimeout(citeCopyTimer);
        citeCopyTimer = null;
        if (citeCopyBtn) citeCopyBtn.textContent = "Copy";
        if (citeCopyStatus) citeCopyStatus.textContent = "";
      }

      function restoreCiteFocus() {
        if (citeTrigger && typeof citeTrigger.focus === "function") citeTrigger.focus();
        citeTrigger = null;
      }

      function closeCiteDialog() {
        if (typeof citeDialog.close === "function") {
          citeDialog.close();
        } else {
          citeDialog.removeAttribute("open");
          restoreCiteFocus();
        }
      }

      function openCiteDialog(trigger) {
        citeTrigger = trigger;
        var rowId = trigger.getAttribute("data-cite-row");
        if (rowId && citeData.rows && citeData.rows[rowId]) {
          citeRowId = rowId;
          if (citeRowOption) citeRowOption.hidden = false;
          if (citeRowInput) {
            citeRowInput.disabled = false;
            citeRowInput.checked = true;
          }
          setCiteScope("row");
        } else {
          citeRowId = null;
          if (citeRowOption) citeRowOption.hidden = true;
          if (citeRowInput) {
            citeRowInput.disabled = true;
            citeRowInput.checked = false;
          }
          var scope = trigger.getAttribute("data-cite-default-scope") || citeData.defaultScope || "version";
          if (!citeData.scopes || !citeData.scopes[scope]) scope = "version";
          setCiteScope(scope);
        }
        setCiteTab("plain");
        resetCiteCopy();
        if (typeof citeDialog.showModal === "function") {
          if (!citeDialog.open) citeDialog.showModal();
        } else {
          citeDialog.setAttribute("open", "");
        }
        var focusTarget = citeDialog.querySelector('input[name="cite-scope"]:checked') || citeCloseBtn;
        if (focusTarget) window.setTimeout(function () { focusTarget.focus(); }, 0);
      }

      citeDialog.addEventListener("close", restoreCiteFocus);
      citeDialog.addEventListener("cancel", function (event) {
        event.preventDefault();
        closeCiteDialog();
      });
      if (citeCloseBtn) citeCloseBtn.addEventListener("click", closeCiteDialog);
      citeDialog.addEventListener("click", function (event) {
        if (event.target === citeDialog) closeCiteDialog();
      });
      Array.prototype.forEach.call(citeDialog.querySelectorAll('input[name="cite-scope"]'), function (radio) {
        radio.addEventListener("change", function () {
          if (radio.checked) setCiteScope(radio.value);
        });
      });
      Array.prototype.forEach.call(citeDialog.querySelectorAll("[data-cite-tab]"), function (button) {
        button.addEventListener("click", function () {
          setCiteTab(button.getAttribute("data-cite-tab") || "plain");
        });
        button.addEventListener("keydown", function (event) {
          if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
          event.preventDefault();
          setCiteTab(button.getAttribute("data-cite-tab") === "plain" ? "bibtex" : "plain");
          var next = citeDialog.querySelector('[data-cite-tab="' + citeTab + '"]');
          if (next) next.focus();
        });
      });
      if (citeCopyBtn) {
        citeCopyBtn.addEventListener("click", function () {
          var item = citeScopeItem(citeScope);
          var text = item ? String(item[citeTab] || "") : "";
          if (!text) return;
          writeClipboard(text).then(function () {
            citeCopyBtn.textContent = "Copied";
            if (citeCopyStatus) citeCopyStatus.textContent = "Copied citation to clipboard";
            if (citeCopyTimer) window.clearTimeout(citeCopyTimer);
            citeCopyTimer = window.setTimeout(resetCiteCopy, 2000);
          }).catch(function () {});
        });
      }
      document.addEventListener("click", function (event) {
        var trigger = event.target && event.target.closest ? event.target.closest("[data-cite-open]") : null;
        if (!trigger) return;
        event.preventDefault();
        openCiteDialog(trigger);
      });
      Array.prototype.forEach.call(document.querySelectorAll("[data-copy-row-link]"), function (button) {
        button.addEventListener("click", function () {
          var rowId = button.getAttribute("data-row-id") || "";
          if (!rowId) return;
          var url = window.location.origin + window.location.pathname + "#" + rowId;
          var originalTooltip = button.getAttribute("data-tooltip") || "Copy link to this row";
          var originalTitle = button.getAttribute("title") || originalTooltip;
          writeClipboard(url).then(function () {
            button.setAttribute("data-tooltip", "Link copied");
            button.setAttribute("title", "Link copied");
            window.setTimeout(function () {
              button.setAttribute("data-tooltip", originalTooltip);
              button.setAttribute("title", originalTitle);
            }, 2000);
          }).catch(function () {});
        });
      });
    }

    Array.prototype.forEach.call(document.querySelectorAll("details.raw-json"), function (details) {
      details.addEventListener("toggle", function () {
        if (!details.open) return;
        var body = details.querySelector(".raw-json-body");
        if (!body || body.getAttribute("data-loaded")) return;
        var url = body.getAttribute("data-raw-url");
        if (!url) return;
        body.setAttribute("data-loaded", "1");
        body.innerHTML = '<p class="small muted">Loading raw report…</p>';
        fetch(url)
          .then(function (response) {
            if (!response.ok) throw new Error("HTTP " + response.status);
            return response.text();
          })
          .then(function (text) {
            body.innerHTML = "";
            var pre = document.createElement("pre");
            var code = document.createElement("code");
            code.className = "language-json";
            code.innerHTML = highlightJson(text);
            pre.appendChild(code);
            body.appendChild(pre);
            ensureCodeCopyButtons();
          })
          .catch(function () {
            body.innerHTML = '<p class="small muted">Could not load the raw report. <a href="' + url + '" target="_blank" rel="noopener">Open it directly</a>.</p>';
          });
      });
    });

    var menuBtn = document.getElementById("menu-btn");
    var closeBtn = document.getElementById("sidebar-close");
    var backdrop = document.getElementById("sidebar-backdrop");
    function setNav(open) {
      document.body.classList.toggle("nav-open", open);
      if (menuBtn) menuBtn.setAttribute("aria-expanded", open ? "true" : "false");
    }
    if (menuBtn) menuBtn.addEventListener("click", function () { setNav(true); });
    if (closeBtn) closeBtn.addEventListener("click", function () { setNav(false); });
    if (backdrop) backdrop.addEventListener("click", function () { setNav(false); });
    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape") setNav(false);
    });

    var searchData = [];
    var search = document.getElementById("product-search");
    if (search) {
      var items = Array.prototype.slice.call(document.querySelectorAll("[data-search-item]"));
      var sections = Array.prototype.slice.call(document.querySelectorAll("[data-category-section]"));
      var searchBox = document.getElementById("product-search-box");
      var suggestionsBox = document.getElementById("product-search-suggestions");
      var searchIndexEl = document.getElementById("search-index");
      try {
        searchData = JSON.parse(searchIndexEl ? searchIndexEl.textContent : "[]");
      } catch (e) {
        searchData = [];
      }
      var activeSuggestion = -1;
      var currentSuggestions = [];

      function suggestionPillClass(headline) {
        return {
          "PQ ready by default": "status-ready",
          "PQ ready after configuration": "status-config",
          "Not PQ ready": "status-not-ready",
          "Could not test": "status-unknown",
          "Untested": "status-untested",
        }[headline] || "status-untested";
      }

      function searchTerms(query) {
        return query.trim().toLowerCase().split(/\s+/).filter(Boolean);
      }

      function matchesTerms(haystack, terms) {
        return terms.every(function (term) { return haystack.indexOf(term) !== -1; });
      }

      function findSuggestions(query) {
        var terms = searchTerms(query);
        if (!terms.length) {
          return searchData.filter(function (item) { return item.latest; }).slice(0, 10);
        }
        var matched = searchData.filter(function (item) {
          return matchesTerms(String(item.search || ""), terms);
        });
        function score(item) {
          var name = String(item.name || "").toLowerCase();
          var id = String(item.product || "").toLowerCase();
          var first = terms[0];
          var s = 50;
          if (name === first || id === first) s = 0;
          else if (name.indexOf(first) === 0 || id.indexOf(first) === 0) s = 1;
          else if (name.indexOf(first) !== -1 || id.indexOf(first) !== -1) s = 2;
          else if (String(item.version).toLowerCase().indexOf(first) === 0) s = 3;
          if (item.latest) s -= 0.1;
          return s;
        }
        return matched.sort(function (a, b) { return score(a) - score(b); }).slice(0, 12);
      }

      function setActiveSuggestion(index) {
        activeSuggestion = index;
        if (!suggestionsBox) return;
        Array.prototype.forEach.call(suggestionsBox.querySelectorAll(".search-suggestion"), function (option, optionIndex) {
          var selected = optionIndex === activeSuggestion;
          option.classList.toggle("is-active", selected);
          option.setAttribute("aria-selected", selected ? "true" : "false");
          if (selected && option.scrollIntoView) option.scrollIntoView({ block: "nearest" });
        });
      }

      function hideSuggestions() {
        if (!suggestionsBox) return;
        suggestionsBox.hidden = true;
        suggestionsBox.innerHTML = "";
        activeSuggestion = -1;
        currentSuggestions = [];
        search.setAttribute("aria-expanded", "false");
      }

      function showSuggestions() {
        if (!suggestionsBox) return;
        var query = search.value.trim();
        var matches = findSuggestions(query);
        currentSuggestions = matches;
        activeSuggestion = -1;
        suggestionsBox.innerHTML = "";
        if (!matches.length) {
          if (!query) {
            hideSuggestions();
            return;
          }
          var empty = document.createElement("div");
          empty.className = "search-suggestion-empty";
          empty.textContent = "No matching products or versions";
          suggestionsBox.appendChild(empty);
          suggestionsBox.hidden = false;
          search.setAttribute("aria-expanded", "true");
          return;
        }
        matches.forEach(function (item, index) {
          var option = document.createElement("a");
          option.className = "search-suggestion";
          option.href = item.url;
          option.setAttribute("role", "option");
          option.setAttribute("aria-selected", "false");
          var main = document.createElement("span");
          main.className = "suggestion-main";
          var title = document.createElement("strong");
          title.textContent = item.name + " " + item.version;
          var meta = document.createElement("span");
          meta.className = "suggestion-meta";
          meta.textContent = item.meta;
          main.appendChild(title);
          main.appendChild(meta);
          var pill = document.createElement("span");
          pill.className = "status " + suggestionPillClass(item.headline);
          pill.textContent = item.headline;
          option.appendChild(main);
          option.appendChild(pill);
          option.addEventListener("mousemove", function () { setActiveSuggestion(index); });
          suggestionsBox.appendChild(option);
        });
        suggestionsBox.hidden = false;
        search.setAttribute("aria-expanded", "true");
      }

      function filter() {
        var query = search.value.trim();
        var terms = searchTerms(query);
        var matchedProducts = {};
        if (terms.length) {
          searchData.forEach(function (item) {
            if (matchesTerms(String(item.search || ""), terms)) matchedProducts[item.product] = true;
          });
        }
        var visible = 0;
        items.forEach(function (item) {
          var text = (item.textContent || "").toLowerCase();
          var productId = item.getAttribute("data-product");
          var match = !terms.length || matchesTerms(text, terms) || matchedProducts[productId] === true;
          item.hidden = !match;
          if (match) visible += 1;
        });
        sections.forEach(function (section) {
          var any = Array.prototype.some.call(section.querySelectorAll("[data-search-item]"), function (item) { return !item.hidden; });
          section.hidden = !any;
        });
        var empty = document.getElementById("search-empty");
        if (empty) empty.hidden = visible !== 0;
      }

      search.addEventListener("input", function () {
        filter();
        showSuggestions();
      });
      search.addEventListener("focus", showSuggestions);
      search.addEventListener("keydown", function (event) {
        if (event.key === "ArrowDown") {
          event.preventDefault();
          if (!suggestionsBox || suggestionsBox.hidden) showSuggestions();
          if (currentSuggestions.length) {
            setActiveSuggestion((activeSuggestion + 1) % currentSuggestions.length);
          }
          return;
        }
        if (event.key === "ArrowUp") {
          event.preventDefault();
          if (currentSuggestions.length) {
            setActiveSuggestion(activeSuggestion <= 0 ? currentSuggestions.length - 1 : activeSuggestion - 1);
          }
          return;
        }
        if (event.key === "Enter") {
          if (currentSuggestions.length) {
            event.preventDefault();
            var chosen = currentSuggestions[activeSuggestion >= 0 ? activeSuggestion : 0];
            if (chosen && chosen.url) window.location.href = chosen.url;
          }
          return;
        }
        if (event.key === "Escape") {
          hideSuggestions();
        }
      });
      if (suggestionsBox) {
        suggestionsBox.addEventListener("mousedown", function (event) { event.preventDefault(); });
      }
      document.addEventListener("click", function (event) {
        if (searchBox && !searchBox.contains(event.target)) hideSuggestions();
      });
      document.addEventListener("keydown", function (event) {
        if (event.key === "/" && document.activeElement !== search && !/input|textarea|select/i.test((document.activeElement && document.activeElement.tagName) || "")) {
          event.preventDefault();
          search.focus();
        }
      });
      try {
        var initialQuery = new URLSearchParams(window.location.search).get("q");
        if (initialQuery) {
          search.value = initialQuery;
        }
      } catch (e) {}
      filter();
    }

    var productId = document.body ? document.body.getAttribute("data-product") : "";
    if (productId) {
      try {
        var viewKey = "pq-index-view-" + productId;
        if (!sessionStorage.getItem(viewKey)) {
          sessionStorage.setItem(viewKey, "1");
          fetch("/api/view", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ product: productId }),
            keepalive: true
          }).catch(function () {});
        }
      } catch (e) {}
    }

    var tocLinks = Array.prototype.slice.call(document.querySelectorAll(".toc a"));
    if (tocLinks.length && "IntersectionObserver" in window) {
      var headings = tocLinks.map(function (a) { return document.getElementById(a.getAttribute("href").slice(1)); }).filter(Boolean);
      var observer = new IntersectionObserver(function (entries) {
        entries.forEach(function (entry) {
          if (!entry.isIntersecting) return;
          tocLinks.forEach(function (a) { a.classList.toggle("active", a.getAttribute("href") === "#" + entry.target.id); });
        });
      }, { rootMargin: "-15% 0px -75% 0px" });
      headings.forEach(function (h) { observer.observe(h); });
    }
  });

  function handleCitationHash() {
    var id = decodeURIComponent((window.location.hash || "").slice(1));
    if (!id) return;
    var el = document.getElementById(id);
    if (el && el.tagName === "DETAILS" && el.classList.contains("evidence-card")) {
      el.open = true;
      return;
    }
    var row = el && el.matches && el.matches("tr.case-row") ? el : (el && el.closest ? el.closest("tr.case-row") : null);
    if (!row) {
      var rows = document.querySelectorAll("tr.case-row[data-case-row]");
      for (var i = 0; i < rows.length; i += 1) {
        if (rows[i].getAttribute("data-case-row") === id) {
          row = rows[i];
          break;
        }
      }
    }
    if (!row) return;
    var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (row.scrollIntoView) {
      row.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "center" });
    }
    row.classList.add("is-hash-highlight");
    window.clearTimeout(row._pqHashTimer);
    row._pqHashTimer = window.setTimeout(function () {
      row.classList.remove("is-hash-highlight");
    }, 2000);
  }
  window.addEventListener("hashchange", handleCitationHash);
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () { window.setTimeout(handleCitationHash, 0); });
  } else {
    window.setTimeout(handleCitationHash, 0);
  }
})();

/* ---------------------------------------------------------------------------
   Motion and microinteractions (progressive enhancement)
   All effects respect prefers-reduced-motion and never hide content without
   JavaScript. The reveal observer only adds classes; static HTML remains
   readable and printable.
   --------------------------------------------------------------------------- */
(function () {
  "use strict";

  var root = document.documentElement;
  var reducedMotion = !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  var supportsObserver = "IntersectionObserver" in window;

  function ready(fn) {
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", fn);
    else fn();
  }

  function initScrollProgress() {
    if (reducedMotion || !document.body) return;
    var bar = document.createElement("div");
    bar.className = "scroll-progress";
    bar.setAttribute("aria-hidden", "true");
    document.body.appendChild(bar);
    var ticking = false;
    function update() {
      ticking = false;
      var doc = document.documentElement;
      var max = Math.max(1, (doc.scrollHeight || 0) - window.innerHeight);
      var value = Math.min(1, Math.max(0, (window.scrollY || doc.scrollTop || 0) / max));
      bar.style.setProperty("--scroll-progress", value.toFixed(4));
    }
    function schedule() {
      if (ticking) return;
      ticking = true;
      window.requestAnimationFrame(update);
    }
    window.addEventListener("scroll", schedule, { passive: true });
    window.addEventListener("resize", schedule, { passive: true });
    update();
  }

  function initRevealAnimations() {
    if (reducedMotion || !supportsObserver) return;
    var selectors = [
      ".content h1",
      ".content .lede",
      ".content .meta-row",
      ".content .answer-card",
      ".content .card",
      ".content .stat-card",
      ".content .product-row",
      ".content .report-card",
      ".content .recent-col",
      ".content .remediation-card",
      ".content .callout",
      ".content .usage-share",
      ".content .search-box.search-hero-box",
      ".content .button-row",
      ".content .check-grid",
      ".content .watch-card",
      ".content .request-item",
      ".content .glance-section",
      ".content .table-wrap",
      ".content .page-title-row",
      ".content .cite-this",
      ".content .timeline",
      ".content .version-grid",
      ".content .fact-grid",
      ".content .cnsa-strip",
      ".content .site-footer"
    ];
    var seen = [];
    selectors.forEach(function (selector) {
      Array.prototype.forEach.call(document.querySelectorAll(selector), function (node) {
        if (node.closest(".cite-dialog, .sidebar, .topbar, details:not([open])")) return;
        if (node.getAttribute("data-reveal-ready") === "1") return;
        if (seen.indexOf(node) !== -1) return;
        seen.push(node);
        node.setAttribute("data-reveal-ready", "1");
      });
    });
    if (!seen.length) return;
    root.classList.add("motion-enabled");
    seen.forEach(function (node, index) {
      node.classList.add("reveal");
      node.style.setProperty("--reveal-index", String(index % 8));
      if (node.classList.contains("usage-share")) {
        Array.prototype.forEach.call(node.querySelectorAll(".usage-seg"), function (seg, segIndex) {
          seg.style.setProperty("--usage-index", String(segIndex));
        });
      }
    });
    var observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (!entry.isIntersecting) return;
        entry.target.classList.add("is-visible");
        observer.unobserve(entry.target);
      });
    }, { rootMargin: "0px 0px -8% 0px", threshold: 0.06 });
    seen.forEach(function (node) { observer.observe(node); });
    // Reveal anything already on screen even if the observer callback is delayed.
    window.setTimeout(function () {
      seen.forEach(function (node) {
        if (node.getBoundingClientRect().top < window.innerHeight * 0.95) node.classList.add("is-visible");
      });
    }, 80);
  }

  function initCountUps() {
    if (reducedMotion || !supportsObserver) return;
    var nodes = Array.prototype.slice.call(document.querySelectorAll(".stat-value")).filter(function (node) {
      return /^\d+$/.test((node.textContent || "").trim());
    });
    if (!nodes.length) return;
    nodes.forEach(function (node) {
      var target = parseInt((node.textContent || "0").trim(), 10);
      node.setAttribute("data-count-target", String(target));
      var observer = new IntersectionObserver(function (entries) {
        entries.forEach(function (entry) {
          if (!entry.isIntersecting) return;
          observer.disconnect();
          var started = null;
          var duration = 820;
          function frame(ts) {
            if (started === null) started = ts;
            var progress = Math.min(1, (ts - started) / duration);
            var eased = 1 - Math.pow(1 - progress, 3);
            node.textContent = String(Math.round(target * eased));
            if (progress < 1) window.requestAnimationFrame(frame);
            else node.textContent = String(target);
          }
          window.requestAnimationFrame(frame);
        });
      }, { threshold: 0.35 });
      observer.observe(node);
    });
  }

  function initRipples() {
    if (reducedMotion) return;
    var selector = ".button, .copy-btn, .cite-h1-button, .icon-action, .theme-option, .cite-tab, .search-suggestion, .nav-item";
    document.addEventListener("pointerdown", function (event) {
      if (event.button !== undefined && event.button !== 0) return;
      var target = event.target && event.target.closest ? event.target.closest(selector) : null;
      if (!target) return;
      var rect = target.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      var size = Math.max(rect.width, rect.height) * 1.15;
      var ink = document.createElement("span");
      ink.className = "ripple-ink";
      ink.setAttribute("aria-hidden", "true");
      ink.style.width = size + "px";
      ink.style.height = size + "px";
      ink.style.left = (event.clientX - rect.left - size / 2) + "px";
      ink.style.top = (event.clientY - rect.top - size / 2) + "px";
      var computed = window.getComputedStyle ? window.getComputedStyle(target) : null;
      if (computed && computed.position === "static") target.style.position = "relative";
      if (computed && computed.overflow === "visible") target.style.overflow = "hidden";
      target.appendChild(ink);
      window.setTimeout(function () {
        if (ink.parentNode) ink.parentNode.removeChild(ink);
      }, 620);
    }, { passive: true });
  }

  function initThemeCrossFade() {
    if (reducedMotion) return;
    function flash() {
      root.classList.add("theme-switching");
      window.clearTimeout(root._pqThemeTimer);
      root._pqThemeTimer = window.setTimeout(function () {
        root.classList.remove("theme-switching");
      }, 320);
    }
    document.addEventListener("click", function (event) {
      var target = event.target && event.target.closest ? event.target.closest(".theme-option[data-theme-choice]") : null;
      if (target) flash();
    }, true);
  }

  function initDetailsReveal() {
    if (reducedMotion) return;
    document.addEventListener("toggle", function (event) {
      var details = event.target;
      if (!details || details.tagName !== "DETAILS" || !details.open) return;
      var body = details.querySelector(".evidence-body, .raw-json-body, .notice-plain > div, .endpoint-history-body");
      if (body) body.style.animation = "none";
      window.requestAnimationFrame(function () {
        if (body) body.style.animation = "";
      });
    }, true);
  }

  ready(function () {
    initScrollProgress();
    initRevealAnimations();
    initCountUps();
    initRipples();
    initThemeCrossFade();
    initDetailsReveal();
  });
})();
