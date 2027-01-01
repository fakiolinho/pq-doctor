(function () {
  "use strict";

  document.documentElement.classList.add("js");

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function label(status) {
    return status === "pass" ? "pass" : status === "fail" ? "fail" : String(status || "unknown");
  }

  function statusWords(status) {
    switch (status) {
      case "acceptable": return "acceptable";
      case "deprecated": return "deprecated";
      case "disallowed": return "disallowed";
      case "legacy_use": return "legacy use";
      case "not_in_nist_catalog": return "not in the NIST catalog";
      case "unknown_identifier": return "unknown identifier";
      case "not_determined": return "not determined";
      default: return String(status || "unknown");
    }
  }

  function escapeHtml(text) {
    return String(text)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function highlightShell(text) {
    var source = String(text || "");
    var token = /('(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")|(--?[A-Za-z0-9][A-Za-z0-9_-]*)|(https?:\/\/[^\s'"]+)|(\b(?:curl|printf|openssl|pq-doctor|s_client|probe)\b)|([|])|((?:\/|(?:[A-Za-z0-9._-]+\/)+)[A-Za-z0-9._-]+)|(\b\d+(?:\.\d+)?\b)/g;
    var out = "";
    var last = 0;
    var match;
    while ((match = token.exec(source)) !== null) {
      out += escapeHtml(source.slice(last, match.index));
      var value = match[0];
      var cls;
      if (match[1]) cls = "tok-string";
      else if (match[2]) cls = "tok-flag";
      else if (match[3]) cls = "tok-url";
      else if (match[4]) cls = (value === "s_client" || value === "probe") ? "tok-sub" : "tok-cmd";
      else if (match[5]) cls = "tok-op";
      else if (match[6]) cls = "tok-path";
      else cls = "tok-num";
      out += '<span class="' + cls + '">' + escapeHtml(value) + "</span>";
      last = token.lastIndex;
    }
    out += escapeHtml(source.slice(last));
    return out;
  }

  function copyCommand(text, button) {
    function done() {
      if (button._copyTimer) window.clearTimeout(button._copyTimer);
      button.textContent = "Copied";
      button.classList.remove("copied");
      void button.offsetWidth;
      button.classList.add("copied");
      button._copyTimer = window.setTimeout(function () {
        button.textContent = "Copy";
        button.classList.remove("copied");
      }, 1600);
    }

    function fallback() {
      var area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      try {
        if (document.execCommand("copy")) done();
      } catch (e) {}
      document.body.removeChild(area);
    }

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(fallback);
    } else {
      fallback();
    }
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
          cell.setAttribute("data-label", labels.length ? labels.join(" / ") : "");
          column += span;
        });
      });
      table.classList.add("stack-mobile");
      table.setAttribute("data-stack-ready", "1");
    });
  }

  function enhanceCommandBlocks() {
    Array.prototype.forEach.call(document.querySelectorAll(".cmd-block"), function (block) {
      var code = block.querySelector("pre code");
      if (!code || code.getAttribute("data-highlighted") === "1") return;
      var source = code.textContent || "";
      code.innerHTML = highlightShell(source);
      code.setAttribute("data-highlighted", "1");
      var button = block.querySelector(".copy-btn");
      if (button && button.getAttribute("data-bound") !== "1") {
        button.setAttribute("data-bound", "1");
        button.addEventListener("click", function () {
          copyCommand(source, button);
        });
      }
    });
  }

  function initScrollChrome() {
    var header = document.querySelector("header.top");
    var progress = document.createElement("div");
    progress.className = "scroll-progress";
    progress.setAttribute("aria-hidden", "true");
    document.body.appendChild(progress);
    var ticking = false;
    function update() {
      var scrollTop = window.pageYOffset || document.documentElement.scrollTop || 0;
      var max = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
      progress.style.transform = "scaleX(" + Math.min(1, Math.max(0, scrollTop / max)) + ")";
      if (header) header.classList.toggle("is-scrolled", scrollTop > 8);
      ticking = false;
    }
    function requestUpdate() {
      if (ticking) return;
      ticking = true;
      window.requestAnimationFrame(update);
    }
    window.addEventListener("scroll", requestUpdate, { passive: true });
    window.addEventListener("resize", requestUpdate);
    update();
  }

  function initReveal() {
    var items = Array.prototype.slice.call(
      document.querySelectorAll("main > h2, .card:not(.result), .host, .sponsor, .site-footer")
    );
    if (!items.length) return;
    if (!("IntersectionObserver" in window)) {
      items.forEach(function (item) { item.classList.add("reveal", "is-visible"); });
      return;
    }
    var observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (!entry.isIntersecting) return;
        entry.target.classList.add("is-visible");
        observer.unobserve(entry.target);
      });
    }, { rootMargin: "0px 0px -8% 0px", threshold: 0.06 });
    items.forEach(function (item, index) {
      item.classList.add("reveal");
      item.style.transitionDelay = (index % 5) * 35 + "ms";
      observer.observe(item);
    });
  }

  enhanceCommandBlocks();
  prepareResponsiveTables();
  initScrollChrome();
  initReveal();

  var target = document.getElementById("handshake-result");
  if (!target) return;

  fetch("/hello.json", { cache: "no-store", headers: { Accept: "application/json" } })
    .then(function (res) {
      if (!res.ok) throw new Error("HTTP " + res.status);
      return res.json();
    })
    .then(function (data) {
      target.classList.remove("is-loading");
      target.classList.add("is-ready");
      target.setAttribute("aria-busy", "false");
      var resultCard = target.closest(".card.result");
      if (resultCard) resultCard.classList.add("is-live");
      target.textContent = "";
      var group = String((data.negotiated && data.negotiated.group) || "unknown");
      group = group.replace(/\s*\(0x[0-9a-f]+\)$/i, "");
      var checks = data.checks || {};
      var k1 = label(checks.K1);
      var sigs = (data.client_hello && data.client_hello.signature_algorithms) || [];
      var offersMldsa = sigs.some(function (s) {
        return typeof s === "string" && s.indexOf("ML-DSA-") === 0;
      });
      var a1 = label(checks.A1);

      var line1 = el("p", "result-line");
      line1.appendChild(document.createTextNode("Your browser negotiated "));
      line1.appendChild(el("strong", null, group));
      line1.appendChild(document.createTextNode(" — K1: "));
      line1.appendChild(el("span", k1 === "pass" ? "pass" : "fail", k1));
      target.appendChild(line1);

      var line2 = el("p", "result-line");
      line2.appendChild(document.createTextNode("Your browser offers ML-DSA: "));
      line2.appendChild(el("strong", null, offersMldsa ? "yes" : "no"));
      line2.appendChild(document.createTextNode(" — A1: "));
      line2.appendChild(el("span", a1 === "pass" ? "pass" : "fail", a1));
      target.appendChild(line2);

      var notes = data.check_notes || {};
      Object.keys(notes).forEach(function (id) {
        var status = checks[id] || "unknown";
        target.appendChild(
          el("p", "muted", id + ": " + status + " — " + notes[id])
        );
      });

      var classical = data.classical;
      if (classical) {
        var fallback = classical.client_fallback;
        var fallbackName = fallback ? fallback.identifier : "none";
        var fallbackStatus = fallback ? statusWords(fallback.status) : "no classical group offered";
        target.appendChild(
          el("p", "result-line", "Without the hybrid your client would fall back to " + fallbackName + ": " + fallbackStatus + ".")
        );
        var offers = classical.client_signature_offers || [];
        var acceptable2029 = offers.filter(function (o) {
          return o.status === "acceptable" && o.changes_on === "2029-01-01";
        }).length;
        var deprecated2028 = offers.filter(function (o) {
          return o.status === "deprecated" && o.changes_on === "2028-01-01";
        }).length;
        target.appendChild(
          el("p", "result-line", "Classical signature schemes your client accepts: " + acceptable2029 + " acceptable until 2029, " + deprecated2028 + " deprecated and disallowed for new signatures from 2028.")
        );
        var catalogVersion = document.getElementById("nist-catalog-version");
        if (catalogVersion && classical.nist_catalog && classical.nist_catalog.dataset_version) {
          catalogVersion.textContent = classical.nist_catalog.dataset_version;
        }
      }
    })
    .catch(function (err) {
      target.classList.remove("is-loading");
      target.setAttribute("aria-busy", "false");
      target.textContent = "Could not read your handshake JSON: " + err.message;
    });
})();
