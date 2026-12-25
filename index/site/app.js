(function () {
  var root = document.documentElement;
  var THEME_KEY = "pq-index-theme";
  var media = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;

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

  function ensureCodeCopyButtons() {
    Array.prototype.forEach.call(document.querySelectorAll("pre"), function (pre) {
      var codeBlock = pre.closest(".code-block");
      if (codeBlock && codeBlock.querySelector(".copy-btn")) return;
      var terminal = pre.closest(".terminal");
      if (terminal && terminal.querySelector(".copy-btn")) return;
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

  document.addEventListener("click", function (event) {
    var target = event.target;
    if (!target || !target.closest) return;
    var button = target.closest(".copy-btn");
    if (button) copyText(button);
  });

  document.addEventListener("DOMContentLoaded", function () {
    applyTheme(storedChoice());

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

    var search = document.getElementById("product-search");
    if (search) {
      var items = Array.prototype.slice.call(document.querySelectorAll("[data-search-item]"));
      var sections = Array.prototype.slice.call(document.querySelectorAll("[data-category-section]"));
      function filter() {
        var q = search.value.trim().toLowerCase();
        var visible = 0;
        items.forEach(function (item) {
          var match = !q || item.textContent.toLowerCase().indexOf(q) !== -1;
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
      search.addEventListener("input", filter);
      document.addEventListener("keydown", function (event) {
        if (event.key === "/" && document.activeElement !== search && !/input|textarea|select/i.test((document.activeElement && document.activeElement.tagName) || "")) {
          event.preventDefault();
          search.focus();
        }
      });
      filter();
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
})();
