(function () {
  var root = document.documentElement;

  function applyTheme(theme) {
    root.setAttribute("data-theme", theme);
    var btn = document.getElementById("theme-toggle");
    if (btn) btn.textContent = theme === "dark" ? "Light mode" : "Dark mode";
  }

  var saved = null;
  try { saved = localStorage.getItem("pq-index-theme"); } catch (e) {}
  if (!saved) {
    saved = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  applyTheme(saved);
  document.addEventListener("DOMContentLoaded", function () {
    applyTheme(root.getAttribute("data-theme") || "light");
    var btn = document.getElementById("theme-toggle");
    if (btn) {
      btn.addEventListener("click", function () {
        var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
        applyTheme(next);
        try { localStorage.setItem("pq-index-theme", next); } catch (e) {}
      });
    }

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

    Array.prototype.forEach.call(document.querySelectorAll(".copy-btn"), function (button) {
      button.addEventListener("click", function () {
        var target = button.getAttribute("data-copy-target");
        var el = target ? document.getElementById(target) : button.parentElement.querySelector("code");
        if (!el) return;
        var text = el.textContent || "";
        function done() {
          button.textContent = "Copied";
          button.classList.add("copied");
          window.setTimeout(function () { button.textContent = "Copy"; button.classList.remove("copied"); }, 1600);
        }
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(done).catch(function () {});
        } else {
          var area = document.createElement("textarea");
          area.value = text;
          document.body.appendChild(area);
          area.select();
          try { document.execCommand("copy"); done(); } catch (e) {}
          document.body.removeChild(area);
        }
      });
    });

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
