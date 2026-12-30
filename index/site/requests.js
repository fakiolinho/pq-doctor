(function () {
  function esc(value) {
    return String(value).replace(/[&<>"']/g, function (ch) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch];
    });
  }

  function renderIssues(issues) {
    var list = document.getElementById("request-issues");
    if (!list) return;
    var open = issues
      .filter(function (issue) { return !issue.pull_request; })
      .sort(function (a, b) {
        var av = (a.reactions && a.reactions["+1"]) || 0;
        var bv = (b.reactions && b.reactions["+1"]) || 0;
        return bv - av || b.number - a.number;
      });
    if (!open.length) {
      list.innerHTML = '<div class="empty-state">No open product requests yet. Open one with the button above.</div>';
      return;
    }
    list.innerHTML = '<div class="request-list">' + open.map(function (issue) {
      var votes = (issue.reactions && issue.reactions["+1"]) || 0;
      var excerpt = String(issue.body || "").replace(/<!--[\s\S]*?-->/g, "").replace(/\s+/g, " ").trim().slice(0, 180);
      return '<a class="request-item" href="' + esc(issue.html_url) + '" target="_blank" rel="noopener">' +
        '<div class="request-main"><strong>' + esc(issue.title.replace(/^\[Product request\]\s*/i, "")) + '</strong>' +
        (excerpt ? '<span class="request-excerpt">' + esc(excerpt) + '</span>' : "") + '</div>' +
        '<div class="request-votes" title="Add a +1 reaction on GitHub to vote"><span aria-hidden="true">&#128077;</span> ' +
        votes + ' vote' + (votes === 1 ? "" : "s") + '</div></a>';
    }).join("") + "</div>";
  }

  function load() {
    var list = document.getElementById("request-issues");
    if (!list) return;
    list.innerHTML = '<p class="small muted">Loading requests from GitHub…</p>';
    fetch("https://api.github.com/repos/fakiolinho/pq-doctor/issues?labels=product-request&state=open&per_page=100", {
      headers: { Accept: "application/vnd.github+json" }
    })
      .then(function (response) {
        if (!response.ok) throw new Error("GitHub API " + response.status);
        return response.json();
      })
      .then(renderIssues)
      .catch(function () {
        list.innerHTML = '<div class="empty-state">Could not load GitHub requests here. ' +
          '<a href="https://github.com/fakiolinho/pq-doctor/issues?q=label%3Aproduct-request" target="_blank" rel="noopener">View product requests on GitHub</a>.</div>';
      });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", load);
  else load();
})();
