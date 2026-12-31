(function () {
  "use strict";
  var target = document.getElementById("handshake-result");
  if (!target) return;

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function label(status) {
    return status === "pass" ? "pass" : status === "fail" ? "fail" : String(status || "unknown");
  }

  fetch("/hello.json", { cache: "no-store", headers: { Accept: "application/json" } })
    .then(function (res) {
      if (!res.ok) throw new Error("HTTP " + res.status);
      return res.json();
    })
    .then(function (data) {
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
    })
    .catch(function (err) {
      target.textContent = "Could not read your handshake JSON: " + err.message;
    });
})();
