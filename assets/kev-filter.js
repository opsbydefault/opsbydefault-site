// Filters for /security/kev/. Self-hosted, no dependencies, no network calls.
// Without JavaScript the page still shows every entry; this only hides and sorts.
// Inside a group, options are combined with OR; across groups, with AND.
(function () {
  "use strict";

  var form = document.getElementById("kev-filters");
  var list = document.getElementById("kev-list");
  if (!form || !list) return;

  var items = Array.prototype.slice.call(list.children);
  var count = document.getElementById("kev-count");

  function checked(name) {
    return Array.prototype.map.call(
      form.querySelectorAll('input[name="' + name + '"]:checked'),
      function (el) { return el.value; }
    );
  }

  var exploitMatch = {
    public: function (d) { return d.exploit !== "none"; },
    verified: function (d) { return d.exploit === "verified"; },
    none: function (d) { return d.exploit === "none"; }
  };
  var intelMatch = {
    ransomware: function (d) { return d.ransomware === "1"; },
    zeroday: function (d) { return d.zeroday === "1"; },
    watch: function (d) { return d.watch === "1"; }
  };

  function anyOf(selected, test) {
    return selected.length === 0 || selected.some(test);
  }

  var sorters = {
    added: function (a, b) { return b.dataset.added.localeCompare(a.dataset.added); },
    due: function (a, b) { return a.dataset.due.localeCompare(b.dataset.due); },
    epss: function (a, b) { return parseFloat(b.dataset.epss) - parseFloat(a.dataset.epss); },
    cvss: function (a, b) { return parseFloat(b.dataset.cvss) - parseFloat(a.dataset.cvss); }
  };

  function apply() {
    var sev = checked("sev");
    var age = checked("age");
    var exploit = checked("exploit");
    var intel = checked("intel");
    var q = form.elements.q.value.trim().toLowerCase();
    var shown = 0;

    items.forEach(function (li) {
      var d = li.dataset;
      var ok =
        anyOf(sev, function (v) { return d.sev === v; }) &&
        anyOf(age, function (v) { return d.age === v; }) &&
        anyOf(exploit, function (v) { return exploitMatch[v](d); }) &&
        anyOf(intel, function (v) { return intelMatch[v](d); }) &&
        (q === "" || d.text.indexOf(q) !== -1);
      li.hidden = !ok;
      if (ok) shown++;
    });

    var sorted = items.slice().sort(sorters[form.elements.sort.value] || sorters.added);
    sorted.forEach(function (li) { list.appendChild(li); });
    count.textContent = "Showing " + shown + " of " + items.length;
  }

  form.addEventListener("input", apply);
  form.addEventListener("change", apply);
  form.addEventListener("submit", function (e) { e.preventDefault(); });
  form.addEventListener("reset", function () { setTimeout(apply, 0); });
  form.hidden = false;
  apply();
})();
