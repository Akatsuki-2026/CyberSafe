(() => {
  "use strict";
  const $ = (s) => document.querySelector(s);
  // Build DOM with textContent only, so user or server text can never inject HTML.
  const h = (tag, attrs = {}, ...kids) => {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    for (const k of kids) el.append(k);
    return el;
  };
  let token = null;

  function toast(msg) {
    const t = $("#toast");
    t.textContent = msg;
    t.hidden = !msg;
  }
  async function api(path, method = "GET", data) {
    if (method === "POST" && !token) token = (await (await fetch("/api/csrf")).json()).token;
    const opts = { method, headers: {} };
    if (method === "POST") {
      opts.headers["Content-Type"] = "application/json";
      opts.headers["X-CSRF-Token"] = token;
      opts.body = JSON.stringify(data || {});
    }
    const res = await fetch(path, opts);
    const json = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(json.error || "Request failed.");
    toast("");
    return json;
  }
  const guard = (fn) => async (...a) => { try { await fn(...a); } catch (e) { toast(e.message); } };

  function show(view) {
    document.querySelectorAll(".view").forEach((v) => (v.hidden = v.id !== "view-" + view));
    document.querySelectorAll(".tab").forEach((t) => t.setAttribute("aria-selected", t.dataset.view === view));
    if (view === "dashboard") guard(loadDash)();
    if (view === "quiz") guard(loadQuiz)();
  }
  document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => show(t.dataset.view)));

  const tone = (n) => (n >= 75 ? "" : n >= 45 ? "mid" : "low");
  const label = {low: "Few warning signs", medium: "Some warning signs", high: "Many warning signs"};

  async function loadDash() {
    const d = await api("/api/dashboard");
    const box = $("#dash");
    box.replaceChildren();
    if (!d.quiz) {
      box.append(h("p", {class: "empty"}, "No score yet. Take the quiz to see where you stand and get steps to improve."));
    } else {
      const q = d.quiz;
      box.append(h("div", {class: "card"}, h("strong", {}, `${q.overall} out of 100: ${q.level}`)));
      const cats = h("div", {class: "card"});
      for (const [name, pct] of Object.entries(q.categories)) {
        const fill = h("div", {class: "fill " + tone(pct)});
        fill.style.width = pct + "%";
        cats.append(h("div", {class: "bar"}, h("span", {}, name), h("div", {class: "track"}, fill), h("span", {}, pct + "%")));
      }
      box.append(cats);
      const rec = h("div", {class: "card"}, h("strong", {}, q.recommendations.length ? "Your next steps" : "Nothing urgent. Keep it up."));
      const ul = h("ul", {class: "sig"});
      q.recommendations.forEach((r) => ul.append(h("li", {}, h("b", {}, r.area + ": "), r.tip)));
      rec.append(ul);
      box.append(rec);
    }
    if (d.scans.length) {
      const c = h("div", {class: "card"}, h("strong", {}, "Recent message checks"));
      const ul = h("ul", {class: "sig"});
      d.scans.forEach((s) => ul.append(h("li", {}, `${label[s.level]} (${s.score}/100)`)));
      c.append(ul);
      box.append(c);
    }
  }

  $("#scan").addEventListener("click", guard(async () => {
    const r = await api("/api/phishing/analyze", "POST", {text: $("#msg").value});
    const out = $("#scan-out");
    out.replaceChildren();
    const v = h("div", {class: "card verdict " + r.level}, h("strong", {}, `${label[r.level]} (${r.score}/100)`),
      h("p", {class: "note"}, r.disclaimer));
    out.append(v);
    const list = h("div", {class: "card"}, h("strong", {}, r.signals.length ? "Why we flagged it" : "No common phishing signs found"));
    const ul = h("ul", {class: "sig"});
    r.signals.forEach((s) => ul.append(h("li", {}, s.why)));
    list.append(ul);
    out.append(list);
  }));
  $("#sample").addEventListener("click", () => {
    $("#msg").value = "URGENT: Your SBI account is suspended. Verify your password and OTP now: http://sbi-secure-login.xyz/verify";
  });

  async function loadQuiz() {
    const {questions} = await api("/api/quiz/questions");
    const form = $("#quiz-form");
    form.replaceChildren();
    questions.forEach((q) => {
      const fs = h("fieldset", {}, h("legend", {}, `${q.id + 1}. ${q.text}`));
      q.options.forEach((o, i) => {
        const input = h("input", {type: "radio", name: "q" + q.id, value: String(i)});
        fs.append(h("label", {}, input, o));
      });
      form.append(fs);
    });
  }
  $("#quiz-submit").addEventListener("click", guard(async () => {
    const answers = {};
    document.querySelectorAll("#quiz-form input:checked").forEach((i) => (answers[i.name.slice(1)] = Number(i.value)));
    await api("/api/quiz/submit", "POST", {answers});
    show("dashboard");
  }));

  function say(who, text) {
    const log = $("#log");
    log.append(h("div", {class: "msg " + who}, text));
    log.scrollTop = log.scrollHeight;
  }
  const ask = guard(async () => {
    const q = $("#q").value.trim();
    if (!q) return;
    say("you", q);
    $("#q").value = "";
    say("bot", (await api("/api/chat", "POST", {message: q})).answer);
  });
  $("#ask").addEventListener("click", ask);
  $("#q").addEventListener("keydown", (e) => { if (e.key === "Enter") ask(); });
  say("bot", "Hi! Ask me about phishing, passwords, 2FA, fake websites or online fraud.");

  $("#reset").addEventListener("click", guard(async () => { await api("/api/reset", "POST"); await loadDash(); }));
  show("dashboard");
})();
