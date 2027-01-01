"use strict";
/* Command palette (Warp-style, original): Ctrl/Cmd+K, fuzzy actions.
   Every action clicks an existing control / calls an existing handler;
   no new backend surface, no fake state. */
(function () {
  function fuzzyScore(query, text) {
    const q = String(query || "").trim().toLowerCase();
    const t = String(text || "").toLowerCase();
    if (!q) return 1;
    if (t.includes(q)) return 100 - t.indexOf(q);
    let qi = 0, score = 0, streak = 0;
    for (const ch of t) {
      if (ch === q[qi]) { qi++; streak++; score += 2 + streak; if (qi === q.length) return score; }
      else streak = 0;
    }
    return -1;
  }
  function clickId(id) { document.getElementById(id)?.click(); }
  function paletteActions() {
    const running = typeof isRunning === "function" && isRunning();
    const actions = [
      { id: "connect", title: running ? "Disconnect" : "Connect", hint: "C", keywords: "connect disconnect start stop tunnel", run: () => clickId("quickConnect") },
      { id: "tun", title: "Toggle full-device VPN (TUN)", hint: "routing", keywords: "tun full device vpn routing proxy", run: () => { const t = document.getElementById("quickTun"); if (t && !t.disabled) t.click(); } },
      { id: "logs", title: "Open saved logs", hint: "logs", keywords: "logs saved history timeline", run: () => clickId("logsNav") },
      { id: "activity", title: "Show the connection log", hint: "Ctrl+L", keywords: "activity live log connection", run: () => showConnectionLog(true) },
      { id: "servers", title: "Your servers: choose, edit, delete", hint: "Ctrl+Shift+S", keywords: "servers list choose edit delete remove", run: () => toggleServerPopup() },
      { id: "settings", title: "Open settings", hint: "Ctrl+S", keywords: "settings preferences theme shortcuts", run: () => clickId("settingsNav") },
      { id: "reconnect", title: "Reconnect settings", hint: "settings", keywords: "reconnect retry attempts delay limit interval", run: () => { clickId("settingsNav"); clickId("settingsTab-connection"); } },
      { id: "theme", title: "Cycle light / dark theme", hint: "T", keywords: "theme dark light appearance", run: () => clickId("themeToggle") },
      { id: "sidebar", title: "Minimize or open the sidebar", hint: "Ctrl+B", keywords: "sidebar minimize collapse expand open", run: () => toggleSidebar() },
      { id: "support", title: "Build support bundle preview", hint: "settings", keywords: "support bundle diagnostics export logs upload", run: () => { clickId("settingsNav"); clickId("settingsTab-support"); setTimeout(() => clickId("buildSupportBundle"), 60); } },
      { id: "add", title: "Add a server", hint: "new", keywords: "add import new profile ssh v2ray link", run: () => document.querySelector("[data-add-server]")?.click() },
      { id: "search", title: "Search servers", hint: "/", keywords: "search find profile library", run: () => { showPage("servers"); const s = document.getElementById("searchProfiles"); s?.focus(); s?.select?.(); } },
      { id: "edit", title: "Edit the chosen server", hint: "edit", keywords: "edit change config settings server", run: () => { const p = shownProfile(); if (p) editProfile(p); } },
      { id: "sni", title: "Change the SNI host", hint: "sni", keywords: "sni host name server", run: () => { showPage("home"); document.getElementById("homeSni")?.focus(); } },
      { id: "test", title: "Test servers", hint: "servers", keywords: "test check servers login speed delay latency", run: () => { showPage("servers"); clickId("checkServers"); } },
      { id: "updates", title: "Check for updates", hint: "version", keywords: "update version release", run: () => clickId("checkUpdates") },
    ];
    const profiles = typeof savedProfiles !== "undefined" && Array.isArray(savedProfiles) ? savedProfiles : [];
    for (const p of profiles) {
      actions.push({
        id: "profile-" + p.id,
        title: "Use server: " + p.name,
        hint: p.mode === "ssh" ? "SSH" : p.mode === "wireguard" ? "WireGuard" : "Xray",
        keywords: "profile switch select " + p.name + " " + (p.group || ""),
        run: () => { showPage("home"); chooseServer(p.id); },
      });
    }
    return actions;
  }
  let visible = [], activeIndex = 0, lastFocus = null;
  function renderPalette() {
    const input = document.getElementById("commandPaletteInput");
    const list = document.getElementById("commandPaletteList");
    if (!input || !list) return;
    const q = input.value;
    visible = paletteActions()
      .map((a) => ({ a, s: Math.max(fuzzyScore(q, a.title), fuzzyScore(q, a.keywords)) }))
      .filter((x) => x.s >= 0)
      .sort((x, y) => y.s - x.s)
      .slice(0, 12)
      .map((x) => x.a);
    activeIndex = Math.min(activeIndex, Math.max(0, visible.length - 1));
    list.replaceChildren();
    if (!visible.length) {
      const empty = document.createElement("li");
      empty.className = "paletteEmpty";
      empty.textContent = "No matching action. Try “connect”, “logs” or a profile name.";
      list.append(empty);
    }
    visible.forEach((action, i) => {
      const item = document.createElement("li");
      item.className = "paletteItem" + (i === activeIndex ? " active" : "");
      item.id = "palette-item-" + i;
      item.setAttribute("role", "option");
      item.setAttribute("aria-selected", String(i === activeIndex));
      const title = document.createElement("span"); title.textContent = action.title;
      const hint = document.createElement("kbd"); hint.textContent = action.hint;
      item.append(title, hint);
      item.addEventListener("pointerenter", () => { activeIndex = i; renderPaletteSelection(); });
      item.addEventListener("click", () => runPaletteAction(i));
      list.append(item);
    });
    input.setAttribute("aria-activedescendant", visible.length ? "palette-item-" + activeIndex : "");
  }
  function renderPaletteSelection() {
    document.querySelectorAll(".paletteItem").forEach((el, i) => {
      el.classList.toggle("active", i === activeIndex);
      el.setAttribute("aria-selected", String(i === activeIndex));
    });
    document.getElementById("commandPaletteInput")
      ?.setAttribute("aria-activedescendant", visible.length ? "palette-item-" + activeIndex : "");
    document.getElementById("palette-item-" + activeIndex)?.scrollIntoView({ block: "nearest" });
  }
  function closePalette() {
    const dialog = document.getElementById("commandPalette");
    if (dialog?.open) dialog.close();
    lastFocus?.focus?.({ preventScroll: true });
  }
  function runPaletteAction(index) {
    const action = visible[index];
    if (!action) return;
    closePalette();
    setTimeout(() => action.run(), 0);
  }
  function openPalette() {
    const dialog = document.getElementById("commandPalette");
    if (!dialog || dialog.open) return;
    lastFocus = document.activeElement;
    activeIndex = 0;
    const input = document.getElementById("commandPaletteInput");
    if (input) input.value = "";
    renderPalette();
    try { dialog.showModal(); } catch { dialog.show(); }
    input?.focus();
  }
  function wirePalette() {
    const dialog = document.getElementById("commandPalette");
    const input = document.getElementById("commandPaletteInput");
    if (!dialog || !input || dialog.dataset?.paletteWired) return;
    if (dialog.dataset) dialog.dataset.paletteWired = "1";
    document.getElementById("commandPaletteNav")?.addEventListener("click", openPalette);
    input.addEventListener?.("input", () => { activeIndex = 0; renderPalette(); });
    input.addEventListener?.("keydown", (event) => {
      if (event.key === "ArrowDown") { event.preventDefault(); activeIndex = Math.min(activeIndex + 1, visible.length - 1); renderPaletteSelection(); }
      else if (event.key === "ArrowUp") { event.preventDefault(); activeIndex = Math.max(activeIndex - 1, 0); renderPaletteSelection(); }
      else if (event.key === "Enter") { event.preventDefault(); runPaletteAction(activeIndex); }
      else if (event.key === "Escape") { event.preventDefault(); closePalette(); }
    });
    dialog.addEventListener?.("click", (event) => { if (event.target === dialog) closePalette(); });
    document.addEventListener?.("keydown", (event) => {
      if ((event.metaKey || event.ctrlKey) && latinKey(event) === "k") {
        if (typeof uiPrefs !== "undefined" && uiPrefs.shortcutsEnabled === false) return;
        event.preventDefault();
        dialog.open ? closePalette() : openPalette();
      }
    });
  }
  const api = { fuzzyScore, paletteActions, openPalette, closePalette, wirePalette };
  if (typeof module === "object" && module.exports) module.exports = api;
  else { globalThis.TunnelNestPalette = api; if (typeof document !== "undefined") wirePalette(); }
})();
