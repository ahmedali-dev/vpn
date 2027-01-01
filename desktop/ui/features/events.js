"use strict";

/**
 * Events card: what happened in this session, in plain words. The engine
 * keeps the list, so nothing is missing after the window was closed.
 */
const EVENT_REASONS = {
  "E-SSH-AUTH": "the server refused the login",
  "E-HOSTKEY": "the server showed another key than before",
  "E-TLS-TRUST": "the server's certificate could not be verified",
  "E-DNS": "the server's address could not be found",
  "E-TRANSPORT": "the server did not answer",
  "E-TUN": "full-device routing could not be set up",
  "E-CORE": "the networking core stopped",
  "E-CONFIG": "a setting of this server does not work",
};
const EVENT_OUTAGES = {
  internet: { title: "No internet", note: "Waiting for it to return" },
  server: { title: "The server does not answer", note: "The internet works" },
  tunnel: { title: "No data gets through", note: "The internet and the server both answer" },
};
const EVENT_ICONS = {
  good: "M5 12.5l4.5 4.5L19 7.5",
  warn: "M12 6v7M12 17.5v.5",
  bad: "M7 7l10 10M17 7L7 17",
  "": "M12 12h.01",
};
/* {title, note, tone: "" | "good" | "warn" | "bad"}: what happened, and why
 * or how often in a second line. */
function describeEvent({ kind, detail, server, times }) {
  const to = server ? " to " + server : "";
  const why = EVENT_REASONS[detail] || "";
  const note = [why && why[0].toUpperCase() + why.slice(1), times > 1 && `${times} times`]
    .filter(Boolean).join(" · ");
  switch (kind) {
    case "connecting": return { tone: "", title: "Connecting" + to, note: "" };
    case "connected": return { tone: "good", title: "Connected" + to, note: "" };
    case "lost": return { tone: "warn", title: "Connection lost", note };
    case "failed": return { tone: "warn", title: "Could not connect" + to, note };
    case "outage": return { tone: "warn", ...(EVENT_OUTAGES[detail] || { title: "The connection has a problem", note: "" }) };
    case "server": return { tone: "", title: "Changed" + to, note: "" };
    case "blocked": return { tone: "bad", title: "Traffic is blocked", note: "Until you try again or disconnect" };
    case "stopped": return { tone: "bad", title: "Stopped", note };
    case "disconnected": return { tone: "", title: "Disconnected", note: "" };
    default: return { tone: "", title: kind, note: "" };
  }
}
function spokenTime(ms) {
  const seconds = Math.max(0, Math.round(ms / 1000)), minutes = Math.round(seconds / 60);
  if (!Number.isFinite(seconds)) return "";
  if (seconds < 60) return `${seconds} s`;
  if (minutes < 60) return `${minutes} min`;
  return `${Math.floor(minutes / 60)} h` + (minutes % 60 ? ` ${minutes % 60} min` : "");
}
const sentence = (...parts) => {
  const text = parts.filter(Boolean).join(" · ");
  return text && text[0].toUpperCase() + text.slice(1);
};
/* An outage this shortly before a cut is its reason. */
const SAME_TROUBLE_MS = 120e3;
/* What the engine reports one by one, told as one line each: a cut, its
 * reason, the tries and the return belong together. Oldest first. */
function eventStories(events) {
  const stories = [];
  let open = null, since = 0;
  const begin = (story) => stories[stories.push({ why: "", tries: 0, problem: false, ...story }) - 1];
  const tries = ({ tries: count }) => count > 0 && `${count} failed ${count === 1 ? "try" : "tries"}`;
  const close = (changes) => { Object.assign(open, changes); open = null; };
  for (const event of events) {
    const { kind, detail, server, at } = event, now = Date.parse(at), plain = describeEvent(event);
    const last = stories[stories.length - 1];
    if (kind === "connecting") open = begin({ at, start: now, tone: "", title: plain.title, note: "" });
    else if (kind === "lost") {
      const reason = last?.outage && now - Date.parse(last.at) <= SAME_TROUBLE_MS ? stories.pop() : null;
      const why = reason ? reason.title : EVENT_REASONS[detail] || "";
      open = begin({ at, start: now, cut: true, problem: true, tone: "warn", title: plain.title, why });
      open.note = sentence(why);
    } else if (kind === "failed") {
      if (!open) open = begin({ at, start: now });
      open.tries += event.times || 1;
      open.why ||= EVENT_REASONS[detail] || "";
      Object.assign(open, { problem: true, tone: "warn", note: sentence(open.why, tries(open)) });
      if (!open.cut) open.title = plain.title;
    } else if (kind === "outage" && open) {
      open.why = plain.title;
      open.note = sentence(open.why, tries(open));
    } else if (kind === "server" && open) continue; // named when it is connected
    else if (kind === "connected") {
      since ||= now;
      const took = open && spokenTime(now - open.start);
      if (!open) begin({ at, ...plain });
      else if (open.cut) close({ tone: "good", title: `Back after ${took}`, note: sentence("connection lost", open.why, tries(open), server) });
      else close({ tone: "good", title: plain.title, note: sentence(took && `after ${took}`, tries(open)) });
    } else if (["blocked", "stopped"].includes(kind) && open) {
      close({ tone: "bad", problem: true, title: plain.title, note: sentence(open.why || plain.note, tries(open)) });
    } else {
      open = null;
      const note = kind === "disconnected" && since ? `After ${spokenTime(now - since)}` : plain.note;
      if (kind === "disconnected") since = 0;
      begin({ at, ...plain, note, outage: kind === "outage", problem: ["warn", "bad"].includes(plain.tone) });
    }
  }
  return stories.map(({ at, tone, title, note, problem }) => ({ at, tone, title, note, problem }));
}
function eventTime(at) {
  const date = new Date(at);
  if (Number.isNaN(date.getTime())) return "";
  const clock = date.toTimeString().slice(0, 5);
  return date.toDateString() === new Date().toDateString() ? clock
    : `${date.toLocaleDateString([], { weekday: "short" })} ${clock}`;
}
function eventMark(tone) {
  const space = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(space, "svg"), path = document.createElementNS(space, "path");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "eventMark");
  svg.setAttribute("aria-hidden", "true");
  path.setAttribute("d", EVENT_ICONS[tone]);
  svg.append(path);
  return svg;
}
/* The newest is a large panel, the rest are short rows. */
function eventRow({ at, tone, title, note }, index) {
  const part = (tag, className, text) => {
    const el = document.createElement(tag);
    el.className = className;
    el.textContent = text;
    return el;
  };
  const item = part("li", index ? "eventRow" : "eventNow", ""), words = part("div", "eventWords", "");
  item.dataset.tone = tone;
  words.append(part("strong", "", title), ...(note ? [part("span", "eventNote", note)] : []));
  const clock = part("time", "", eventTime(at));
  clock.dateTime = at || "";
  item.append(eventMark(tone), words, clock);
  return item;
}
let onlyProblems = false;
/* Newest first. */
function renderEvents(status) {
  const list = document.getElementById("eventList"), filter = document.getElementById("eventProblems");
  if (!list || !filter) return;
  const stories = eventStories(status?.events || []).reverse();
  const problems = stories.filter((story) => story.problem);
  if (!problems.length) onlyProblems = false;
  const key = JSON.stringify([onlyProblems, stories, new Date().toDateString()]);
  if (list.dataset.key === key) return;
  list.dataset.key = key;
  filter.hidden = !problems.length;
  filter.textContent = `Problems ${problems.length}`;
  filter.setAttribute("aria-pressed", String(onlyProblems));
  if (stories.length) return list.replaceChildren(...(onlyProblems ? problems : stories).map(eventRow));
  const empty = document.createElement("li");
  empty.className = "eventsEmpty";
  empty.textContent = "Nothing yet. Connect, and what happens appears here.";
  list.replaceChildren(empty);
}
if (typeof document !== "undefined" && document.getElementById("eventProblems"))
  document.getElementById("eventProblems").onclick = () => {
    onlyProblems = !onlyProblems;
    renderEvents(latestStatus);
  };
if (typeof module !== "undefined" && module.exports) module.exports = { describeEvent, eventStories };
