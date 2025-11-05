# intelligent_url_detector_final.py
# Automata Lab Mode: NFA, DFA (subset), Minimized DFA (Hopcroft) + Transition Tables
# Upgraded NFA renderer: enhanced academic style with better visuals
# Run: python intelligent_url_detector_final.py
# Requires: pip install flask

from flask import Flask, render_template_string, request
import re, random, time

app = Flask(__name__)

# ---------- Detection rules ----------
MALICIOUS_PATTERNS = [
    r"(login|verify|secure|account|bank|signin)[\w\-]*\.(ru|cn|tk|xyz|biz|top)",
    r"(paypal|bank|accounts)[\w\-]*\.(info|io|gq)",
    r"(bit\.ly|tinyurl|shorturl|cut\.ly)",
    r"(\/[a-z0-9]{16,})"
]
SUSPICIOUS_KEYWORDS = ["offer", "free", "discount", "promo", "click", "deal", "win", "urgent", "verify"]

def simple_entropy(s: str) -> float:
    letters = re.sub(r"[^A-Za-z0-9]", "", s)
    if not letters:
        return 0.0
    return round(len(set(letters)) / len(letters) * 10, 2)

def reputation_score(entropy: float) -> int:
    base = 70 + int((5 - entropy) * 4)
    return max(5, min(100, base + random.randint(-6, 6)))

def analyze_url(url: str):
    u = url.strip()
    lower = u.lower()
    matches = []
    for pat in MALICIOUS_PATTERNS:
        m = re.search(pat, lower)
        if m:
            matches.append({"type": "pattern", "text": m.group(0)})
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in lower:
            matches.append({"type": "keyword", "text": kw})
    ent = simple_entropy(u)
    rep = reputation_score(ent)
    if matches:
        if any(re.search(p, lower) for p in MALICIOUS_PATTERNS):
            threat, score, reason = "Malicious", random.randint(78, 96), "High-risk pattern or suspicious TLD/shortener."
        else:
            threat, score, reason = "Suspicious", random.randint(60, 82), "Suspicious keyword(s); review recommended."
    else:
        threat, score, reason = "Safe", random.randint(88, 98), "No suspicious patterns detected."
    return {
        "url": u,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "entropy": ent,
        "reputation": rep,
        "threat": threat,
        "score": score,
        "reason": reason,
        "matches": matches
    }

# ---------- Template ----------
HTML = r'''
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Intelligent URL Detector — Automata Lab Mode</title>
<link href="https://fonts.googleapis.com/css2?family=Playfair+Display:wght@600&family=Inter:wght@300;400;600&display=swap" rel="stylesheet">
<style>
:root{
  --bg:#f6efe7; --panel:#fffaf6; --muted:#3b322e; --muted-2:#8b7f77;
  --accent:#5c4838; --accent-2:#b69784;
  --safe:#9fb99a; --warn:#d7b996; --bad:#c98f84;
}
*{box-sizing:border-box}
body{font-family:Inter,system-ui,Arial,sans-serif;margin:0;background:var(--bg);color:var(--muted);-webkit-font-smoothing:antialiased}
body.dark{background:#1a1918;color:#efeae6}
.topbar{padding:28px 20px;text-align:center}
.title{font-family:'Playfair Display',serif;font-size:40px;margin:0}
.subtitle{font-size:14px;color:var(--muted-2);margin-top:6px}
.container{max-width:1100px;margin:22px auto;padding:0 20px}
.section{background:var(--panel);border-radius:14px;padding:18px;margin-bottom:18px;border:1px solid rgba(0,0,0,0.06);box-shadow:0 10px 30px rgba(0,0,0,0.04)}
textarea{width:100%;min-height:120px;padding:12px;border-radius:10px;border:1px solid rgba(0,0,0,0.08);background:transparent;color:inherit}
.controls{display:flex;gap:10px;margin-top:12px;flex-wrap:wrap}
.btn{background:linear-gradient(180deg,var(--accent),var(--accent-2));color:#fff;padding:10px 14px;border-radius:10px;border:none;cursor:pointer;font-weight:700}
.btn.ghost{background:transparent;border:1px solid rgba(0,0,0,0.08);color:var(--muted)}
.stats{display:flex;gap:12px}
.stat{flex:1;padding:12px;border-radius:10px;background:linear-gradient(180deg,transparent,rgba(0,0,0,0.03));text-align:center}
.stat .num{font-weight:800;font-size:20px;margin-top:6px}
.results{display:flex;flex-direction:column;gap:14px;margin-top:16px}

/* Card with robust wrapping for very long URLs */
.card{
  border-radius:12px;
  padding:14px;
  border:1px solid rgba(0,0,0,0.06);
  background:linear-gradient(180deg,transparent,rgba(0,0,0,0.02));
  overflow-wrap:break-word;
  word-break:break-all;
}
.meta{color:var(--muted-2);font-size:13px;margin-top:6px}
.badge{padding:6px 12px;border-radius:999px;font-weight:800}
.badge.Safe{background:rgba(159,185,154,0.14);color:var(--safe)}
.badge.Suspicious{background:rgba(215,185,150,0.14);color:var(--warn)}
.badge.Malicious{background:rgba(201,143,132,0.14);color:var(--bad)}
.scorebar{height:10px;border-radius:999px;background:rgba(0,0,0,0.05);overflow:hidden;margin-top:10px}
.scorefill{height:100%;background:linear-gradient(90deg,var(--accent-2),var(--accent));width:0%}
.nfa-block{margin-top:10px;border-radius:10px;padding:10px;background:rgba(0,0,0,0.03)}
.nfa-row{display:flex;gap:12px;align-items:center;flex-wrap:wrap}
.nfa-controls{display:flex;gap:8px;flex-wrap:wrap}
.nfa-container{flex:1;min-width:320px}
.nfa-svg{width:100%;height:300px;display:block}
.table-wrap{overflow:auto;margin-top:10px;border:1px solid rgba(0,0,0,0.06);border-radius:8px}
.table-wrap table{width:100%;border-collapse:collapse;font-size:13px}
.table-wrap th,.table-wrap td{padding:8px 10px;border-bottom:1px solid rgba(0,0,0,0.06);text-align:left}
.table-wrap th{background:rgba(0,0,0,0.04);font-weight:700}
.footer{margin:30px 0;text-align:center;color:var(--muted-2)}
@media (max-width:720px){ .stats{flex-direction:column} }
</style>
</head>
<body>
  <div class="topbar">
    <div class="title">Intelligent URL Detector</div>
    <div class="subtitle">Automata Lab Mode — NFA • DFA • Minimized DFA • Transition Table • Animated Path</div>
  </div>

  <div class="container">
    <!-- Input -->
    <div class="section">
      <form method="POST">
        <label style="font-weight:700;color:var(--muted-2)">Paste URLs (one per line)</label>
        <textarea name="urls" placeholder="https://example.com/login
https://bit.ly/free-deal
https://paypal-login.tk">{{ urls or "" }}</textarea>
        <div class="controls">
          <button class="btn" type="submit">Analyze</button>
          <button class="btn ghost" type="button" onclick="fillSample()">Sample</button>
          <button class="btn ghost" type="button" onclick="clearAll()">Clear</button>
          <div style="margin-left:auto">
            <button class="btn ghost" type="button" onclick="toggleTheme()">Toggle Theme</button>
          </div>
        </div>
      </form>
    </div>

    {% if entries %}
    <!-- Stats -->
    <div class="section">
      <div class="stats">
        <div class="stat">Safe<div class="num">{{ stats.safe }}</div></div>
        <div class="stat">Suspicious<div class="num">{{ stats.suspicious }}</div></div>
        <div class="stat">Malicious<div class="num">{{ stats.malicious }}</div></div>
      </div>
    </div>

    <!-- Results -->
    <div class="results">
      {% for e in entries %}
      <div class="card" data-score="{{ e.score }}">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px">
          <div style="flex:1">
            <div style="font-weight:800">{{ e.url }}</div>
            <div class="meta">{{ e.timestamp }} • Entropy: {{ e.entropy }} • Reputation: {{ e.reputation }}</div>
            <div class="meta">{{ e.reason }}</div>
          </div>
          <div style="text-align:right">
            <div class="badge {{ e.threat }}">{{ e.threat }}</div>
            <div style="margin-top:8px;font-weight:800">{{ e.score }}%</div>
          </div>
        </div>

        <div class="scorebar"><div class="scorefill" style="width: {{ e.score }}%"></div></div>

        {% if e.matches and e.matches|length > 0 %}
        <div class="nfa-block">
          <div style="font-weight:700;color:var(--muted-2);margin-bottom:6px">Matched tokens — explore automata</div>
          {% for m in e.matches %}
          <div class="nfa-row">
            <div style="min-width:200px">
              <div style="font-weight:800">{{ m.text }}</div>
              <div class="nfa-controls" style="margin-top:8px">
                <button class="btn ghost" type="button" onclick="renderAutomaton(this, 'NFA')">NFA</button>
                <button class="btn ghost" type="button" onclick="renderAutomaton(this, 'DFA')">DFA</button>
                <button class="btn ghost" type="button" onclick="renderAutomaton(this, 'MIN')">Min DFA</button>
                <button class="btn ghost" type="button" onclick="toggleTable(this)">Table</button>
                <button class="btn" type="button" onclick="animateToken(this)">Animate</button>
              </div>
            </div>
            <div class="nfa-container" data-token="{{ m.text }}">
              <!-- SVG goes here -->
            </div>
          </div>
          <div class="table-wrap" style="display:none"></div>
          {% endfor %}
        </div>
        {% else %}
        <div class="nfa-block" style="opacity:.7;text-align:center;padding:16px">
          No suspicious tokens detected — nothing to visualize.
        </div>
        {% endif %}
      </div>
      {% endfor %}
    </div>
    {% endif %}

    <div class="footer">© 2025 Intelligent URL Detector — Automata Lab Mode</div>
  </div>

<script>
/* THEME */
function toggleTheme(){
  document.body.classList.toggle('dark');
  try { localStorage.setItem('iud_theme', document.body.classList.contains('dark') ? 'dark' : 'light'); } catch(e){}
}
(function(){ try{ if(localStorage.getItem('iud_theme')==='dark') document.body.classList.add('dark'); }catch(e){} })();

/* SAMPLE / CLEAR */
function fillSample(){
  const t=document.querySelector('textarea[name="urls"]');
  t.value = [
    "https://paypal-login.tk",
    "https://bit.ly/special-offer",
    "https://securebank.cn/login",
    "https://example.com/free-deal?ref=abc123"
  ].join('\\n');
}
function clearAll(){
  const t=document.querySelector('textarea[name="urls"]');
  t.value='';
  window.location.href='/';
}

/* ─────────────────────────────────────────
   AUTOMATA LAB: NFA → DFA → Min DFA + Table
   Pure JS; Enhanced academic styling
   ───────────────────────────────────────── */

/* Build literal NFA for token (chain) + optional self-loop for repeated char (illustrative) */
function buildLiteralNFA(token){
  const chars = Array.from(token);
  const states = [];
  for(let i=0;i<=chars.length;i++) states.push('q'+i);
  const start = 'q0';
  const accepts = new Set(['q'+chars.length]);
  const trans = {}; // state -> symbol -> Set(dest)
  const eps = {};   // state -> Set(dest) [unused here but kept for completeness]
  function add(s,a,t){ if(!trans[s]) trans[s]={}; if(!trans[s][a]) trans[s][a]=new Set(); trans[s][a].add(t); }
  function addEps(s,t){ if(!eps[s]) eps[s]=new Set(); eps[s].add(t); }

  for(let i=0;i<chars.length;i++){
    add('q'+i, chars[i], 'q'+(i+1));
    if(i>0 && chars[i]===chars[i-1]){ add('q'+i, chars[i], 'q'+i); } // self-loop for repeat
  }
  return {states, start, accepts, trans, eps};
}

/* Epsilon-closure for a set of states */
function epsClosure(setStates, eps){
  const stack = [...setStates];
  const seen = new Set(setStates);
  while(stack.length){
    const s = stack.pop();
    if(eps[s]) for(const t of eps[s]){
      if(!seen.has(t)){ seen.add(t); stack.push(t); }
    }
  }
  return seen;
}

/* Move on symbol from a set of states (NFA) */
function nfaMove(statesSet, sym, trans){
  const out = new Set();
  for(const s of statesSet){
    const row = trans[s]; if(!row) continue;
    const dests = row[sym]; if(!dests) continue;
    for(const t of dests) out.add(t);
  }
  return out;
}

/* Build alphabet from token */
function alphabetFrom(token){
  return Array.from(new Set(Array.from(token)));
}

/* Subset construction: NFA -> DFA */
function nfaToDfa(nfa, token){
  const alphabet = alphabetFrom(token);
  const startSet = epsClosure(new Set([nfa.start]), nfa.eps);
  const key = (set)=>[...set].sort().join(',');
  const dStates = [];
  const dTrans = {};
  const dAccepts = new Set();
  const idx = {};
  const queue = [];

  const startKey = key(startSet);
  dStates.push(startSet); idx[startKey] = 'D0'; queue.push(startSet);
  let nextId=1;

  while(queue.length){
    const cur = queue.shift();
    const curKey = key(cur);
    if(!dTrans[curKey]) dTrans[curKey]={};
    for(const a of alphabet){
      const move = nfaMove(cur, a, nfa.trans);
      const cl = epsClosure(move, nfa.eps);
      const k = key(cl);
      if(k.length===0) continue;
      if(!(k in idx)){
        idx[k] = 'D'+(nextId++);
        dStates.push(cl);
        queue.push(cl);
      }
      dTrans[curKey][a] = k;
    }
  }
  for(const sset of dStates){
    for(const acc of nfa.accepts){ if(sset.has(acc)){ dAccepts.add(key(sset)); break; } }
  }
  return {alphabet, startKey, dStates, dTrans, dAccepts, keyToName: idx, nameToKey: Object.fromEntries(Object.entries(idx).map(([k,v])=>[v,k]))};
}

/* Hopcroft minimization on DFA */
function minimizeDfa(dfa){
  const states = Object.values(dfa.keyToName);
  const nameToKey = dfa.nameToKey;
  const keyToName = dfa.keyToName;
  const start = keyToName[dfa.startKey];
  const accepts = new Set([...dfa.dAccepts].map(k=>keyToName[k]));
  const alphabet = dfa.alphabet.slice();

  const trans = {};
  for(const [k,row] of Object.entries(dfa.dTrans)){
    const from = keyToName[k];
    if(!trans[from]) trans[from]={};
    for(const a of Object.keys(row)){
      const toKey = row[a];
      trans[from][a] = keyToName[toKey];
    }
  }

  function eq(a,b){ return a.size===b.size && [...a].every(x=>b.has(x)); }
  let P = [];
  const accSet = new Set(accepts);
  const nonAcc = new Set(states.filter(s=>!accSet.has(s)));
  if(accSet.size) P.push(accSet);
  if(nonAcc.size) P.push(nonAcc);
  let W = P.map(s=>new Set(s));

  while(W.length){
    const A = W.pop();
    for(const a of alphabet){
      const X = new Set();
      for(const s of states){
        const row = trans[s]||{};
        const t = row[a];
        if(t && A.has(t)) X.add(s);
      }
      const Pnew = [];
      for(const Y of P){
        const inter = new Set([...Y].filter(v=>X.has(v)));
        const diff  = new Set([...Y].filter(v=>!X.has(v)));
        if(inter.size && diff.size){
          Pnew.push(inter); Pnew.push(diff);
          let found = false;
          for(let i=0;i<W.length;i++){
            if(eq(W[i],Y)){ W.splice(i,1,inter,diff); found=true; break; }
          }
          if(!found){ (inter.size <= diff.size) ? W.push(inter) : W.push(diff); }
        } else {
          Pnew.push(Y);
        }
      }
      P = Pnew;
    }
  }

  const blockId = new Map();
  P.forEach((block, i)=>{ for(const s of block) blockId.set(s, i); });
  const mStates = new Set(P.map((_,i)=>'M'+i));
  const mStart = 'M'+blockId.get(start);
  const mAccepts = new Set();
  for(const a of accepts){ mAccepts.add('M'+blockId.get(a)); }

  const mTrans = {};
  for(const s of states){
    const from = 'M'+blockId.get(s);
    if(!mTrans[from]) mTrans[from]={};
    for(const a of alphabet){
      const t = (trans[s]||{})[a];
      if(!t) continue;
      const to = 'M'+blockId.get(t);
      mTrans[from][a] = to;
    }
  }
  return {states:[...mStates], start:mStart, accepts:[...mAccepts], trans:mTrans, alphabet};
}

/* Utility: visible symbol for labels (show ␠ for space) */
function visibleSym(s){ return s===' ' ? '␠' : s; }

/* Convert NFA to generic renderable structure */
function buildRenderableFromNFA(nfa){
  const nodes = nfa.states.map((s)=>({id:s,label:s,accept:nfa.accepts.has(s)}));
  const edges = [];
  for(const [s,row] of Object.entries(nfa.trans)){
    for(const [a,dests] of Object.entries(row)){
      for(const t of dests) edges.push({from:s, to:t, label:visibleSym(a)});
    }
  }
  if(nfa.eps){
    for(const [s,dests] of Object.entries(nfa.eps)){
      for(const t of dests) edges.push({from:s,to:t,label:'ε'});
    }
  }
  return {nodes, edges, start:nfa.start};
}

/* Convert DFA (subset construction) to renderable */
function buildRenderableFromDFA(dfa){
  const nodes = [];
  const edges = [];
  const seen = new Set();
  for(const [k,name] of Object.entries(dfa.keyToName)){
    if(seen.has(name)) continue;
    seen.add(name);
    const isAcc = dfa.dAccepts.has(k);
    nodes.push({id:name,label:name,accept:isAcc});
  }
  for(const [k,row] of Object.entries(dfa.dTrans)){
    const from = dfa.keyToName[k];
    for(const [a,toKey] of Object.entries(row)){
      const to = dfa.keyToName[toKey];
      edges.push({from, to, label:visibleSym(a)});
    }
  }
  const start = dfa.keyToName[dfa.startKey];
  return {nodes, edges, start};
}

/* Convert Min DFA to renderable */
function buildRenderableFromMIN(min){
  const nodes = min.states.map(s=>({id:s,label:s,accept:min.accepts.includes(s)}));
  const edges = [];
  for(const [s,row] of Object.entries(min.trans)){
    for(const [a,t] of Object.entries(row)){
      edges.push({from:s,to:t,label:visibleSym(a)});
    }
  }
  return {nodes, edges, start:min.start};
}

/* ---------- ENHANCED ACADEMIC-STYLE SVG RENDERER ---------- */
function drawAutomatonSVG(auto, title) {
  const xmlns = "http://www.w3.org/2000/svg";
  const width = Math.max(480, 160 + auto.nodes.length * 180);
  const height = 300;
  const svg = document.createElementNS(xmlns, "svg");
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svg.setAttribute("class", "nfa-svg");
  svg.style.background = "transparent";

  /* Enhanced defs: academic styling */
  const defs = document.createElementNS(xmlns, "defs");

  // Academic arrowhead
  const marker = document.createElementNS(xmlns, "marker");
  marker.setAttribute("id", "arrow");
  marker.setAttribute("markerWidth", "10");
  marker.setAttribute("markerHeight", "10");
  marker.setAttribute("refX", "9");
  marker.setAttribute("refY", "3");
  marker.setAttribute("orient", "auto");
  const tip = document.createElementNS(xmlns, "path");
  tip.setAttribute("d", "M0,0 L0,6 L9,3 z");
  tip.setAttribute("fill", "#5c4838");
  marker.appendChild(tip);
  defs.appendChild(marker);

  // Elegant node shadow
  const shadow = document.createElementNS(xmlns, "filter");
  shadow.setAttribute("id", "nodeShadow");
  shadow.innerHTML = `<feDropShadow dx="0" dy="2" stdDeviation="1.5" flood-color="#000" flood-opacity="0.12"/>`;
  defs.appendChild(shadow);

  // Enhanced glow for animation
  const glow = document.createElementNS(xmlns, "filter");
  glow.setAttribute("id", "activeGlow");
  glow.innerHTML = `
    <feGaussianBlur stdDeviation="4" result="coloredBlur"/>
    <feMerge><feMergeNode in="coloredBlur"/><feMergeNode in="SourceGraphic"/></feMerge>
  `;
  defs.appendChild(glow);

  // Academic label background
  const labelFilter = document.createElementNS(xmlns, "filter");
  labelFilter.setAttribute("id", "labelBG");
  labelFilter.innerHTML = `<feDropShadow dx="0" dy="1" stdDeviation="0.8" flood-color="#000" flood-opacity="0.08"/>`;
  defs.appendChild(labelFilter);

  // Gradient for accept states
  const grad = document.createElementNS(xmlns, "linearGradient");
  grad.setAttribute("id", "acceptGrad");
  grad.setAttribute("x1", "0%"); grad.setAttribute("y1", "0%");
  grad.setAttribute("x2", "100%"); grad.setAttribute("y2", "100%");
  grad.innerHTML = `<stop offset="0%" stop-color="#f0e7df"/><stop offset="100%" stop-color="#e8d9cd"/>`;
  defs.appendChild(grad);

  svg.appendChild(defs);

  // Academic title with subtle styling
  const titleText = document.createElementNS(xmlns, "text");
  titleText.setAttribute("x", 20);
  titleText.setAttribute("y", 28);
  titleText.setAttribute("font-size", "14");
  titleText.setAttribute("font-weight", "600");
  titleText.setAttribute("fill", "#8b7f77");
  titleText.setAttribute("font-family", "Inter, system-ui");
  titleText.textContent = title + " Automaton";
  svg.appendChild(titleText);

  // Node positioning with elegant flow
  const nodes = auto.nodes.slice();
  const positions = {};
  const baseY = height / 2 + 20;
  const startX = 100;
  const gap = Math.max(160, (width - 200) / Math.max(1, nodes.length - 1));
  
  nodes.forEach((nd, i) => {
    // Gentle sine wave for natural flow
    const waveOffset = Math.sin(i * 0.8) * 25;
    positions[nd.id] = {
      x: startX + i * gap,
      y: baseY + waveOffset
    };
  });

  // Enhanced start arrow with academic styling
  const startPos = positions[auto.start];
  if (startPos) {
    const startArrow = document.createElementNS(xmlns, "path");
    startArrow.setAttribute("d", `M 25,${startPos.y} Q 60,${startPos.y - 45} ${startPos.x - 32},${startPos.y}`);
    startArrow.setAttribute("fill", "none");
    startArrow.setAttribute("stroke", "#8b7f77");
    startArrow.setAttribute("stroke-width", "2.5");
    startArrow.setAttribute("stroke-dasharray", "4,2");
    startArrow.setAttribute("marker-end", "url(#arrow)");
    svg.appendChild(startArrow);

    const startLabel = document.createElementNS(xmlns, "text");
    startLabel.setAttribute("x", 28);
    startLabel.setAttribute("y", startPos.y - 15);
    startLabel.setAttribute("font-size", "11");
    startLabel.setAttribute("font-style", "italic");
    startLabel.setAttribute("fill", "#8b7f77");
    startLabel.textContent = "start";
    svg.appendChild(startLabel);
  }

  // Helper for elegant label pills
  function addAcademicLabel(x, y, text) {
    const padX = 8, padY = 4;
    const dummy = document.createElementNS(xmlns, "text");
    dummy.setAttribute("x", x);
    dummy.setAttribute("y", y);
    dummy.setAttribute("font-size", "12");
    dummy.setAttribute("font-weight", "600");
    dummy.textContent = text;
    svg.appendChild(dummy);
    const bbox = dummy.getBBox();
    svg.removeChild(dummy);

    // Label background with academic style
    const bg = document.createElementNS(xmlns, "rect");
    bg.setAttribute("x", bbox.x - padX);
    bg.setAttribute("y", bbox.y - padY);
    bg.setAttribute("width", bbox.width + 2 * padX);
    bg.setAttribute("height", bbox.height + 2 * padY);
    bg.setAttribute("rx", "8");
    bg.setAttribute("fill", "#fffaf6");
    bg.setAttribute("stroke", "#d4c6bc");
    bg.setAttribute("stroke-width", "1");
    bg.setAttribute("filter", "url(#labelBG)");
    svg.appendChild(bg);

    const label = document.createElementNS(xmlns, "text");
    label.setAttribute("x", x);
    label.setAttribute("y", y);
    label.setAttribute("font-size", "12");
    label.setAttribute("font-weight", "600");
    label.setAttribute("text-anchor", "middle");
    label.setAttribute("fill", "#5c4838");
    label.textContent = text;
    svg.appendChild(label);
  }

  // Enhanced edge drawing with academic curves
  function addAcademicEdge(from, to, label, idx = 0) {
    const p1 = positions[from], p2 = positions[to];
    if (!p1 || !p2) return;

    if (from === to) {
      // Elegant self-loop
      const loopSize = 35;
      const cx = p1.x, cy = p1.y;
      const loop = document.createElementNS(xmlns, "path");
      const d = `M ${cx - 5},${cy - 20} C ${cx - 35},${cy - loopSize}, ${cx + 35},${cy - loopSize}, ${cx + 5},${cy - 20}`;
      loop.setAttribute("d", d);
      loop.setAttribute("fill", "none");
      loop.setAttribute("stroke", "#8b7f77");
      loop.setAttribute("stroke-width", "2.2");
      loop.setAttribute("marker-end", "url(#arrow)");
      svg.appendChild(loop);
      svg.__edges.push(loop);
      addAcademicLabel(cx, cy - loopSize - 10, label);
      return;
    }

    // Academic curved edges with intelligent arc placement
    const midX = (p1.x + p2.x) / 2;
    const baseArcHeight = 70;
    const arcLift = baseArcHeight + (idx % 3) * 15;
    const ctrlY = Math.min(p1.y, p2.y) - arcLift;

    const curve = document.createElementNS(xmlns, "path");
    curve.setAttribute("d", `M ${p1.x + 24},${p1.y} Q ${midX},${ctrlY} ${p2.x - 24},${p2.y}`);
    curve.setAttribute("fill", "none");
    curve.setAttribute("stroke", "#8b7f77");
    curve.setAttribute("stroke-width", "2.2");
    curve.setAttribute("marker-end", "url(#arrow)");
    
    // Subtle styling for multiple edges between same nodes
    if (idx > 0) {
      curve.setAttribute("stroke-dasharray", idx === 1 ? "3,3" : "1,3");
    }
    
    svg.appendChild(curve);
    svg.__edges.push(curve);

    addAcademicLabel(midX, ctrlY - 12, label);
  }

  // Initialize edges array
  svg.__edges = [];

  // Draw edges first (so they appear behind nodes)
  const parallelCount = {};
  auto.edges.forEach(e => {
    const key = e.from + "→" + e.to;
    if (!parallelCount[key]) parallelCount[key] = 0;
    addAcademicEdge(e.from, e.to, e.label, parallelCount[key]++);
  });

  // Enhanced node rendering with academic style
  auto.nodes.forEach((nd) => {
    const { x, y } = positions[nd.id];
    const isAccept = nd.accept;
    const nodeRadius = isAccept ? 24 : 22;

    // Outer ring with shadow
    const outer = document.createElementNS(xmlns, "circle");
    outer.setAttribute("cx", x);
    outer.setAttribute("cy", y);
    outer.setAttribute("r", nodeRadius);
    outer.setAttribute("fill", isAccept ? "url(#acceptGrad)" : "#fffaf6");
    outer.setAttribute("stroke", isAccept ? "#8b6a58" : "#8b7f77");
    outer.setAttribute("stroke-width", isAccept ? "2.8" : "2.4");
    outer.setAttribute("filter", "url(#nodeShadow)");
    svg.appendChild(outer);

    // Inner circle for depth
    const inner = document.createElementNS(xmlns, "circle");
    inner.setAttribute("cx", x);
    inner.setAttribute("cy", y);
    inner.setAttribute("r", nodeRadius - 4);
    inner.setAttribute("fill", isAccept ? "url(#acceptGrad)" : "#fffaf6");
    inner.setAttribute("stroke", isAccept ? "#8b6a58" : "#8b7f77");
    inner.setAttribute("stroke-width", "1.5");
    svg.appendChild(inner);

    // Accept state double ring
    if (isAccept) {
      const acceptRing = document.createElementNS(xmlns, "circle");
      acceptRing.setAttribute("cx", x);
      acceptRing.setAttribute("cy", y);
      acceptRing.setAttribute("r", nodeRadius + 6);
      acceptRing.setAttribute("fill", "none");
      acceptRing.setAttribute("stroke", "#8b6a58");
      acceptRing.setAttribute("stroke-width", "2");
      acceptRing.setAttribute("stroke-dasharray", "3,2");
      svg.appendChild(acceptRing);
    }

    // State label with academic typography
    const label = document.createElementNS(xmlns, "text");
    label.setAttribute("x", x);
    label.setAttribute("y", y + 5);
    label.setAttribute("font-size", "13");
    label.setAttribute("font-weight", "600");
    label.setAttribute("text-anchor", "middle");
    label.setAttribute("fill", isAccept ? "#5c4838" : "#8b7f77");
    label.setAttribute("font-family", "Inter, system-ui");
    label.textContent = nd.label;
    svg.appendChild(label);
  });

  // Enhanced pan/zoom with smooth controls
  attachPanZoom(svg);
  
  // Double-click to export with academic filename
  svg.addEventListener('dblclick', () => {
    const safeTitle = (title || 'automaton').replace(/\s+/g, '_').toLowerCase();
    downloadSVG(svg, `${safeTitle}_automaton.svg`);
  });

  return svg;
}

/* Enhanced pan/zoom with smoother interaction */
function attachPanZoom(svg) {
  let isPanning = false, start = null;
  let view = svg.getAttribute('viewBox').split(' ').map(Number);
  if (view.length !== 4) {
    const w = svg.clientWidth || 600, h = svg.clientHeight || 300;
    view = [0, 0, w, h];
    svg.setAttribute('viewBox', view.join(' '));
  }
  let [vx, vy, vw, vh] = view;

  // Smooth zooming
  svg.addEventListener('wheel', (e) => {
    e.preventDefault();
    const zoomIntensity = 0.1;
    const scale = e.deltaY < 0 ? (1 - zoomIntensity) : (1 + zoomIntensity);
    
    const rect = svg.getBoundingClientRect();
    const px = (e.clientX - rect.left) / rect.width;
    const py = (e.clientY - rect.top) / rect.height;
    
    const mx = vx + px * vw;
    const my = vy + py * vh;
    
    vw *= scale;
    vh *= scale;
    vx = mx - px * vw;
    vy = my - py * vh;
    
    svg.setAttribute('viewBox', [vx, vy, vw, vh].join(' '));
  }, { passive: false });

  // Smooth panning
  svg.addEventListener('mousedown', (e) => { 
    isPanning = true; 
    start = [e.clientX, e.clientY, vx, vy];
    svg.style.cursor = 'grabbing';
  });
  
  window.addEventListener('mouseup', () => { 
    isPanning = false; 
    svg.style.cursor = 'grab';
  });
  
  window.addEventListener('mousemove', (e) => {
    if (!isPanning) return;
    
    const rect = svg.getBoundingClientRect();
    const dx = (e.clientX - start[0]) / rect.width * vw;
    const dy = (e.clientY - start[1]) / rect.height * vh;
    
    vx = start[2] - dx;
    vy = start[3] - dy;
    svg.setAttribute('viewBox', [vx, vy, vw, vh].join(' '));
  });

  // Reset view on triple click
  svg.addEventListener('click', e => {
    if (e.detail === 3) {
      const originalView = [0, 0, svg.viewBox.baseVal.width, svg.viewBox.baseVal.height];
      svg.setAttribute('viewBox', originalView.join(' '));
    }
  });

  svg.style.cursor = 'grab';
}

/* Transition tables (HTML) */
function renderTableHTML_fromNFA(nfa){
  const syms = new Set();
  for(const s in nfa.trans){ for(const a in nfa.trans[s]) syms.add(a); }
  const headers = ['State', ...[...syms]];
  let html = '<div style="padding:10px 10px 0"><b>NFA</b></div><div class="table-wrap"><table><thead><tr>';
  headers.forEach(h=> html += '<th>'+h+'</th>'); html += '</tr></thead><tbody>';
  for(const s of nfa.states){
    html += '<tr><td>'+s+(s===nfa.start?' (→)':'')+(nfa.accepts.has(s)?' (★)':'')+'</td>';
    for(const a of syms){
      const dests = (nfa.trans[s]&&nfa.trans[s][a]) ? [...nfa.trans[s][a]].join(',') : '—';
      html += '<td>'+dests+'</td>';
    }
    html += '</tr>';
  }
  html += '</tbody></table></div>';
  return html;
}
function renderTableHTML_fromDFA(dfa){
  const syms = dfa.alphabet;
  let html = '<div style="padding:10px 10px 0"><b>DFA (subset construction)</b></div><div class="table-wrap"><table><thead><tr><th>State</th>';
  syms.forEach(a=> html += '<th>'+visibleSym(a)+'</th>'); html += '</tr></thead><tbody>';
  for(const k in dfa.keyToName){
    const name = dfa.keyToName[k];
    const isStart = (k===dfa.startKey);
    const isAcc = dfa.dAccepts.has(k);
    html += '<tr><td>'+name+(isStart?' (→)':'')+(isAcc?' (★)':'')+'</td>';
    for(const a of syms){
      const toKey = (dfa.dTrans[k]||{})[a];
      html += '<td>'+(toKey ? dfa.keyToName[toKey] : '—')+'</td>';
    }
    html += '</tr>';
  }
  html += '</tbody></table></div>';
  return html;
}
function renderTableHTML_fromMIN(min){
  const syms = min.alphabet;
  let html = '<div style="padding:10px 10px 0"><b>Minimized DFA (Hopcroft)</b></div><div class="table-wrap"><table><thead><tr><th>State</th>';
  syms.forEach(a=> html += '<th>'+visibleSym(a)+'</th>'); html += '</tr></thead><tbody>';
  for(const s of min.states){
    const isStart = (s===min.start);
    const isAcc = min.accepts.includes(s);
    html += '<tr><td>'+s+(isStart?' (→)':'')+(isAcc?' (★)':'')+'</td>';
    for(const a of syms){
      html += '<td>'+((min.trans[s]||{})[a] || '—')+'</td>';
    }
    html += '</tr>';
  }
  html += '</tbody></table></div>';
  return html;
}

/* Render chosen automaton (NFA/DFA/Min) for a token */
function renderAutomaton(btn, mode){
  const row = btn.closest('.nfa-row');
  const container = row.parentElement; // .nfa-block
  const token = row.querySelector('.nfa-container').getAttribute('data-token');

  const svgHost = row.querySelector('.nfa-container');
  const tableHost = container.parentElement.querySelector('.table-wrap');
  tableHost.style.display = 'none';
  tableHost.innerHTML = '';

  const nfa = buildLiteralNFA(token);
  let auto = null;
  let type = '';
  if(mode === 'NFA'){
    auto = buildRenderableFromNFA(nfa); type = 'NFA';
  } else if(mode === 'DFA'){
    const dfa = nfaToDfa(nfa, token);
    auto = buildRenderableFromDFA(dfa); type = 'DFA';
  } else if(mode === 'MIN'){
    const dfa = nfaToDfa(nfa, token);
    const min = minimizeDfa(dfa);
    auto = buildRenderableFromMIN(min); type = 'Min DFA';
  }

  svgHost.innerHTML = '';
  const svg = drawAutomatonSVG(auto, type);
  svgHost.appendChild(svg);
}

/* Show/hide transition tables for all three forms */
function toggleTable(btn){
  const row = btn.closest('.nfa-row');
  const token = row.querySelector('.nfa-container').getAttribute('data-token');
  const block = row.parentElement;
  const tableWrap = block.parentElement.querySelector('.table-wrap');

  const nfa = buildLiteralNFA(token);
  const dfa = nfaToDfa(nfa, token);
  const min = minimizeDfa(dfa);

  const html = []
  html.push('<div style="padding:10px"><b>Transition Tables</b></div>');
  html.push(renderTableHTML_fromNFA(nfa));
  html.push(renderTableHTML_fromDFA(dfa));
  html.push(renderTableHTML_fromMIN(min));
  tableWrap.innerHTML = html.join('');
  tableWrap.style.display = (tableWrap.style.display==='none' ? 'block':'none');
}

/* Animation: glow along path (220ms per step) */
function animateToken(btn){
  const row = btn.closest('.nfa-row');
  const svgHost = row.querySelector('.nfa-container');
  const token = svgHost.getAttribute('data-token');

  renderAutomaton(btn, 'NFA'); // fresh SVG
  const svg = svgHost.querySelector('svg');
  if(!svg) return;

  const edges = svg.__edges || [...svg.querySelectorAll('path')].filter(p=>p.getAttribute('marker-end'));
  // pick inner circles only (every node has two circles; inner is the second one added)
  const allCircles = [...svg.querySelectorAll('circle')];
  const nodes = allCircles.filter((_,i)=> i%2===1);

  let step = 0, total = nodes.length;
  function tick(){
    nodes.forEach(n=>{
      n.setAttribute('filter','none');
      n.setAttribute('fill','#fffaf6');
      n.setAttribute('stroke','#8b7f77');
      n.setAttribute('stroke-width','2.2');
    });
    edges.forEach(e=>{
      e.setAttribute('stroke','#8b7f77');
      e.setAttribute('stroke-width','2');
      e.setAttribute('filter','none');
    });

    for(let i=0;i<=step && i<nodes.length;i++){
      nodes[i].setAttribute('fill','#f0e7df');
      nodes[i].setAttribute('stroke','#8b6a58');
      nodes[i].setAttribute('stroke-width','2.6');
      nodes[i].setAttribute('filter','url(#activeGlow)');
    }
    for(let j=0;j<step && j<edges.length;j++){
      edges[j].setAttribute('stroke','#8b6a58');
      edges[j].setAttribute('stroke-width','3');
      edges[j].setAttribute('filter','url(#activeGlow)');
    }

    step++;
    if(step <= total) setTimeout(tick, (window.IUD_SPEED||220));
  }
  tick();
}

/* Pan/Zoom and Export helpers */
function attachPanZoom(svg){
  let isPanning = false, start = null;
  let view = svg.getAttribute('viewBox').split(' ').map(Number);
  if(view.length !== 4) {
    const w = svg.clientWidth || 600, h = svg.clientHeight || 300;
    view = [0,0,w,h];
    svg.setAttribute('viewBox', view.join(' '));
  }
  let [vx,vy,vw,vh] = view;

  svg.addEventListener('wheel', (e)=>{
    e.preventDefault();
    const scale = (e.deltaY < 0 ? 0.9 : 1.1) * (e.ctrlKey ? 1.02 : 1);
    const rect = svg.getBoundingClientRect();
    const px = (e.clientX - rect.left) / rect.width;
    const py = (e.clientY - rect.top)  / rect.height;
    const mx = vx + px*vw;
    const my = vy + py*vh;
    vw *= scale; vh *= scale;
    vx = mx - px*vw; vy = my - py*vh;
    svg.setAttribute('viewBox', [vx,vy,vw,vh].join(' '));
  }, {passive:false});

  svg.addEventListener('mousedown', (e)=>{ isPanning=true; start=[e.clientX,e.clientY,vx,vy]; });
  window.addEventListener('mouseup', ()=> isPanning=false);
  window.addEventListener('mousemove', (e)=>{
    if(!isPanning) return;
    const rect = svg.getBoundingClientRect();
    const dx = (e.clientX - start[0]) / rect.width  * vw;
    const dy = (e.clientY - start[1]) / rect.height * vh;
    vx = start[2] - dx; vy = start[3] - dy;
    svg.setAttribute('viewBox', [vx,vy,vw,vh].join(' '));
  });

  svg.addEventListener('click', e => { if(e.detail===3) svg.setAttribute('viewBox', '0 0 '+svg.viewBox.baseVal.width+' '+svg.viewBox.baseVal.height); });
}

function downloadSVG(svg, filename="automaton.svg"){
  const s = new XMLSerializer().serializeToString(svg);
  const blob = new Blob([s], {type:'image/svg+xml'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href), 1000);
}

/* On load: render NFA previews + animate score bars */
window.addEventListener('load', ()=>{
  document.querySelectorAll('.nfa-container').forEach((c,i)=>{
    setTimeout(()=>{
      const tok=c.getAttribute('data-token')||'';
      if(tok){ const nfa = buildLiteralNFA(tok); const auto = buildRenderableFromNFA(nfa); c.innerHTML=''; c.appendChild(drawAutomatonSVG(auto,'NFA')); }
    }, 60*i);
  });
  document.querySelectorAll('.card .scorefill').forEach((fill)=>{
    const target = fill.style.width || '0%';
    fill.style.width='0%'; requestAnimationFrame(()=>{ fill.style.width=target; });
  });
});
</script>
</body>
</html>
'''

# ---------- Routes ----------
@app.route("/", methods=["GET", "POST"])
def home():
    entries = []
    stats = {"safe":0, "suspicious":0, "malicious":0}
    urls = ""
    if request.method == "POST":
        urls = request.form.get("urls","")
        lines = [l.strip() for l in urls.splitlines() if l.strip()]
        for line in lines:
            rec = analyze_url(line)
            entries.append(rec)
            if rec["threat"] == "Safe":
                stats["safe"] += 1
            elif rec["threat"] == "Suspicious":
                stats["suspicious"] += 1
            else:
                stats["malicious"] += 1
    return render_template_string(HTML, entries=entries, stats=stats, urls=urls)

if __name__ == "__main__":
    print("🚀 URL Detector — Automata Lab Mode: http://127.0.0.1:5000")
    app.run(debug=True)