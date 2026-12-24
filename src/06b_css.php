/* ============================================================================
 *  PRESENTATION — professional dark enterprise theme
 *  All styling is embedded; no external fonts, images or stylesheets.
 * ==========================================================================*/

function naab_css()
{
    return <<<'CSS'
*,*::before,*::after{box-sizing:border-box}
:root{
  color-scheme:dark;
  --font:"Segoe UI",Tahoma,Roboto,"Helvetica Neue",Arial,sans-serif;
  --bg:#10141c;--bg-2:#151b26;--card:#1b2330;--elev:#222d3b;--line:#303b4a;--line-soft:#27313f;
  --text:#edf1f7;--muted:#a1acbd;--dim:#8fa0b5;
  --accent:#648ff0;--accent-2:#46b8c5;--accent-soft:rgba(100,143,240,.13);--accent-line:rgba(100,143,240,.35);
  --good:#35b982;--good-bg:rgba(53,185,130,.12);--good-line:rgba(53,185,130,.32);
  --warn:#e9ac4b;--warn-bg:rgba(233,172,75,.12);--warn-line:rgba(233,172,75,.32);
  --crit:#e56870;--crit-bg:rgba(229,104,112,.12);--crit-line:rgba(229,104,112,.34);
  --info:#7aa2f7;--info-bg:rgba(100,143,240,.12);--info-line:rgba(100,143,240,.30);
  --unk:#93a1b5;--unk-bg:rgba(147,161,181,.10);--unk-line:rgba(147,161,181,.25);
  --radius:14px;--shadow:0 1px 2px rgba(0,0,0,.25),0 16px 40px -30px rgba(0,0,0,.8);
}
html{-webkit-text-size-adjust:100%;scroll-behavior:smooth;scroll-padding-top:132px}
body{margin:0;background:var(--bg);color:var(--text);font-family:var(--font);font-size:14.5px;line-height:1.55}
h1,h2,h3,h4{margin:0;line-height:1.3;font-weight:650}
a{color:var(--accent)}
button{font:inherit;color:inherit}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:6px}
::selection{background:rgba(100,143,240,.28)}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
.skip{position:absolute;inset-inline-start:12px;top:-60px;z-index:100;background:var(--elev);color:var(--text);padding:8px 14px;border-radius:0 0 10px 10px;text-decoration:none;border:1px solid var(--line);transition:top .15s}
.skip:focus{top:0}
.icon{width:17px;height:17px;flex:none;display:inline-block;vertical-align:-3px}
/* ---------- top bar ---------- */
.topbar{position:sticky;top:0;z-index:50;background:rgba(16,20,28,.92);backdrop-filter:blur(12px);border-bottom:1px solid var(--line)}
.topbar-in{box-sizing:border-box;max-width:1560px;margin:0 auto;display:flex;align-items:center;gap:12px;padding:9px 20px;min-height:64px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:10px;min-width:0}
.brand-mark{width:38px;height:38px;border-radius:11px;background:linear-gradient(145deg,#1d2a42,#121927);display:grid;place-items:center;box-shadow:inset 0 1px 0 rgba(255,255,255,.08),0 4px 12px -6px rgba(0,0,0,.6);border:1px solid rgba(100,143,240,.32);flex:none}
.brand-mark .naab-logo{width:24px;height:18px;display:block}
.brand-name{font-weight:700;font-size:15px;letter-spacing:.2px;white-space:nowrap}
.brand-sub{font-size:11px;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:340px}
.top-actions{margin-inline-start:auto;display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.inline{display:inline-flex;margin:0}
.btn{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line);background:var(--card);border-radius:9px;padding:6px 10px;font-size:12.5px;font-weight:600;color:#dbe3ee;cursor:pointer;text-decoration:none;transition:background .15s,border-color .15s,transform .1s;white-space:nowrap}
.btn:hover{background:var(--elev);border-color:#3d4b5e}
.btn:active{transform:translateY(1px)}
.btn-primary{background:#4168c8;border-color:#4168c8;color:#fff}
.btn-primary:hover{background:#3a5fb8;border-color:#3a5fb8}
.btn-quiet{border-color:transparent;background:transparent;color:var(--muted)}
.btn-quiet:hover{background:var(--elev);color:var(--text)}
#copy-report.ok{color:var(--good);border-color:var(--good-line)}
#copy-report.copy-failed{color:#ffb3b8;border-color:var(--crit-line)}
/* ---------- shell ---------- */
.shell{max-width:1560px;margin:0 auto;display:grid;grid-template-columns:264px minmax(0,1fr);gap:18px;padding:18px 20px 42px;align-items:start}
.shell>*{min-width:0}
.sidebar{position:sticky;top:73px;max-height:calc(100vh - 91px);overflow:auto;background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:12px;box-shadow:var(--shadow);scrollbar-width:thin}
.side-title{font-size:10.5px;letter-spacing:.12em;text-transform:uppercase;color:var(--dim);font-weight:700;padding:4px 8px 8px}
.nav{display:flex;flex-direction:column;gap:2px}
.nav a{display:flex;align-items:center;gap:9px;padding:7px 9px;border-radius:9px;color:#c3ccda;text-decoration:none;font-size:13px;font-weight:500;transition:background .12s,color .12s}
.nav a:hover{background:var(--elev);color:var(--text)}
.nav a.active{background:var(--accent-soft);color:#cfdcff;font-weight:700}
.nav a .icon{color:#8996a8;width:16px;height:16px}
.nav a.active .icon{color:#a8c0ff}
.nav-sep{border-top:1px solid var(--line-soft);margin:8px 4px;padding-top:6px}
.nav-dot{margin-inline-start:auto;width:7px;height:7px;border-radius:50%;background:#5d6a7d;flex:none}
.nav-dot.critical{background:var(--crit)}
.nav-dot.warning{background:var(--warn)}
.nav-dot.good{background:var(--good)}
.side-foot{border-top:1px solid var(--line-soft);margin-top:10px;padding:10px 8px 2px;font-size:11px;color:var(--dim);display:flex;flex-direction:column;gap:3px}
.main{min-width:0}
/* ---------- hero ---------- */
.hero{position:relative;overflow:hidden;border-radius:16px;padding:22px 24px 20px;background:linear-gradient(135deg,#1a2436 0%,#161e2c 55%,#192231 100%);color:var(--text);border:1px solid #34445a;box-shadow:var(--shadow)}
.hero:before{content:"";position:absolute;inset-inline-start:0;top:0;bottom:0;width:3px;background:linear-gradient(180deg,var(--accent),var(--accent-2));opacity:.85}
.hero h1,.hero-h1{font-size:23px;font-weight:700;letter-spacing:.2px;display:flex;align-items:center;gap:9px}
.hero-meta{margin-top:6px;font-size:12.5px;color:var(--muted);display:flex;gap:14px;flex-wrap:wrap}
.hero-meta span{display:inline-flex;align-items:center;gap:5px}
.hero-meta .icon{width:14px;height:14px}
.hero-note{margin-top:8px;font-size:11.5px;color:var(--dim);max-width:900px}
.stats{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:9px;margin-top:16px}
.stat{background:rgba(255,255,255,.035);border:1px solid #344154;border-radius:11px;padding:9px 12px}
.stat b{display:block;font-size:21px;line-height:1.2;font-variant-numeric:tabular-nums}
.stat span{font-size:11px;color:var(--muted);display:flex;align-items:center;gap:5px}
.stat i{width:6px;height:6px;border-radius:50%;background:#8090a5;font-style:normal}
.stat.good i{background:var(--good)}.stat.warning i{background:var(--warn)}.stat.critical i{background:var(--crit)}.stat.unknown i{background:#8090a5}
/* ---------- toolbar ---------- */
.toolbar{position:sticky;top:65px;z-index:30;display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:10px 2px;margin-top:14px;background:rgba(16,20,28,.94);backdrop-filter:blur(8px);border-bottom:1px solid var(--line)}
.search:focus-within{outline:2px solid var(--accent);outline-offset:2px}
.search{flex:1 1 240px;display:flex;align-items:center;gap:8px;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:7px 11px;min-width:190px}
.search .icon{color:#8a99ad}
.search input{border:0;outline:0;flex:1;font:inherit;font-size:13.5px;background:transparent;color:var(--text);min-width:0}
.search input::placeholder{color:#8a99ad}
.toggle{display:inline-flex;align-items:center;gap:6px;font-size:12.5px;color:#c3ccda;background:var(--card);border:1px solid var(--line);border-radius:9px;padding:7px 10px;cursor:pointer;user-select:none}
.toggle input{margin:0;accent-color:var(--accent)}
.result-count{font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums}
/* ---------- sections ---------- */
.section{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);margin-top:16px;box-shadow:var(--shadow);overflow:hidden;scroll-margin-top:126px}
.section-head{border-bottom:1px solid var(--line);background:#1d2634;transition:border-color .15s}
.sec-heading{margin:0;font-size:inherit;font-weight:inherit;line-height:inherit}
.section-toggle{width:100%;display:flex;align-items:center;gap:11px;padding:14px 18px;border:0;background:transparent;text-align:start;color:inherit;transition:background .15s}
button.section-toggle{cursor:pointer}
.section-toggle:hover{background:rgba(100,143,240,.06)}
.section-toggle:focus-visible{outline-offset:-2px}
.sec-icon{width:34px;height:34px;border-radius:10px;background:var(--accent-soft);color:#a9c1ff;display:grid;place-items:center;flex:none;border:1px solid var(--accent-line)}
.sec-icon .icon{width:18px;height:18px}
.sec-title{font-size:15.5px;font-weight:700;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.head-meta{margin-inline-start:auto;display:flex;gap:5px;align-items:center;flex-wrap:wrap}
.sec-chevron{display:inline-flex;align-items:center;justify-content:center;width:24px;height:24px;border-radius:7px;color:var(--muted);flex:none;transition:transform .18s ease,color .15s}
.sec-chevron .icon{width:16px;height:16px;vertical-align:0}
.section-toggle[aria-expanded="true"] .sec-chevron{transform:rotate(180deg);color:var(--text)}
.has-js .section.is-collapsed .section-head{border-bottom-color:transparent}
.has-js .section.is-collapsed .section-body{display:none}
html:not(.has-js) #toggle-sections,html:not(.has-js) #expand-all,html:not(.has-js) .js-only{display:none}
/* No-JS: sections stay expanded under plain headings (the toggle button
   is created by JS), and JS-only password toggles / strength meters on
   auth and settings pages are hidden instead of sitting there dead. */
html:not(.has-js) .sec-chevron{display:none}
html:not(.has-js) .pw-toggle,html:not(.has-js) .strength{display:none}
@media screen{[hidden]{display:none!important}}
.print-head .section-head-static{display:flex;align-items:center;gap:11px;padding:12px 16px}
.count-pill{font-size:11px;font-weight:700;border-radius:999px;padding:2px 8px;border:1px solid var(--line);color:var(--muted);background:var(--bg-2);white-space:nowrap}
.count-pill.critical{color:#ffb3b8;background:var(--crit-bg);border-color:var(--crit-line)}
.count-pill.warning{color:#f3cd8a;background:var(--warn-bg);border-color:var(--warn-line)}
.metric-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:9px;padding:14px 18px 4px}
.metric{position:relative;background:var(--bg-2);border:1px solid var(--line-soft);border-radius:10px;padding:10px 11px;min-width:0;border-inline-start:2px solid #4b5a70}
.metric[data-status="good"]{border-inline-start-color:var(--good)}
.metric[data-status="warning"]{border-inline-start-color:var(--warn)}
.metric[data-status="critical"]{border-inline-start-color:var(--crit)}
.metric-label{display:block;font-size:10.8px;color:var(--muted);letter-spacing:.03em;text-transform:uppercase;font-weight:650;margin-bottom:3px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.metric-value{display:block;font-size:15px;font-weight:650;font-variant-numeric:tabular-nums;word-break:break-word;unicode-bidi:plaintext;line-height:1.35}
.metric-progress{display:flex;align-items:center;gap:6px;margin-top:5px}
.metric-progress progress{width:100%;height:5px}
.group{padding:13px 18px 6px}
.group+.group{border-top:1px dashed var(--line-soft)}
.group h3,.group h2{font-size:11px;text-transform:uppercase;letter-spacing:.1em;color:var(--dim);margin:2px 0 6px;font-weight:700}
.group-note{unicode-bidi:plaintext;font-size:11.5px;color:var(--muted);margin:2px 0 8px;display:flex;gap:6px;align-items:flex-start}
.group-note .icon{width:13px;height:13px;margin-top:2px;color:var(--dim)}
/* ---------- key/value tables ---------- */
table.kv{width:100%;border-collapse:collapse;font-size:13.4px}
table.kv th,table.kv td{padding:8px 9px;text-align:start;vertical-align:top;border-bottom:1px solid var(--line-soft)}
table.kv tr:last-child th,table.kv tr:last-child td{border-bottom:0}
table.kv th{font-weight:600;width:31%;color:#d7dfeb;font-size:12.9px}
table.kv td{color:#dfe6f0}
.k-desc{display:block;font-weight:400;font-size:11.4px;color:var(--muted);margin-top:2px;line-height:1.45}
.vline{display:flex;align-items:flex-start;gap:7px;flex-wrap:wrap}
.val{font-variant-numeric:tabular-nums;word-break:break-word;unicode-bidi:plaintext;font-weight:500}
.v-null{color:var(--dim);font-weight:400}
.copy{border:1px solid transparent;background:transparent;color:#7f8fa5;padding:1px;border-radius:6px;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;min-width:24px;min-height:24px;line-height:1}
.copy:hover{color:#bcd0ff;background:var(--accent-soft);border-color:var(--accent-line)}
.copy .icon{width:13px;height:13px}
.copy.ok{color:var(--good)}
.meta-line{display:block;font-size:11.2px;color:var(--dim);margin-top:3px}
.rec{margin-top:6px;font-size:11.8px;color:#f0cd92;background:var(--warn-bg);border:1px solid var(--warn-line);padding:5px 8px;border-radius:7px;display:flex;gap:6px;align-items:flex-start}
.rec .icon{width:13px;height:13px;margin-top:2px;flex:none}
progress{width:min(210px,100%);height:7px;border:0;border-radius:999px;appearance:none;-webkit-appearance:none;background:#2a3545;vertical-align:middle}
progress::-webkit-progress-bar{background:#2a3545;border-radius:999px}
progress::-webkit-progress-value{background:linear-gradient(90deg,#5b84e8,#46b8c5);border-radius:999px}
progress::-moz-progress-bar{background:#5b84e8;border-radius:999px}
.pct{font-size:11.5px;color:var(--muted);font-variant-numeric:tabular-nums}
/* ---------- badges ---------- */
.badge{display:inline-flex;align-items:center;gap:5px;padding:2px 8px;border-radius:999px;font-size:11.3px;font-weight:700;white-space:nowrap;border:1px solid transparent;line-height:1.7}
.badge::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor;flex:none}
.badge.good{color:#7fe0b4;background:var(--good-bg);border-color:var(--good-line)}
.badge.warning{color:#f3cd8a;background:var(--warn-bg);border-color:var(--warn-line)}
.badge.critical{color:#ffb3b8;background:var(--crit-bg);border-color:var(--crit-line)}
.badge.info{color:#b9ccff;background:var(--info-bg);border-color:var(--info-line)}
.badge.unknown{color:#c0cad8;background:var(--unk-bg);border-color:var(--unk-line)}
/* ---------- details ---------- */
details.det{margin-top:5px}
details.det>summary{display:inline-flex;align-items:center;gap:5px;cursor:pointer;font-size:11.6px;color:#a9c1ff;font-weight:600;list-style:none;padding:5px 2px}
details.det>summary::-webkit-details-marker{display:none}
details.det>summary .icon{width:12px;height:12px;transition:transform .15s}
details.det[open]>summary .icon{transform:rotate(180deg)}
.det-body{margin-top:6px;border:1px solid var(--line);border-radius:8px;background:var(--bg-2);padding:7px 9px;font-size:11.8px}
.det-row{display:flex;flex-wrap:wrap;gap:8px;padding:2px 0;border-bottom:1px dotted var(--line-soft)}
.det-row:last-child{border-bottom:0}
.det-row b{font-weight:600;color:#b7c2d2;flex:none;min-width:110px}
.det-row span{word-break:break-word;unicode-bidi:plaintext;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.2px}
/* ---------- data tables ---------- */
.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:10px;margin-top:6px;-webkit-overflow-scrolling:touch}
table.grid{width:100%;border-collapse:collapse;font-size:12.4px;min-width:520px}
table.grid thead th{background:#18212d;color:#b9c6d8;text-align:start;padding:7px 10px;border-bottom:1px solid var(--line);font-weight:700;font-size:11px;letter-spacing:.04em;white-space:nowrap}
table.grid td{padding:7px 10px;border-bottom:1px solid var(--line-soft);vertical-align:top;unicode-bidi:plaintext;word-break:break-word}
table.grid tbody tr:last-child td{border-bottom:0}
table.grid tbody tr:hover{background:rgba(100,143,240,.06)}
table.grid .badge{font-size:10.8px}
table.grid .rec{margin-top:5px;max-width:380px}
table.grid details.det{margin-top:4px;max-width:380px}
.ini-name{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.6px;font-weight:700;unicode-bidi:plaintext}
.ini-desc{display:block;font-size:10.8px;color:var(--muted);margin-top:2px;max-width:360px;font-weight:400;line-height:1.45}
.overridden{font-size:10px;color:#f3cd8a;background:var(--warn-bg);border:1px solid var(--warn-line);border-radius:5px;padding:0 4px;margin-inline-start:5px;white-space:nowrap}
.empty{color:var(--muted);font-size:12.5px;padding:10px 2px}
/* ---------- notes ---------- */
.notes{display:flex;gap:8px;align-items:flex-start;padding:10px 18px;background:#171f2b;border-top:1px solid var(--line);font-size:11.6px;color:var(--muted)}
.notes .icon{width:14px;height:14px;color:var(--dim);margin-top:1px}
.notes p{margin:0}
/* ---------- print header ---------- */
.print-head{display:none}
.progress-line{display:flex;align-items:center;gap:7px;margin-top:5px;flex-wrap:wrap}
.code-label{font-size:12.5px;margin:10px 0 4px}
.print-view .print-head{display:block;padding:4px 2px;margin-bottom:8px}
.print-shell{display:block!important;max-width:none;padding:0}
.layout-noscript{margin-top:12px;padding:9px 12px;border-radius:9px;background:var(--warn-bg);border:1px solid var(--warn-line);font-size:12px;color:#f3cd8a}
/* ---------- auth ---------- */
.auth-body{min-height:100vh;display:grid;place-items:center;padding:22px;background:radial-gradient(900px 500px at 18% -10%,#1c2a45 0%,#10141c 58%,#0c1017 100%)}
.auth-wrap{width:100%;max-width:470px}
.auth-card{background:var(--card);border-radius:16px;padding:26px;box-shadow:0 40px 80px -40px rgba(0,0,0,.85);border:1px solid var(--line)}
.auth-brand{display:flex;align-items:center;gap:11px;margin-bottom:18px}
.auth-brand .brand-mark{width:42px;height:42px}
.auth-brand h1{font-size:17px}
.auth-brand p{margin:2px 0 0;font-size:11.5px;color:var(--muted)}
.auth-card h2{font-size:19px;margin-bottom:4px}
.auth-sub{font-size:12.5px;color:var(--muted);margin:0 0 16px}
.field{margin-bottom:12px}
.field label{display:block;font-size:12px;font-weight:700;margin-bottom:5px;color:#cbd5e3}
.field input[type=password],.field input[type=text],.field input[type=number],.field select,.field textarea{width:100%;padding:10px 12px;border:1px solid #3a4556;border-radius:10px;font:inherit;font-size:14px;background:#141b26;color:var(--text)}
.field textarea{min-height:88px;resize:vertical;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;line-height:1.6}
.field textarea[dir="ltr"],.field input[type=number]{direction:ltr;text-align:start}
.field select{appearance:none;background-image:none}
.field select option{background:#141b26;color:var(--text)}
.field input::placeholder,.field textarea::placeholder{color:#8a99ad}
.field input:focus,.field select:focus,.field textarea:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(100,143,240,.16)}
.pw-wrap{position:relative;display:flex;align-items:center}
.pw-wrap input{padding-inline-end:64px}
.pw-toggle{position:absolute;inset-inline-end:6px;border:1px solid transparent;background:transparent;color:var(--muted);font-size:11.5px;font-weight:700;border-radius:7px;padding:5px 8px;cursor:pointer}
.pw-toggle:hover{color:var(--text);background:var(--elev)}
.field-hint{font-size:11.5px;color:var(--dim);margin:-4px 0 12px}
.field-row{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.strength{display:flex;align-items:center;gap:8px;margin:2px 0 10px}
.strength-track{flex:1;height:5px;border-radius:999px;background:#2a3545;overflow:hidden}
.strength-track i{display:block;height:100%;width:0;background:var(--crit);border-radius:999px;transition:width .2s,background .2s}
.strength.score-1 .strength-track i{width:25%;background:var(--crit)}
.strength.score-2 .strength-track i{width:50%;background:var(--warn)}
.strength.score-3 .strength-track i{width:75%;background:var(--warn)}
.strength.score-4 .strength-track i{width:100%;background:var(--good)}
.strength-text{font-size:11px;color:var(--muted);min-width:64px;text-align:end}
.auth-btn{width:100%;justify-content:center;padding:10px 14px;font-size:14px;border-radius:10px}
.alert{display:flex;gap:8px;align-items:flex-start;font-size:12.5px;border-radius:9px;padding:9px 11px;margin-bottom:14px;border:1px solid}
.alert.error{background:var(--crit-bg);border-color:var(--crit-line);color:#ffc2c6}
.alert.warn{background:var(--warn-bg);border-color:var(--warn-line);color:#f6d49a}
.alert.info{background:var(--info-bg);border-color:var(--info-line);color:#c4d4ff}
.alert.ok{background:var(--good-bg);border-color:var(--good-line);color:#a8ecc9}
.alert .icon{width:15px;height:15px;margin-top:1px;flex:none}
.auth-foot{margin-top:14px;font-size:11.5px;color:var(--muted);line-height:1.6}
.auth-notes{margin-top:12px;font-size:11.5px;color:var(--muted);line-height:1.7}
.auth-notes li{margin-bottom:4px}
.auth-notes ul{padding-inline-start:18px;margin:6px 0}
.recovery{margin-top:14px;border-top:1px solid var(--line-soft);padding-top:10px;font-size:11.8px;color:var(--muted)}
.recovery summary{cursor:pointer;color:#a9c1ff;font-weight:600;font-size:12px}
.recovery ol{margin:8px 0 0;padding-inline-start:18px;line-height:1.7}
.recovery code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#dbe6f7;background:var(--bg-2);padding:1px 5px;border-radius:4px;unicode-bidi:plaintext}
/* ---------- settings ---------- */
.settings-shell{max-width:980px;margin:0 auto;padding:26px 20px 50px}
.settings-head{margin-bottom:16px}
.settings-head h1{font-size:24px;display:flex;align-items:center;gap:9px}
.settings-sub{color:var(--muted);font-size:13px;margin:5px 0 0;max-width:760px}
.settings-card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:18px 18px 6px;margin-top:14px;box-shadow:var(--shadow)}
.settings-card h2{font-size:15px;display:flex;align-items:center;gap:8px;margin-bottom:3px}
.settings-card .card-desc{font-size:12px;color:var(--muted);margin:0 0 13px}
.settings-card .field:last-child{margin-bottom:14px}
.settings-grid{display:grid;grid-template-columns:1fr 1fr;gap:0 16px}
.settings-actions{display:flex;justify-content:flex-end;gap:8px;padding:2px 0 16px}
.switch{display:flex;align-items:flex-start;gap:10px;padding:9px 0;border-bottom:1px solid var(--line-soft)}
.switch:last-of-type{border-bottom:0}
.switch input{margin:4px 0 0;width:16px;height:16px;accent-color:var(--accent);flex:none}
.switch label{font-size:13px;font-weight:600;color:#dbe3ee;cursor:pointer}
.switch .switch-help{display:block;font-size:11.5px;color:var(--muted);font-weight:400;margin-top:2px;line-height:1.5}
.note-box{margin:10px 0 12px;padding:9px 11px;border:1px solid var(--warn-line);background:var(--warn-bg);border-radius:8px;font-size:11.8px;color:#f3cd8a;display:flex;gap:7px;align-items:flex-start}
.note-box .icon{width:14px;height:14px;margin-top:1px;flex:none}
.storage-list{display:grid;grid-template-columns:180px minmax(0,1fr);gap:4px 12px;font-size:12.5px;margin:0 0 14px}
.storage-list dt{color:var(--muted)}
.storage-list dd{margin:0;word-break:break-word;unicode-bidi:plaintext}
.settings-card .btn{margin-bottom:14px}
/* ---------- footer ---------- */
.page-foot{max-width:1560px;margin:0 auto;padding:8px 20px 26px;color:var(--dim);font-size:11.5px;display:flex;gap:12px;justify-content:space-between;align-items:center;flex-wrap:wrap}
.page-foot a,.auth-foot a{color:var(--muted);text-decoration:none;border-bottom:1px dotted rgba(161,172,189,.35);transition:color .15s,border-color .15s}
.page-foot a:hover,.auth-foot a:hover{color:var(--accent);border-bottom-color:var(--accent)}
.foot-links{display:inline-flex;align-items:center;gap:10px;flex-wrap:wrap}
/* ---------- responsive ---------- */
/* Icon-only topbar from 1240px down: with labelled buttons the topbar
   wraps to two rows well above the single-column shell breakpoint
   (around 1121-1170px) and would cover the sticky toolbar. */
@media (max-width:1240px){
  .brand-sub{display:none}
  .top-actions{gap:6px}
  .top-actions .btn{padding:8px}
  .top-actions .btn .lbl{display:none}
}
@media (max-width:1120px){
  .shell{grid-template-columns:minmax(0,1fr);padding:14px 14px 30px;gap:10px}
  .sidebar{position:static;max-height:none;padding:9px;overflow:visible}
  .side-title{display:none}
  .nav{flex-direction:row;overflow-x:auto;gap:4px;padding-bottom:2px;scrollbar-width:thin}
  .nav a{white-space:nowrap;padding:6px 9px;font-size:12px}
  .nav-sep{border:0;margin:0;padding:0;display:contents}
  .nav-dot{display:none}
  .side-foot{display:none}
  .hero{border-radius:14px;padding:18px}
  .hero h1,.hero-h1{font-size:20px}
  .toolbar{top:65px}
}
@media (max-width:860px){
  .stats{grid-template-columns:repeat(3,minmax(0,1fr))}
  .metric-grid{grid-template-columns:repeat(2,minmax(0,1fr));padding:12px 14px 2px}
  .stat b{font-size:19px}
  .topbar-in{padding:8px 12px;gap:8px;min-height:58px}
  .toolbar{top:59px}
  /* The sticky toolbar wraps to two rows at this width; anchor jumps
     must clear topbar + wrapped toolbar, not just the topbar. */
  html{scroll-padding-top:170px}
  .section{scroll-margin-top:170px}
  .top-actions{gap:4px}
  .btn{padding:6px 8px;font-size:12px}
  table.kv th{width:38%}
  .section-toggle{padding:12px 14px}
  .group{padding:11px 14px 4px}
  .notes{padding:9px 14px}
  .settings-grid{grid-template-columns:1fr}
  .field-row{grid-template-columns:1fr}
  .settings-shell{padding:18px 14px 36px}
}
@media (max-width:620px){
  body{font-size:14px}
  table.kv thead{display:none}
  .stats{grid-template-columns:repeat(2,minmax(0,1fr))}
  .stat:last-child{grid-column:span 2}
  .hero{padding:15px}
  .hero h1,.hero-h1{font-size:18px}
  .hero-meta{font-size:11.5px;gap:9px}
  .section{margin-top:12px;border-radius:13px}
  table.kv,table.kv tbody,table.kv tr,table.kv th,table.kv td{display:block;width:100%}
  table.kv th{border-bottom:0;padding-bottom:0;font-size:12.4px}
  table.kv td{padding-top:3px;border-bottom:1px solid var(--line-soft)}
  table.kv tr{padding:7px 0}
  .toolbar{position:static}
  html{scroll-padding-top:106px}
  .section{scroll-margin-top:106px}
  .auth-card{padding:20px}
  .storage-list{grid-template-columns:1fr;gap:0}
  .storage-list dd{margin-bottom:7px}
}
@media (max-width:345px){.stats{grid-template-columns:1fr}.stat:last-child{grid-column:auto}.metric-grid{grid-template-columns:1fr}}
@media (prefers-reduced-motion:reduce){html{scroll-behavior:auto}*{transition:none!important;animation:none!important}}
/* ---------- Windows forced colors (High Contrast) ---------- */
@media (forced-colors:active){
  .field input:focus,.field select:focus,.field textarea:focus{outline:2px solid Highlight;outline-offset:1px}
  .search:focus-within{outline:2px solid Highlight}
  .strength-track i{background:Highlight}
  progress::-webkit-progress-value{background:Highlight}
  .badge::before{background:currentColor;forced-color-adjust:none}
}
/* ---------- print ---------- */
@media print{
  @page{margin:12mm}
  :root{color-scheme:light;--bg:#fff;--bg-2:#fff;--card:#fff;--elev:#fff;--line:#c9d4e3;--line-soft:#e2e8f0;--text:#111;--muted:#444;--dim:#555;--shadow:none}
  html,body{background:#fff!important;color:#111!important;font-size:11px}
  .topbar,.sidebar,.toolbar,.no-print,.page-foot,.skip,.sec-chevron,#no-results,.btn{display:none!important}
  .section-body{display:block!important}
  /* Defensive rescue: even if a print engine mishandles the beforeprint
     expansion, filtered-out rows/sections still print in full. */
  section.section,[data-group]{display:block!important}
  tr.row{display:table-row!important}
  details>*{display:block!important}
  .shell{display:block;max-width:none;padding:0}
  /* Sections/groups are far taller than a page: breaking inside them is
     required (avoiding it strands heading-only pages and doubles the
     page count). Keep only small units unbroken. */
  .section{box-shadow:none;border:1px solid #c9d4e3;margin-top:8px;background:#fff!important;color:#111!important}
  .hero{break-inside:avoid;box-shadow:none;border:1px solid #c9d4e3;margin-top:8px;background:#fff!important;color:#111!important}
  .section-head,.group h3,.group h2{break-after:avoid}
  table tr,.metric,.stat{break-inside:avoid}
  .hero:before{display:none}
  .hero-meta,.hero-note,.hero h1,.hero-h1{color:#111!important}
  .stats{margin-top:8px}
  .stat{background:#fff!important;border:1px solid #c9d4e3}
  .stat b,.stat span{color:#000!important}
  .stat i{background:#666!important}
  .print-head{display:block;margin-bottom:10px}
  .print-head h1{font-size:18px}
  .print-head p{font-size:11px;color:#333;margin:3px 0}
  a{color:#000;text-decoration:none}
  .copy,.badge::before{display:none}
  details{display:block}
  details>summary{display:none}
  details>.det-body{display:block!important;background:#fff!important;color:#111!important}
  .table-wrap{overflow:visible}
  .section-head,.notes,.det-body,table.grid thead th{background:#fff!important;color:#111!important}
  .det-row b,.alert,.note-box,.layout-noscript{color:#111!important;background:#fff!important;border-color:#999!important}
  .field input,.field select,.field textarea{background:#fff!important;color:#111!important}
  .metric{background:#fff!important;border-color:#ccc!important}
  .metric-label,.metric-value{color:#111!important}
  table.grid td,table.kv td,table.kv th{border-color:#ddd!important;color:#111!important}
  .sec-icon,.count-pill{border-color:#ccc!important;background:#fff!important;color:#111!important}
  .badge{color:#111!important;background:#fff!important;border-color:#999!important}
  .rec,.overridden{color:#111!important;background:#fff!important;border-color:#999!important}
}
CSS;
}
