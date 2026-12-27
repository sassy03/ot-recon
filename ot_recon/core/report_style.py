"""Embedded assessment stylesheet. Reports never load remote resources."""

CSS = """
:root{--ink:#152f38;--sub:#506670;--line:#d6e1e3;--paper:#fff;--wash:#f1f6f6;--accent:#006b60}
*{box-sizing:border-box}
body{margin:0;background:var(--wash);color:var(--ink);font:15px/1.55 'Segoe UI',system-ui,sans-serif;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}
.page{display:grid;grid-template-columns:235px minmax(0,1fr);max-width:1600px;margin:auto}
.report-nav{background:#102f38;color:#fff;position:sticky;top:0;height:100vh;overflow:auto;padding:34px 16px;display:flex;flex-direction:column;gap:32px}
.nav-brand{display:flex;align-items:center;gap:12px;font-weight:750;letter-spacing:.11em;font-size:16px;padding-left:10px}
.mark{width:34px;height:34px;border-radius:8px;background:#71e0c5;display:grid;place-items:center}
.mark:before{content:"";width:24px;height:20px;background:#103b40;clip-path:polygon(0 44%,22% 44%,37% 0,60% 70%,72% 35%,100% 35%,100% 49%,80% 49%,60% 100%,37% 33%,30% 58%,0 58%)}
.nav-links{display:grid;gap:4px}
.nav-links a{display:flex;align-items:baseline;gap:13px;padding:10px;border-radius:6px;text-decoration:none;font-size:13px;font-weight:500;color:#dfedee}
.nav-links span{font:12px Consolas,monospace;color:#8ac5bd}
.nav-links a:hover,.nav-links a:focus,.page:not(:has(:target)) a[href="#section-exec"]{background:#21505a;color:white}
.nav-foot{margin-top:auto;color:#a0c7c6;padding:10px;border-top:1px solid #386069;font-size:12px}
main{min-width:0;padding:32px clamp(16px,3vw,52px) 48px}
.exec-header{position:relative;isolation:isolate;overflow:hidden;background:#123f46;color:white;border-radius:14px;padding:26px 32px 22px}
.exec-header:before{content:"";position:absolute;inset:0;z-index:-1;background:radial-gradient(ellipse at top right,#20756f,transparent 62%)}
.exec-header:after{content:"";position:absolute;z-index:-1;top:-60px;right:-40px;width:42%;height:220px;transform:skewX(-32deg);background:repeating-linear-gradient(90deg,transparent 0 19px,#ffffff15 19px 20px);mask-image:linear-gradient(0deg,transparent,black)}
.kicker,.exec-meta-label,.tile-l,.spectrum-title,.eyebrow{font-size:11px;font-weight:700;letter-spacing:.105em;text-transform:uppercase}
.kicker{color:#8fe0cf;display:flex;gap:10px;align-items:center}
.kicker:before{content:"";background:#77dcca;width:22px;height:2px}
h1{font-size:clamp(25px,2.4vw,38px);letter-spacing:-.032em;margin:9px 0 3px;line-height:1.2}
.exec-sub{color:#d6eceb;font-size:15px}
.exec-meta-grid{display:grid;grid-template-columns:1.25fr 1fr 1fr 1.4fr;gap:18px;padding-top:16px;margin-top:24px;border-top:1px solid #ffffff42}
.exec-meta-label,.exec-meta-val{display:block}
.exec-meta-label{color:#abd6d4;margin-bottom:3px;font-size:10px}
.exec-meta-val{font-size:14px;font-weight:550}
.stamp{color:var(--sub);font-size:12px;text-align:right;margin:8px 4px 0}
section{padding:24px 28px;background:var(--paper);border:1px solid var(--line);border-radius:12px;margin-top:20px;min-width:0}
h2,h3,summary{line-height:1.3}
h2{font-size:22px;letter-spacing:-.025em;margin:0 0 20px;scroll-margin-top:36px}
h3{font-size:16px;margin:24px 0 10px}
h2:target{color:var(--accent)}
a{color:var(--accent);text-underline-offset:3px}
a:focus-visible,summary:focus-visible,.scroll:focus-visible{outline:3px solid #168b98;outline-offset:2px}
p{margin:10px 0}ul{padding-left:22px}
.muted,.sub,.small,.note,.footer{color:var(--sub)}
.small,.note,.footer{font-size:13px}
.footer{margin-top:22px}
.badge,.purdue-card-header{display:inline-block;border-radius:5px;padding:3px 8px;font-size:12px;line-height:1.45;font-weight:650;background:#e8eff2;color:#274855}
.sev-critical,.cov-limited{--signal:#b92a49;background:#fce8ee;color:#9a1534}
.sev-high,.cov-partial{--signal:#c05714;background:#fff0df;color:#924207}
.sev-medium{--signal:#dda323;background:#fff3cb;color:#78500a}
.sev-low{--signal:#3376a4;background:#e5f1fb;color:#235782}
.sev-info,.cov-na,.det{--signal:#718792;background:#eaf0f3;color:#3e5865}
.cov-full,.purdue-l1,.purdue-l1-safety,.purdue-l2,.purdue-l3{background:#def3ee;color:#0f6359}
.posture{display:flex;align-items:center;gap:10px;font-size:14px;font-weight:650;padding:10px 14px;border-radius:7px}
.posture:before{content:"";width:9px;height:9px;flex:none;border-radius:50%;background:var(--signal,#728a92)}
.posture+p{font-size:13px;color:var(--sub)}
.metrics{display:grid;grid-template-columns:repeat(4,1fr);margin:18px 0;gap:14px}
.metric{border-left:2px solid var(--line);padding-left:16px}
.metric:first-child{border-color:#118379}
.tile-l,.spectrum-title,.eyebrow{color:var(--sub)}
.tile-n{font-size:30px;font-weight:650;letter-spacing:-.04em;line-height:1.2}
.spectrum{border:1px solid var(--line);padding:15px 18px;border-radius:9px;margin:16px 0}
.sev-bar-container{display:flex;gap:3px;overflow:hidden;height:8px;border-radius:3px;margin:10px 0}
.sev-bar-seg,.legend i{background:var(--signal)}
.legend,.legend span{display:flex;flex-wrap:wrap;align-items:center;gap:7px;font-size:13px}
.legend{gap:8px 24px}.legend i{width:9px;height:9px;border-radius:2px}
.controller-index,.controller-head,.controller-facts{display:flex;align-items:center;flex-wrap:wrap;gap:10px 20px}
.controller-index a{padding:5px 12px;border:1px solid var(--line);border-radius:16px;font-size:13px;font-weight:600}
.controller{margin-top:20px;scroll-margin:18px}
.controller+.controller{padding-top:20px;border-top:1px solid var(--line)}
.controller-head{justify-content:space-between;padding:14px 18px;border-radius:9px 9px 0 0;background:#e7f4f0;border-top:3px solid #168475}
.controller-head h3{margin:0 0 2px;font-size:18px}
.controller-head a{font-size:13px;font-weight:650}
.identity-grid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:16px;margin:0;padding:16px;background:var(--wash)}
.controller dt{color:var(--sub);text-transform:uppercase;font-size:10px;font-weight:700;letter-spacing:.065em}
.controller dd{margin:3px 0 0;font-weight:600;font-size:14px}
.identity-grid dd+dd{font-size:12px;color:var(--sub);font-weight:500}
.identity-grid dd.identity-observed{color:var(--accent)}
.identity-grid dd.identity-conflict,.identity-grid dd.identity-inferred{color:#904505}
.controller-facts{margin:14px 0;gap:10px 26px}
.component-summary td{overflow-wrap:anywhere}
.component-summary th:first-child{width:18%}.component-summary th:nth-child(2){width:35%}
.component-summary th:nth-child(3){width:27%}
.review-strip{display:flex;justify-content:space-between;align-items:center;gap:8px 18px;flex-wrap:wrap;background:#edf6f4;border-radius:7px;padding:12px 16px;font-size:13px}
.review-strip a{font-weight:650}.review-note{white-space:pre-wrap;overflow-wrap:anywhere;margin-top:5px}
.decisions{min-width:720px}.decisions th:last-child{width:39%}.decisions th:nth-child(2){width:29%}
.decisions td{overflow-wrap:anywhere}.finding:target{outline:2px solid var(--accent);scroll-margin-top:20px}
.driver{margin:18px 0;padding-left:16px;border-left:3px solid #218b7d}
.driver h3{margin:0 0 5px;font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--sub)}
.driver strong{font-size:17px;line-height:1.4}.driver p{font-size:14px;margin:5px 0}
.driver a{display:inline-block;margin:6px 8px 0 0;font-size:13px;font-weight:600}
.purdue-grid{display:flex;flex-wrap:wrap;gap:12px;margin:12px 0}
.purdue-card{flex:1 1 170px}.purdue-card-val{font-weight:700;margin-top:5px}
.purdue-card-desc{font-size:12px;color:var(--sub)}
.scroll{overflow:auto;margin:12px 0;border:1px solid var(--line);border-radius:8px}
table{border-collapse:collapse;width:100%;text-align:left;font-size:13px}
th,td{padding:11px 12px;vertical-align:top;min-width:78px;overflow-wrap:break-word}
th{background:#e8f1f1;font-size:12px;color:#31545a;font-weight:650}
td{border-top:1px solid var(--line)}tr:nth-child(2n+3){background:#f8fafa}
tr:hover td{background:#f1f9f7}
.kv td:first-child{width:25%;min-width:140px;font-weight:600;color:var(--sub)}
.kv{table-layout:fixed}.kv td{overflow-wrap:anywhere}
.alignment{min-width:770px}.alignment th:nth-child(3),.alignment th:last-child{width:33%}
.alignment ul{margin:4px 0;padding-left:18px}.alignment .adverse{color:#9a1534;font-weight:700}
section:has(#section-remediation) table{min-width:670px}
section:has(#section-remediation) td:last-child{width:41%}
details{margin:12px 0;border:1px solid var(--line);border-radius:7px;padding:11px 14px}
summary{font-size:13px;font-weight:650;color:var(--accent);cursor:pointer}
summary:hover{text-decoration:underline}
pre,code{font:12px/1.6 Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
pre{padding:16px;border-radius:6px;background:#edf3f4;max-height:30rem;overflow:auto}
.callout,.op-alert,.security-posture{margin:14px 0;padding:13px 16px;border-radius:6px;border-left:3px solid #cb8517;background:#fff6e6;color:#774117;font-size:14px}
.gap{color:#904505}.op-alert-title{font-weight:700}
.op-alert-danger{background:#fce8ee;color:#901c37;border-color:#b92a49}
.op-alert-info,.security-posture{background:#edf6f7;color:#214e58;border-color:#307c84}
.host{scroll-margin:20px;margin:16px 0 28px;border-top:3px solid #39787b}
.host-head,.rack-header{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px}
.host-head{background:#eef5f4;padding:16px}
.host-body{padding:10px 0}
.finding{padding:16px 18px;border:1px solid var(--line);border-left:4px solid #718792;border-radius:8px;margin:12px 0}
.finding.sev-critical-b{border-left-color:#b92a49}.finding.sev-high-b{border-left-color:#c05714}
.finding.sev-medium-b{border-left-color:#dda323}.finding.sev-low-b{border-left-color:#3376a4}
.rack-enclosure{background:#eaf2f3;border-radius:8px;padding:16px;margin:14px 0}
.rack-header{font-size:13px}.rack-slots{display:flex;gap:10px;flex-wrap:wrap;margin-top:10px}
.rack-card{background:white;border-radius:5px;border-top:3px solid #67868c;padding:12px;width:162px;font-size:12px}
.rack-card.is-cpu{border-color:#008475}.rack-slot-model{font-weight:700;margin:6px 0}
.rack-slot-label,.rack-slot-fw{color:#496574;font-weight:600}
@media(max-width:1040px){
.page{display:block}.report-nav{position:static;height:auto;padding:16px 20px;gap:10px}
.nav-foot{display:none}.nav-links{display:flex;overflow:auto}.nav-links a{white-space:nowrap}
.nav-links span{display:none}main{padding-top:18px}}
@media(max-width:840px){.identity-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:680px){
body{font-size:14px}main{padding:12px}.exec-header,section{padding:18px 15px}
.exec-meta-grid,.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}
.exec-meta-val{font-size:13px}.stamp{text-align:left}.metric{padding-left:10px}
h2{font-size:19px}.tile-n{font-size:26px}.legend{gap:6px 12px}
.kv td:first-child{width:38%;min-width:0}.kv td{padding:8px}
.data:not(.kv){min-width:550px}.scroll{max-width:100%}details{padding:10px}}
.page.brief{display:block;max-width:1080px}
.brief li{padding:5px 0 5px 6px}
.brief li::marker{color:#14665f;font-weight:750}
.brief ol{padding-left:22px;margin-bottom:0}
.brief section p:last-child{margin-bottom:0}
@page{size:A4 landscape;margin:13mm}
@page executive{size:A4 portrait;margin:14mm}
@media print{
.brief{page:executive}.brief section{break-inside:avoid}.brief li{padding:2px}
body,.page,main,section,.scroll,pre{display:block;background:white;margin:0;padding:0;border:0;max-height:none;overflow:visible}
body{font-size:10pt;color:#172c31}.report-nav{display:none}
.exec-header{border:1px solid #426368;padding:14px;background:white}
.exec-header:before,.exec-header:after{display:none}.exec-header *{color:#173f45}
.controller-head,.identity-grid,.controller-facts{break-inside:avoid;break-after:avoid}
.controller-head,.identity-grid{padding:8px}.controller dd{font-size:9pt}
.identity-grid{grid-template-columns:repeat(5,minmax(0,1fr));gap:8px}
.controller+.controller{padding-top:8px}.controller{margin-top:10px}
pre{line-height:1.25;orphans:3;widows:3}
details>pre{columns:2;column-gap:22pt;column-rule:1px solid #c7d9dc}
thead{display:table-header-group;break-after:avoid}
h1{font-size:20pt}h2{font-size:15pt;margin-top:18pt;border-bottom:1px solid #768f94}
table,th,td,.badge,pre{font-size:8pt;min-width:0;overflow-wrap:anywhere}
table.data{width:100%;min-width:0!important;table-layout:fixed;margin:8px 0}
th,td{padding:5px}.kv td:first-child{width:24%}
h2,h3,summary,.host-head{break-after:avoid}tr,.finding,.metrics,.op-alert,.spectrum{break-inside:avoid}
details::details-content{display:block;content-visibility:visible}
details>*{display:block}details{border:0;padding:0}
.sev-bar-container,.legend i{print-color-adjust:exact}
a{color:inherit;text-decoration:none}}
"""
