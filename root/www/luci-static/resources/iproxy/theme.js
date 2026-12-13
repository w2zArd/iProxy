'use strict';
'require baseclass';
return baseclass.extend({css:`
.ip-shell{--fg:#eff5fa;--muted:#9aaec0;--line:#304251;--panel:#1a2835;--green:#49ddb3;--orange:#ff9d77;--red:#ff8193;--sky:#8cc5ff;--deep:#101b25;--teal:#4bdab0;--yellow:#f8c768;color:var(--fg);background:#101b25;color-scheme:dark;box-sizing:border-box;min-width:0;font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",Arial,sans-serif;letter-spacing:0;text-align:left;font-variant-numeric:tabular-nums;text-shadow:none}
.ip-shell *{box-sizing:border-box;min-width:0}
.ip-shell [hidden]{display:none!important}
.ip-shell button,.ip-shell input,.ip-shell select{font:inherit;line-height:1.4;letter-spacing:0;color:inherit;box-shadow:none;text-shadow:none;margin:0;max-width:100%}
.ip-shell button{background:none;border:none;cursor:pointer;padding:0;height:auto;white-space:normal}
.ip-shell button:focus-visible,.ip-shell a:focus-visible,.ip-shell select:focus-visible,.ip-shell input:focus-visible{outline:2px solid var(--green);outline-offset:2px}
.ip-shell button:disabled{cursor:default;opacity:.48}
.ip-shell .ip-icon{width:17px;height:17px;stroke:currentColor;stroke-width:1.7;fill:none;stroke-linecap:round;stroke-linejoin:round;flex-shrink:0;display:inline-block;vertical-align:middle}
.ip-shell .ip-btn{display:inline-flex;align-items:center;justify-content:center;gap:7px;font-size:13px;line-height:18px;color:#d6e4ee;background:#20303e;padding:8px 12px;border:1px solid #374a5b;border-radius:8px;white-space:nowrap;font-weight:500;transition:background .16s,border-color .16s,color .16s}
.ip-shell button.ip-btn:not(:disabled):hover{color:white;background:#2c4253;border-color:#587181}
.ip-shell .ip-btn.ip-square{padding:7px;border-radius:8px}
.ip-shell .ip-square .ip-icon{width:16px;height:16px}
.ip-shell .ip-btn.ip-primary{color:#09281e;background:var(--green);border-color:transparent;font-weight:650}
.ip-shell .ip-btn.ip-primary:not(:disabled):hover{background:#81e7c4;color:#09281e}
.ip-shell .ip-btn.ip-danger{color:var(--red);border-color:#713f4c;background:#332431}
.ip-shell .ip-btn.ip-plain{background:transparent;border-color:transparent;color:var(--muted)}
.ip-shell .ip-btn.ip-on{color:var(--green);border-color:#337964;background:#193c38}
.ip-root{border-radius:17px;padding:20px;box-shadow:0 8px 20px #10192415;background:linear-gradient(130deg,#13242d 0,#101a24 29%,#0f1923 100%);border:1px solid #273846;margin:14px 0;overflow:hidden}
.ip-row,.ip-head,.ip-tools,.ip-label,.ip-key,.ip-pill,.ip-brand,.ip-blocktitle,.ip-chip{display:flex;align-items:center;gap:8px}
.ip-head,.ip-blocktitle,.ip-row{justify-content:space-between}
.ip-row,.ip-tools,.ip-head,.ip-blocktitle{flex-wrap:wrap}
.ip-head{gap:14px;margin-bottom:18px}
.ip-brand{gap:11px;flex-wrap:wrap;font-size:24px;line-height:1.25;font-weight:720;letter-spacing:-.65px}
.ip-brand .ip-logo{display:grid;place-items:center;width:38px;height:38px;background:linear-gradient(150deg,#5ce6bd,#31cba0);color:#0c372e;border-radius:12px}
.ip-logo .ip-icon{width:26px;height:26px;stroke-width:1.95}
.ip-brand .ip-chip{margin-left:3px}.ip-brand .ip-btn{font-size:12px;line-height:18px;padding:3px 8px;letter-spacing:0;gap:4px;border-radius:6px}.ip-brand .ip-btn .ip-icon{width:14px;height:14px}
.ip-chip,.ip-pill{font-weight:500;gap:5px;width:fit-content;border-radius:6px;line-height:1.5;padding:3px 8px;letter-spacing:0;font-size:12px;background:#273848;color:#b9cadd;flex:none}
.ip-chip{border:1px solid #354a59;background:transparent}
.ip-chip .ip-icon,.ip-pill .ip-icon{height:14px;width:14px}
.ip-pill.ip-green,.ip-chip.ip-green{background:#1a3d38;color:var(--green);border-color:#25564e}
.ip-pill.ip-warn,.ip-chip.ip-warn{color:var(--orange);background:#3c302d;border-color:#644638}
.ip-pill.ip-bad,.ip-chip.ip-bad{color:var(--red);background:#422c37;border-color:#724152}
.ip-dot{width:7px;height:7px;background:currentColor;border-radius:50%;flex-shrink:0}
.ip-shell .ip-muted,.ip-key{font-weight:400;color:var(--muted);font-size:12px;line-height:1.55}
.ip-shell .ip-green{color:var(--green)}
.ip-shell .ip-warn{color:var(--orange)}
.ip-shell .ip-bad{color:var(--red)}
.ip-shell .ip-blue{color:var(--sky)}
.ip-ellipsis{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.ip-panel,.ip-feed{border:1px solid #2d4050;background:var(--panel);border-radius:13px;padding:17px 19px}
.ip-panel+.ip-panel,.ip-root>.ip-alert,.ip-root>.ip-slot>.ip-alert{margin-top:12px}
.ip-root .ip-slot:empty{display:none}
.ip-root .ip-slot:not(:empty){margin-bottom:14px}
.ip-title{font-weight:650;font-size:16px;color:var(--fg);line-height:1.45}
.ip-title>.ip-icon{color:var(--green)}
.ip-blocktitle{gap:11px}
.ip-panel .ip-blocktitle{margin-bottom:13px}
.ip-label{font-weight:550}
.ip-alert{background:#3a2a32;border:1px solid #69414b;border-radius:9px;color:#ffb0b9;font-size:13px;padding:10px 13px;overflow-wrap:anywhere}
.ip-alert.ip-hint{background:#163932;border-color:#255949;color:#84eacf}
.ip-alert.ip-warn{background:#3c302d;border-color:#634438;color:#ffc498}
.ip-plot-tip{position:absolute;top:15px;z-index:2;pointer-events:none;min-width:138px;max-width:85%;padding:8px;border:1px solid var(--line);border-radius:7px;background:#182631;color:var(--fg);font-size:11px;box-shadow:0 4px 10px #0005}.ip-plot-tip[hidden]{display:none}.ip-tip-row{display:flex;justify-content:space-between;gap:12px;white-space:nowrap}.ip-exit-dns{min-width:0;overflow-wrap:anywhere}
.ip-chart-body{min-width:0}.ip-series{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:7px}.ip-shell .ip-legend{padding:4px 9px;font-size:12px;min-height:28px;display:inline-flex;align-items:center;gap:6px}.ip-series-dot{width:8px;height:8px;border-radius:50%;display:inline-block;flex:none}.ip-series-off{opacity:.38;text-decoration:line-through}.ip-split-rates{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.ip-split-rates .ip-value{font-size:19px}.ip-split-rates .ip-key{flex-wrap:wrap;font-size:11px}.ip-shell .ip-purple{color:#bf94ee}.ip-connection-head{display:flex;justify-content:space-between;gap:8px;border-top:1px solid var(--line);margin-top:14px;padding-top:14px;margin-bottom:8px}.ip-sample-note{font-size:11px;margin-top:8px;line-height:1.5}.ip-plot-scale{font-size:10px;margin-bottom:4px}.ip-core-log{white-space:pre-wrap;overflow-wrap:anywhere;max-height:60vh;overflow:auto;background:#101d27;border:1px solid var(--line);padding:12px;color:var(--fg);font-size:12px;border-radius:8px;user-select:text}
.ip-chart{display:grid;grid-template-columns:minmax(165px,23%) minmax(0,1fr);gap:16px;align-items:center}
.ip-rates{display:grid;gap:15px}
.ip-value{font-size:26px;font-weight:650;line-height:1.2;letter-spacing:-.5px}
.ip-unit{font-size:13px;font-weight:500;letter-spacing:0;margin-left:5px}
.ip-rate .ip-key{gap:5px;margin-bottom:4px}
.ip-rate .ip-icon{width:16px;height:16px;stroke-width:2}
.ip-plot{position:relative;min-height:152px;display:flex;flex-direction:column;justify-content:center}
.ip-plot>svg{display:block;width:100%;height:119px;overflow:visible}
.ip-axis{display:flex;justify-content:space-between;color:#8da3b5;font-size:11px;line-height:1.2;gap:3px;margin-top:9px}
.ip-stats{margin-top:15px;padding-top:15px;display:grid;grid-template-columns:repeat(5,1fr);border-top:1px solid var(--line)}
.ip-counter{padding-left:20px;border-left:1px solid var(--line);display:grid;gap:4px}
.ip-counter:first-child{padding-left:0;border:0}
.ip-counter .ip-value{font-size:21px}
.ip-counter .ip-key{gap:5px}
.ip-counter .ip-icon{width:15px;height:15px}
.ip-ipgrid{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.ip-address{background:#14212c;padding:13px 15px;border-radius:10px;border:1px solid var(--line);display:grid;gap:6px;align-content:start;position:relative}
.ip-address .ip-key{color:#c8d7e4;font-size:13px}
.ip-address .ip-addr{font-size:20px;font-weight:620;overflow-wrap:anywhere;line-height:1.35}
.ip-addr.ip-v6{font-size:16px}
.ip-address .ip-muted{overflow-wrap:anywhere}
.ip-place{display:flex;gap:7px;align-items:center;font-size:13px;flex-wrap:wrap}
.ip-place .ip-pill{padding:1px 6px;font-size:11px}
.ip-geo-row,.ip-geo-note{grid-column:1/-1}
.ip-address.ip-geo-note{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.ip-geo-row{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}
.ip-address.ip-info-card{align-content:space-between;gap:7px}
.ip-info-place{font-size:17px;font-weight:650;line-height:1.4;overflow-wrap:anywhere;margin-block:2px}
.ip-info-field{display:grid;grid-template-columns:78px minmax(0,1fr);font-size:13px;gap:6px;align-items:baseline;overflow-wrap:anywhere}
.ip-info-field+.ip-info-field{border-top:1px solid #293949;padding-top:6px}
.ip-geo-map,.ip-map-empty{border-radius:10px;border:1px solid var(--line);overflow:hidden;display:grid;grid-template-rows:1fr auto}
.ip-address.ip-map-empty{align-content:center;justify-items:center;color:var(--muted);font-size:13px;min-height:92px}
.ip-map-layer{min-height:208px;position:relative;background:#e3eef6;isolation:isolate}
.ip-map-layer.ip-map-start{display:grid;align-content:center;justify-items:center;text-align:center;gap:12px;padding:20px;background:radial-gradient(ellipse at 50% 110%,#19413f,#14212c 75%)}
.ip-map-start .ip-muted{max-width:270px}
.ip-map-layer>.ip-map-frame{position:absolute;inset:0;width:100%;height:100%;display:block;border:0;margin:0;color-scheme:light}
.ip-shell .ip-map-google,.ip-shell .ip-map-credit{position:absolute;background:white;text-decoration:none;line-height:1.4}
.ip-shell .ip-map-google{top:10px;left:52px;display:inline-flex;align-items:center;gap:5px;padding:9px 11px;color:#1466c8;font-size:13px;font-weight:600;border-radius:3px;box-shadow:0 1px 5px #1b426c40;max-width:calc(100% - 62px)}
.ip-shell .ip-map-google .ip-icon{width:14px;height:14px;stroke-width:2}
.ip-shell a.ip-map-google:hover,.ip-shell a.ip-map-credit:hover{text-decoration:underline}
.ip-shell .ip-map-credit{bottom:0;left:0;opacity:.93;font-size:10px;padding:2px 5px;color:#315274}
.ip-coordinates{background:white;color:#172a40;text-align:center;font-size:15px;font-weight:700;letter-spacing:.15px;padding:8px 5px;line-height:1.5}
@media(max-width:670px){.ip-geo-row{grid-template-columns:minmax(0,1fr);gap:8px}.ip-map-layer{min-height:195px}.ip-info-field{grid-template-columns:70px minmax(0,1fr)}}
.ip-ipfoot{margin:10px 0 0;display:flex;gap:8px;justify-content:space-between;align-items:center;flex-wrap:wrap}
.ip-shell .ip-link{color:var(--sky);font-size:12px;text-decoration:none;white-space:nowrap}
.ip-shell .ip-link:hover{text-decoration:underline}
.ip-subhead{margin:20px 1px 12px}
.ip-feeds{display:grid;gap:12px}
.ip-feed{padding:16px 19px}
.ip-feed .ip-title{font-weight:680;font-size:18px;overflow-wrap:anywhere;display:flex;align-items:center;gap:8px}
.ip-feed .ip-title .ip-dot{color:var(--sky)}
.ip-bar{height:11px;background:#3a4c5e;border-radius:4px;overflow:hidden;margin:17px 0 9px}
.ip-bar>div{height:100%;background:repeating-linear-gradient(45deg,transparent,transparent 10px,#fff1 10px,#fff1 19px),var(--bar,#31cf9f);border-radius:4px}
.ip-quota{display:flex;gap:5px 14px;flex-wrap:wrap;color:#cbd9e4;font-size:13px}
.ip-quota .ip-balance{font-weight:600}
.ip-feedfoot{margin-top:17px}
.ip-feedfoot .ip-chip{border-color:#38705e;background:#18362f;color:#6be2bd}
.ip-end{margin-top:15px}
.ip-empty{border:1px dashed #415468;border-radius:12px;text-align:center;color:var(--muted);padding:28px 12px;font-size:13px}
dialog.ip-shell{margin:auto;width:min(960px,94vw);max-width:96vw;max-height:90vh;max-height:90dvh;padding:0;border:1px solid #3c5061;border-radius:17px;box-shadow:0 24px 110px #0007;overflow:hidden;position:fixed;inset:0}
dialog.ip-shell::backdrop{background:#060d15a8;backdrop-filter:blur(3px)}
dialog.ip-shell[open]{display:flex;flex-direction:column}
.ip-modalhead,.ip-modalfoot{flex-shrink:0;padding:15px 20px;gap:10px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap}
.ip-modalhead{border-bottom:1px solid var(--line);background:#16232f}
.ip-modalhead .ip-title{font-size:18px}
.ip-modalbody{overflow:auto;overscroll-behavior:contain;scrollbar-color:#405669 transparent;scrollbar-width:thin;padding:18px 20px 20px;min-height:0}
.ip-modalfoot{border-top:1px solid var(--line);background:#14212c;padding:13px 20px}
.ip-modalfoot>.ip-tools:last-child{margin-left:auto}
.ip-modalfoot:empty,.ip-msg:empty{display:none}
.ip-msg{margin:9px 20px;max-height:12vh;overflow:auto;flex-shrink:0}
.ip-modalbody .ip-alert{margin:10px 0}
.ip-filters{margin:15px 0 12px}
.ip-filters>.ip-tools{flex:1}
.ip-shell .ip-filters .ip-entry{height:35px;min-height:0;margin:0;border:1px solid #3b4d5e;background:#152330;border-radius:8px;color:var(--fg);padding:7px 10px;font:inherit;font-size:13px;box-shadow:none;box-sizing:border-box!important}
.ip-shell .ip-filters input.ip-entry{width:185px}
.ip-shell .ip-filters select.ip-entry{width:auto;max-width:210px;appearance:auto}
.ip-shell .ip-tabs{gap:4px;background:#1c2c39;padding:4px;border-radius:10px}
.ip-tabs .ip-btn{border-color:transparent;background:transparent;color:var(--muted);padding:6px 14px}
.ip-tabs .ip-on{background:#28433f;color:var(--green)}
.ip-nodes{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:11px;margin:13px 0 0}
.ip-shell button.ip-node{border-radius:11px;background:#1c2a36;border:1px solid #2b3c4b;padding:12px 13px;display:grid;gap:9px;align-content:space-between;text-align:left;color:var(--fg);transition:background .16s,border-color .16s;min-height:113px}
.ip-shell button.ip-node:hover{background:#223949;border-color:#608190}
.ip-shell button.ip-node.ip-picked{border:1px solid var(--orange)!important;background:linear-gradient(160deg,#4c3833,#2b292a 70%);box-shadow:0 0 0 1px #ff99671f}
.ip-node .ip-nodename{font-size:14px;font-weight:630;flex:1}
.ip-node .ip-pill{font-size:11px;line-height:1.4;border-radius:5px;padding:2px 6px}
.ip-node .ip-row{flex-wrap:nowrap;gap:4px}
.ip-node .ip-row.ip-node-test{flex-wrap:wrap}
.ip-node-test .ip-pill{max-width:100%;overflow-wrap:anywhere}
.ip-info-card .ip-warn,.ip-node .ip-muted,.ip-retry-note,.ip-interruption{font-size:12px;overflow-wrap:anywhere}
.ip-node .ip-check{background:var(--orange);color:#4a2415;display:grid;place-items:center;border-radius:50%;width:17px;height:17px;flex-shrink:0}
.ip-node .ip-check .ip-icon{width:12px;height:12px;stroke-width:3}
.ip-node .ip-protocol{font-size:11px;font-weight:650;letter-spacing:.3px;color:#b4c4d1}
.ip-track{display:flex;gap:3px}
.ip-track>div{height:5px;flex:1;border-radius:2px;background:#394956}
.ip-summary{display:flex;align-items:center;gap:8px;flex-wrap:wrap;overflow-wrap:anywhere;font-size:13px}
.ip-summary .ip-label{color:var(--orange);overflow-wrap:anywhere}
.ip-phase{display:flex;flex-direction:column;gap:6px;align-items:center;text-align:center;position:relative;flex:1}
.ip-shell .ip-phase .ip-tile{border:1px solid #3b5265;background:#1f3544;border-radius:13px;width:54px;height:54px;display:grid;place-items:center;color:var(--sky);z-index:1;margin:4px 0}
.ip-phase .ip-tile .ip-icon{width:25px;height:25px}
.ip-shell .ip-phase button.ip-tile{cursor:pointer;color:var(--green);background:#183a38;border-color:#2e655a}
.ip-shell .ip-phase button.ip-tile:hover{border-color:var(--green)}
.ip-shell .ip-phase button.ip-exit{color:var(--orange);background:#473130;border-color:#724b40}
.ip-phase .ip-key{justify-content:center;overflow-wrap:anywhere}
.ip-phase .ip-label{font-size:13px;max-width:100%;overflow-wrap:anywhere}
.ip-graph{display:flex;gap:0;padding:18px 0 20px;background:radial-gradient(#2b404d 0.8px,transparent 0.8px) 0 0/15px 15px,#121f2a;border:1px solid #304454;border-radius:12px;margin:14px 0 18px}
.ip-phase:not(:last-child)::after{content:"";height:2px;width:100%;position:absolute;top:55px;left:50%;background:repeating-linear-gradient(90deg,#536170 0 6px,transparent 6px 11px)}
.ip-graph.ip-connected .ip-phase:not(:last-child)::after{background:linear-gradient(90deg,#34856f,#4edbb2,#34856f)}
.ip-graph.ip-connected .ip-phase:not(:last-child)::before{content:"";width:6px;height:6px;border-radius:50%;background:#99ffe2;box-shadow:0 0 7px #49ddb3;position:absolute;top:53px;left:50%;animation:iptravel 2.3s linear infinite}
@keyframes iptravel{to{left:150%}}
.ip-routeinfo{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin:0 0 16px}
.ip-routeinfo .ip-address{padding:12px 15px}
.ip-shell .ip-btn.ip-diagnose{font-size:12px;padding:4px 8px;margin-left:8px}
.ip-lastcheck{margin:-9px 0 15px;text-align:right}
.ip-loads{display:grid;gap:9px;padding:1px 0 19px;overflow-wrap:anywhere}
.ip-load{display:grid;grid-template-columns:minmax(0,2.1fr) repeat(2,minmax(0,1.5fr)) minmax(0,1fr) minmax(0,0.95fr);align-items:center;gap:16px;border:1px solid var(--line);background:#192836;border-radius:11px;padding:12px 15px}
.ip-load .ip-data,.ip-load .ip-util,.ip-quotahead{display:grid;gap:4px;font-size:13px}
.ip-load .ip-quotahead .ip-row{justify-content:flex-start}
.ip-load .ip-measure{font-size:14px}
.ip-load .ip-util{text-align:right;font-size:14px;font-weight:600}
.ip-load .ip-meter{height:6px;border-radius:4px;background:#3a4c5e;overflow:hidden}
.ip-load .ip-meter>div{background:var(--green);height:100%;border-radius:4px}
@media(max-width:840px){.ip-load{grid-template-columns:1.2fr 1.2fr 1fr;gap:10px 7px;padding:11px}.ip-load .ip-quotahead{grid-column:1/3}.ip-util{grid-column:3;grid-row:1}.ip-load .ip-measure{font-size:13px}.ip-load .ip-measure .ip-muted{display:block}.ip-load .ip-data{align-self:start}.ip-load .ip-quotahead .ip-label{font-size:13px}}

.ip-routeinfo .ip-label{font-size:13px;overflow-wrap:anywhere}
.ip-modalbody .ip-stats{grid-template-columns:repeat(4,1fr);padding:15px 0}
.ip-timing{display:grid;gap:8px;background:#192836;border:1px solid var(--line);border-radius:11px;margin-bottom:13px;padding:12px 15px;overflow-wrap:anywhere}
.ip-timing .ip-title{font-size:14px}
.ip-times{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px}
.ip-time{display:flex;flex-direction:column;justify-content:space-between;gap:2px}
.ip-time .ip-label{font-size:15px}
@media(max-width:760px){.ip-times{grid-template-columns:repeat(2,minmax(0,1fr))}.ip-timing{padding:11px}}
.ip-shell .ip-more{display:flex;justify-content:center;margin-top:15px}
.ip-shell .ip-footnote{margin-top:12px;overflow-wrap:anywhere}
.ip-shell .ip-key strong{color:var(--fg)}
@media(max-width:880px){.ip-nodes{grid-template-columns:repeat(3,minmax(0,1fr))}.ip-counter{padding-left:12px}.ip-modalfoot .ip-btn{padding:7px 9px}.ip-head .ip-tools{gap:6px}.ip-head .ip-btn{padding:8px 10px}}
@media(max-width:670px){
.ip-root{padding:12px;border-radius:13px}.ip-head{margin-bottom:12px}.ip-brand{font-size:21px}.ip-head>.ip-tools{width:100%;display:grid;grid-template-columns:1fr 1fr auto}.ip-head>.ip-tools .ip-btn{padding:8px 7px}.ip-brand{gap:6px}.ip-head .ip-brand .ip-btn{padding:3px 6px}.ip-panel,.ip-feed{padding:13px}
.ip-chart{grid-template-columns:1fr;gap:8px}.ip-rates{grid-template-columns:1fr 1fr;gap:8px}.ip-value{font-size:23px}.ip-plot{min-height:115px}.ip-plot>svg{height:95px}.ip-counter .ip-value{font-size:18px}.ip-counter{padding-left:0;border:none}.ip-counter .ip-icon{display:none}.ip-counter .ip-key{font-size:11px}.ip-unit{font-size:11px;margin-left:2px}.ip-stats{grid-template-columns:repeat(3,minmax(0,1fr));gap:11px 6px;margin-top:10px;padding-top:11px}
.ip-ipgrid,.ip-routeinfo{grid-template-columns:1fr;gap:8px}.ip-address{padding:11px}.ip-address .ip-addr{font-size:18px}.ip-feed .ip-title{font-size:16px}.ip-feed .ip-row{gap:8px}.ip-subhead .ip-btn{padding:7px}.ip-btn .ip-shrink{display:none}.ip-tools{gap:6px}
dialog.ip-shell{width:96vw;border-radius:12px;max-height:94vh;max-height:94dvh}.ip-modalhead,.ip-modalfoot{padding:10px 12px}.ip-modalbody{padding:13px 12px}.ip-modalhead .ip-title{font-size:16px}.ip-nodes{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}.ip-shell button.ip-node{padding:9px;gap:7px;min-height:103px}.ip-node .ip-nodename{font-size:13px}.ip-filters>.ip-tools{flex-basis:100%}.ip-shell .ip-filters input.ip-entry,.ip-shell .ip-filters select.ip-entry{width:46%;flex:1;min-width:0}.ip-tabs .ip-btn{padding:6px 10px}
.ip-graph{flex-direction:column;gap:18px;padding:16px 12px}.ip-phase{display:grid;grid-template-columns:42px minmax(0,1fr) auto;grid-template-rows:auto auto;gap:2px 12px;text-align:left}.ip-phase .ip-key{justify-content:flex-start}.ip-shell .ip-phase .ip-tile{grid-column:1;grid-row:1/3;width:42px;height:42px;border-radius:10px;margin:0}.ip-phase .ip-label{grid-column:2;grid-row:2}.ip-phase .ip-pill{grid-column:3;grid-row:1/3}.ip-phase:not(:last-child)::after{top:50%;left:20px;height:calc(100% + 18px);width:2px}.ip-graph.ip-connected .ip-phase:not(:last-child)::before{display:none}.ip-modalbody .ip-stats{grid-template-columns:1fr 1fr}.ip-msg{margin:6px 12px}.ip-modalfoot .ip-summary{width:100%}
}
@media(max-width:370px){.ip-head .ip-btn .ip-icon{display:none}.ip-head .ip-btn{padding:7px 5px}.ip-shell .ip-btn{font-size:12px}.ip-node .ip-protocol{font-size:10px}.ip-node .ip-pill{padding:2px 4px}.ip-subhead .ip-tools{gap:4px}}
@media(prefers-reduced-motion:reduce){.ip-graph .ip-phase::before{display:none}.ip-shell *{transition:none!important}}
.ip-shell .ip-sample-field{margin:0;gap:6px;width:auto;white-space:nowrap}
.ip-shell select.ip-sample-select{width:auto;min-width:73px;height:32px;padding:4px 23px 4px 9px;border-radius:8px;border:1px solid #3a5162;color:#dbecf6;background-color:#152533;appearance:auto;font-size:13px;cursor:pointer}
.ip-privacy{position:relative;margin-top:14px;padding:13px 15px;border-radius:10px;border:1px solid var(--line);background:#14222f}
.ip-pmain,.ip-psignals{display:flex;align-items:center;flex-wrap:wrap;gap:10px 15px}
.ip-pmain{justify-content:space-between}
.ip-psignals{flex:1 1 180px;gap:7px}
.ip-shell .ip-btn.ip-ptip,.ip-shell .ip-btn.ip-psignal{position:static;cursor:pointer}
.ip-shell button.ip-btn.ip-ptip{display:flex;align-items:center;gap:7px;font-size:14px;font-weight:650;padding:0 0 5px;color:#e1eef7;background:none;border:0}
.ip-shell button.ip-btn.ip-ptip:hover{background:none;color:var(--green)}
.ip-ptip>.ip-icon:first-child{color:var(--green)}
.ip-ptip>.ip-icon:last-of-type{width:15px;color:var(--muted)}
.ip-shell .ip-pscore{font-weight:700;font-size:21px;line-height:1.2;letter-spacing:-.6px}
.ip-pmeter{display:flex;overflow:hidden;height:4px;min-width:128px;background:#384d5f;border-radius:9px}
.ip-pmeter span:first-child{background:var(--green)}
.ip-pmeter span+span{background:var(--orange)}
.ip-shell button.ip-btn.ip-psignal{font-size:12px;padding:3px 7px;gap:5px;border-radius:6px;border-color:#674a3d;background:#3f302c;color:#ffb18e}
.ip-shell button.ip-btn.ip-psignal:hover{background:#543932;border-color:var(--orange)}
.ip-psignal .ip-dot{height:5px;width:5px}
.ip-privacy .ip-ptool{visibility:hidden;opacity:0;position:absolute;z-index:30;left:12px;bottom:calc(100% - 8px);width:min(410px,calc(100% - 24px));background:#0a141e;color:#d9e5ef;white-space:normal;overflow-wrap:anywhere;text-align:left;padding:12px 15px;border:1px solid #40596d;border-radius:10px;box-shadow:0 12px 36px #02070c88;font:400 13px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;transition:opacity .12s ease;pointer-events:none}
.ip-ptool strong{font-weight:640;color:#ffc494}
.ip-ptipline,.ip-ptipfoot{display:block}
.ip-ptipline+.ip-ptipline{margin-top:5px}
.ip-ptipfoot{color:var(--muted);font-size:12px;margin-top:6px}
.ip-privacy .ip-btn:is(:focus-visible,:hover)>.ip-ptool{visibility:visible;opacity:1}
.ip-pdisclose{margin-top:9px}
dialog.ip-privacy-dialog{width:min(810px,94vw)}
.ip-privacy-dialog .ip-modalfoot>.ip-muted{flex:1 1 200px}
.ip-psummary,.ip-pextra,.ip-prow{padding:14px 16px;border-radius:11px;background:var(--panel);border:1px solid var(--line);display:grid;gap:7px;overflow-wrap:anywhere}
.ip-psummary .ip-pscore{font-size:30px}
.ip-psummary .ip-pmeter{height:7px}
.ip-psummary .ip-row{font-size:12px}
.ip-prows{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin:10px 0}
.ip-prow{align-content:start;grid-template-rows:auto auto 1fr auto}
.ip-prow-warn{background:#29292f;border-color:#775347}
.ip-pevidence{font-size:13px;font-weight:550;color:#e3edf7}
.ip-prow-warn .ip-pevidence{color:#ffc39d}
.ip-psource{font-size:11px;color:var(--muted)}
.ip-preflinks{display:flex;gap:6px 16px;flex-wrap:wrap}
.ip-preflinks a.ip-link{display:inline-flex;align-items:center;font-size:12px;gap:4px}
.ip-preflinks .ip-icon{height:13px;width:13px}
@media(max-width:680px){
 .ip-privacy{padding:12px}
 .ip-pmain{gap:11px}
 .ip-psignals{flex-basis:100%;order:3}
 .ip-pmain>.ip-tools{flex:1 1 108px;justify-content:flex-end;gap:4px}
 .ip-pmain .ip-btn.ip-pcheck{padding:6px 8px}
 .ip-pmain .ip-pheadline{margin-right:0}
 .ip-prows{grid-template-columns:minmax(0,1fr)}
 .ip-prow,.ip-psummary,.ip-pextra{padding:12px}
 .ip-privacy-dialog .ip-modalfoot{padding:10px 12px}
 .ip-privacy-dialog .ip-modalfoot>.ip-muted{flex-basis:160px;font-size:11px}
 .ip-privacy-dialog .ip-modalfoot .ip-btn{margin-left:auto}
}
@media(max-width:415px){.ip-pmain>.ip-tools{justify-content:space-between;flex-basis:100%}.ip-pmain .ip-pheadline{width:100%}.ip-pmain .ip-pscore{margin-left:auto}.ip-pmain .ip-ptip{width:100%}.ip-pmain .ip-psignals{order:0}}
@media(hover:none){.ip-privacy .ip-btn:hover:not(:focus-visible)>.ip-ptool{visibility:hidden;opacity:0}}
.ip-shell .ip-btn.ip-mini-launch{border-radius:99px;padding:4px 10px;font-size:12px;gap:5px;color:#cbe0d8;background:#1c302f;border-color:#36534e;flex-shrink:0}
.ip-shell .ip-mini-launch .ip-icon{width:15px;height:15px}
.ip-shell .ip-mini-launch[aria-pressed=true]{background:var(--green);border-color:var(--green);color:#09281e}
.ip-mini{--mini-vh:100vh;--mini-w:min(338px,100vw - 24px);--mini-h:162px;
 position:fixed;z-index:1010;width:var(--mini-w);height:var(--mini-h);
 left:clamp(8px,var(--mini-x,calc(100vw - var(--mini-w) - 20px)),100vw - var(--mini-w) - 8px);
 top:clamp(8px,var(--mini-y,60px),var(--mini-vh) - var(--mini-h) - 8px);
 font-size:12px;line-height:1.4;color:var(--fg);border:1px solid #394941;
 border-radius:17px;overflow:hidden;background:linear-gradient(112deg,#1d3029,#17211f 52%,#171e20);
 box-shadow:0 10px 32px #050c0b66,0 2px 5px #03080747;font-variant-numeric:tabular-nums}
@supports(height:100dvh){.ip-mini{--mini-vh:100dvh}}
.ip-mini.ip-mini-front{z-index:1011;border-color:#517567}
.ip-mini-head,.ip-mini-drag,.ip-mini-cell,.ip-mini-pair,.ip-mini-idle{display:flex;align-items:center}
.ip-mini-head{height:42px;padding:0 5px 0 13px;gap:2px}
.ip-mini-drag{cursor:grab;touch-action:none;user-select:none;flex:1;height:100%;gap:8px}
.ip-mini-drag:active{cursor:grabbing}
.ip-mini-drag:focus-visible{outline:2px solid var(--green);outline-offset:-3px;border-radius:10px}
.ip-mini-drag .ip-icon{color:var(--green)}
.ip-mini-name{font-size:14px;font-weight:650}
.ip-mini-stamp,.ip-mini-caption,.ip-mini-cell>span:first-child,.ip-mini-place,.ip-mini-idle{color:#a3b8af}
.ip-mini-stamp{margin-left:auto;margin-right:5px;font-size:11px}
.ip-shell .ip-mini .ip-btn.ip-square{border-radius:50%;height:34px;width:34px;flex-shrink:0;color:#bdcbc4}
.ip-shell .ip-mini .ip-btn.ip-square:hover{background:#34443e;border-color:#34443e}
.ip-mini-body{padding:1px 14px 0}
.ip-mini-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:4px 15px}
.ip-mini-cell,.ip-mini-pair{justify-content:space-between;white-space:nowrap;gap:4px}
.ip-mini-cell>span:first-child{font-size:11px}
.ip-mini-cell>span:last-child{font-weight:650}
.ip-mini-trend{display:block;width:100%;height:35px;margin:8px 0 2px}
.ip-mini-caption{text-align:right;font-size:10px;line-height:16px}
.ip-mini-idle{height:95px;justify-content:center;gap:7px}
.ip-mini-address,.ip-mini-place,.ip-mini-brief,.ip-mini-cell>span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ip-mini-address{color:var(--green);font-size:17px;font-weight:650}
.ip-mini-place{font-size:11px;margin-bottom:9px}
.ip-mini-pair{line-height:21px}
.ip-mini-pair:last-child{border-top:1px solid #ffffff17;margin-top:5px;padding-top:4px}
.ip-mini-brief{display:none}
.ip-mini.ip-folded{--mini-h:44px;border-radius:24px}
.ip-mini.ip-folded .ip-mini-name,.ip-mini.ip-folded .ip-mini-stamp{display:none}
.ip-mini.ip-folded .ip-mini-brief{display:block;font-weight:600}
.ip-mini.ip-folded .ip-mini-head button:first-of-type .ip-icon{transform:rotate(180deg)}
@media(max-width:370px){.ip-mini{font-size:11px}.ip-mini-grid{column-gap:9px}.ip-mini-cell>span:first-child,.ip-mini-brief{font-size:10px}.ip-mini-body{padding-inline:10px}.ip-mini-head{padding-left:9px}.ip-mini-drag{gap:5px}}
.ip-dns-quality{margin:12px 0;gap:10px}
.ip-dns-metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px}
.ip-dns-metric{display:grid;gap:4px;border:1px solid var(--line);background:#101b24;border-radius:8px;padding:9px 10px;min-width:0;overflow-wrap:anywhere}
.ip-dns-metric strong{color:var(--fg);font-size:18px;line-height:1.25;font-variant-numeric:tabular-nums}
.ip-dns-metric:focus-visible{outline:2px solid var(--green);outline-offset:-2px}
.ip-dns-trend{height:116px;width:100%;display:block}
.ip-mini-exit:not(.ip-folded){--mini-h:190px}
.ip-mini-dnsquality{font-size:11px;color:#b4c6be}
@media(max-width:650px){.ip-dns-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.ip-dns-metric strong{font-size:16px}}

/* 2.2.1: responsive charts and shared-session monitor windows. */
.ip-dns-trend{height:140px;width:100%;display:block;overflow:hidden;flex-shrink:0}
.ip-dns-trend text{font-family:inherit;font-size:11px}
.ip-mini{height:auto;min-height:min(var(--mini-h),calc(var(--mini-vh) - 16px));max-height:calc(var(--mini-vh) - 16px);overflow:auto;--mini-h:174px;--mini-w:min(380px,100vw - 24px)}
.ip-mini-exit:not(.ip-folded){--mini-h:196px}
.ip-mini-dns:not(.ip-folded){--mini-h:218px}
.ip-mini-all:not(.ip-folded){--mini-h:462px}
.ip-mini .ip-dns-trend{height:88px;margin-top:4px}
.ip-mini-section{font-weight:650;color:var(--green);border-top:1px solid var(--line);margin-top:10px;padding-top:8px;margin-bottom:6px}
.ip-mini-head{gap:0;padding-right:4px}
.ip-mini-drag{min-width:0;gap:5px}
.ip-mini-name,.ip-mini-stamp{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ip-shell .ip-mini .ip-btn.ip-square{width:29px;height:29px;padding:5px}
.ip-mini-notice{padding:5px 13px 10px;color:var(--orange);font-size:11px;white-space:normal}
.ip-mini.ip-folded{min-height:44px;max-height:none;overflow:hidden}
.ip-mini-window{min-height:100vh;display:flex;flex-direction:column;padding:0}
.ip-mini-window .ip-mini-detached{position:relative;left:auto;top:auto;width:100%;height:auto;min-height:100vh;max-height:none;box-shadow:none;border:none;border-radius:0;overflow:visible}
.ip-mini-window .ip-mini-drag{cursor:default;touch-action:auto}
.ip-mini-window .ip-mini-body{padding-bottom:12px}
@media(max-width:360px){.ip-mini-stamp{display:none}.ip-shell .ip-mini .ip-btn.ip-square{width:25px;height:29px;padding:4px}}
/* 2.2.2: authenticated standalone monitor page and accessible status link. */
.ip-shell button.ip-state-button{display:inline-flex;align-items:center;gap:5px;width:fit-content;border:1px solid #354a59;background:transparent;padding:3px 8px;font-size:12px;font-weight:500;border-radius:6px;line-height:1.5}
.ip-shell button.ip-state-button.ip-green{background:#1a3d38;border-color:#25564e;color:var(--green)}
.ip-shell button.ip-state-button.ip-warn{background:#3c302d;border-color:#644638;color:var(--orange)}
.ip-shell button.ip-state-button.ip-bad{background:#422c37;border-color:#724152;color:var(--red)}
.ip-shell button.ip-state-button:hover{border-color:currentColor}
.ip-standalone{position:fixed;inset:0;z-index:10000;overflow:auto;height:100%;min-height:0;min-width:0;background:#142321;display:flex;flex-direction:column;color-scheme:dark}
.ip-standalone-tools,.ip-standalone-footer{padding:8px 12px;display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;background:#152a29}
.ip-standalone .ip-mini-detached{position:relative;min-height:0;max-height:none;flex:1;overflow:visible;width:100%}
.ip-standalone .ip-mini-head{padding-top:6px}.ip-standalone .ip-mini-body{padding:10px 12px}
.ip-standalone-footer{border-top:1px solid var(--line);font-size:11px}.ip-standalone-footer .ip-btn{padding:3px 6px;font-size:11px}
/* 2.2.3: consistent status controls, stable plot geometry and isolated mini view. */
.ip-brand>div{display:flex;align-items:center;align-self:center;line-height:1}
.ip-shell .ip-brand button.ip-state-button,.ip-shell .ip-brand button.ip-status-guard{display:inline-flex;align-items:center;justify-content:center;height:28px;min-height:28px;padding:0 8px;margin:0;gap:5px;line-height:18px;font-size:12px;font-weight:500;letter-spacing:0;border-radius:6px;border:1px solid #354a59;background:transparent}
.ip-shell .ip-brand button.ip-green{background:#1a3d38;color:var(--green);border-color:#25564e}
.ip-shell .ip-brand button.ip-warn{background:#3c302d;color:var(--orange);border-color:#644638}
.ip-shell .ip-brand button.ip-bad{background:#422c37;color:var(--red);border-color:#724152}
.ip-plot>svg{width:100%;max-width:none;flex-shrink:0;align-self:stretch}
.ip-plot-empty{position:absolute;left:0;right:0;top:43%;text-align:center;pointer-events:none}
.ip-switch-record{margin:9px 0}.ip-exit-retry{font-size:12px;margin-top:6px}
.ips .ips-lan-picker{display:grid;gap:7px;flex:0 1 49%;min-width:145px}.ips .ips-lan-picker .ip-btn{justify-content:center}
html.iproxy-standalone-page [data-iproxy-standalone-hidden]{display:none!important}
html.iproxy-standalone-page :is(.showSide,#mainmenu-open,#menu-toggle,.menu-toggle,.sidebar-toggle,#toggle-menu){display:none!important}
html.iproxy-standalone-page .ip-standalone{z-index:2147483647}
@media(min-width:950px){.ip-live>.ip-stats{grid-template-columns:repeat(6,minmax(0,1fr))}}

/* 2.2.6 summary metrics and monitor actions */
/* Same-version UI layout correction. Keep exit action on the address row. */
.ip-mini-exit-head{display:flex;align-items:center;justify-content:space-between;gap:10px;min-height:32px;margin-bottom:3px}
.ip-mini-exit-head .ip-mini-address{flex:1;min-width:0}
.ip-shell .ip-mini .ip-mini-detect{flex:none;margin-left:auto;min-height:30px;padding:4px 9px;font-size:12px;line-height:18px;border:1px solid #438b78;border-radius:7px;color:var(--green);background:#1d4037}
.ip-shell .ip-mini .ip-mini-detect:not(:disabled):hover{color:#e3fff6;background:#295449;border-color:var(--green)}
.ip-mini-exit-feedback{font-size:11px;margin:0 0 7px;overflow-wrap:anywhere}
.ip-mini-total-grid{gap:8px;margin:8px 0 9px}
.ip-mini-total{padding:8px 9px;border-radius:7px;border:1px solid #ffffff18;background:#ffffff05;display:flex;flex-direction:column;gap:3px;min-width:0}
.ip-mini-total-label{color:#a3b8af;font-size:10px;white-space:normal;line-height:1.4}
.ip-mini-total-value{font-size:19px;font-weight:700;line-height:1.2;white-space:normal;overflow-wrap:anywhere;letter-spacing:-.3px}
.ip-rates>.ip-total-metric{border:1px solid var(--line);background:#ffffff04;border-radius:8px;padding:9px 10px;min-width:0}
.ip-rates>.ip-total-metric .ip-value{font-size:25px;overflow-wrap:anywhere}
.ip-rates>.ip-total-metric .ip-key{flex-wrap:wrap}
.ip-standalone-footer>.ip-muted{flex:1;min-width:100px;overflow-wrap:anywhere}
.ip-standalone-actions{display:flex;align-items:center;gap:5px;margin-left:auto;flex:none}
.ip-shell .ip-standalone-actions .ip-mini-dashboard{padding:4px 7px;min-height:28px;gap:4px}
.ip-shell .ip-standalone-actions .ip-icon{width:14px;height:14px}
@media(max-width:360px){.ip-mini-total-value{font-size:16px}.ip-mini-total{padding:6px}.ip-shell .ip-mini .ip-mini-detect{font-size:11px;padding:4px 7px}.ip-standalone-footer{gap:5px;padding:7px 9px}.ip-standalone-actions{gap:3px}}
.ip-mini-all:not(.ip-folded){--mini-h:530px}
.ip-mini-head .ip-mini-brief{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}

.ip-connections-dialog{width:min(1180px,95vw)!important}
.ip-conn-scroll{overflow:auto;border:1px solid var(--line);border-radius:10px;min-height:84px;max-height:58vh;scrollbar-width:thin}
.ip-conn-table{width:100%;border-collapse:collapse;table-layout:fixed;min-width:760px;text-align:left;font-size:12px}
.ip-conn-table th{position:sticky;top:0;z-index:1;background:#172734;color:var(--muted);font-size:12px;font-weight:600;text-align:left;padding:10px;white-space:nowrap}
.ip-conn-table td{padding:9px 10px;vertical-align:top;border-top:1px solid var(--line);overflow-wrap:anywhere;line-height:1.6}
.ip-conn-table th:first-child{width:31%}.ip-conn-table th:nth-child(2){width:19%}.ip-conn-table th:nth-child(3){width:16%}.ip-conn-table th:nth-child(4){width:16%}
.ip-conn-table tbody tr:hover{background:#ffffff08}.ip-conn-target{font-size:13px;font-weight:600;color:var(--fg)}.ip-conn-numeric{font-variant-numeric:tabular-nums}.ip-conn-summary{margin:6px 0 12px;line-height:1.7}.ip-conn-empty{padding:24px;text-align:center}.ip-connections-dialog .ip-modalfoot>.ip-muted{flex:1 1 220px}.ip-conn-wrap{overflow-wrap:anywhere}
`});
