const $ = s => document.querySelector(s);
const state = {scans:[], selected:null, report:null, tab:'summary', searchTimer:null, urlscan:null, listRequest:0, matchTotal:0, mapView:null, mapCleanup:null, imageCleanup:null, screenshotDialog:null, bulkInspectorDialog:null, selectedScanIds:new Set(), safeBrowsingStatus:null, reportRetry:false, sourceResponseIndex:null, sourceResponseTarget:null, pageTextView:null};
const openDirectorySections=[['summary','Page information'],['bulk','Open directory files'],['infrastructure','Domains & IPs'],['dns','DNS records'],['whois','Registration'],['technologies','Technologies']];
const reportParam = new URLSearchParams(location.search).get('report');
const reportMode = reportParam !== null;
if(reportMode)document.body.classList.add('report-window');
else document.body.classList.add('workspace-only');
function reportUrl(id){return '/?report='+encodeURIComponent(id)}
function node(tag, text='', cls=''){const n=document.createElement(tag);if(text!==null)n.textContent=String(text);if(cls)n.className=cls;return n}
function formatBytes(value){return value>=1048576?`${(value/1048576).toFixed(1)} MiB`:value>=1024?`${(value/1024).toFixed(1)} KiB`:`${value} B`}
function vendorSlug(name){
  const value=String(name||'').toLowerCase();
  if(value.includes('akamai'))return 'akamai';
  if(value.includes('cloudflare'))return 'cloudflare';
  if(value==='google cloud')return 'googlecloud';
  if(value.includes('adobe experience'))return 'adobe';
  if(value.includes('cloudfront')||value.includes('amazon'))return 'aws';
  if(value.includes('vercel'))return 'vercel';
  if(value.includes('azure')||value.includes('microsoft'))return 'azure';
  if(value==='f5'||value.startsWith('f5 '))return 'f5';
  if(value.includes('fastly'))return 'fastly';
  return null;
}
function vendorShortName(name){
  const value=String(name||'');
  if(value==='Akamai Edge Delivery')return 'Akamai';
  if(value==='Cloudflare Edge')return 'Cloudflare';
  if(value==='Adobe Experience Manager / Dispatcher')return 'Adobe AEM';
  if(value==='Amazon CloudFront')return 'CloudFront';
  return value;
}
function vendorMark(name){
  const slug=vendorSlug(name);
  if(slug){const img=node('img',null,'vendor-logo');img.src=`/vendor-logos/${slug}.svg`;img.alt='';img.loading='lazy';img.decoding='async';return img}
  const fallback=node('span',String(name||'?').slice(0,1).toUpperCase(),'vendor-logo vendor-logo-fallback');fallback.setAttribute('aria-hidden','true');return fallback;
}
const technologyLogoPaths={
  'akamai mpulse (boomerang)':'/vendor-logos/akamai.svg',
  'akamai':'/vendor-logos/akamai.svg',
  'cloudflare':'/vendor-logos/cloudflare.svg',
  'cloudflare bot management':'/vendor-logos/cloudflare.svg',
  'cloudflare web analytics':'/vendor-logos/cloudflare.svg',
  'adobe experience platform tags':'/vendor-logos/adobe.svg',
  'adobe launch':'/vendor-logos/adobe.svg',
  'adobe experience manager':'/vendor-logos/adobe.svg',
  '@adobe/helix-rum-js':'/vendor-logos/adobe.svg',
  'vercel':'/vendor-logos/vercel.svg',
  'amazon cloudfront':'/vendor-logos/aws.svg',
  'jquery':'/technology-logos/jquery.svg',
  'bootstrap':'/technology-logos/bootstrap.svg',
  'underscore.js':'/technology-logos/underscoredotjs.svg',
  'lodash':'/technology-logos/lodash.svg',
  'react':'/technology-logos/react.svg',
  'react dom':'/technology-logos/react.svg',
  'vue':'/technology-logos/vuedotjs.svg',
  'gsap':'/technology-logos/greensock.svg',
  'alpine.js':'/technology-logos/alpinedotjs.svg',
  'angular':'/technology-logos/angular.svg',
  'datadog rum':'/technology-logos/datadog.svg',
  'drupal':'/technology-logos/drupal.svg',
  'google adsense':'/technology-logos/googleadsense.svg',
  'google ads conversion':'/technology-logos/googleads.svg',
  'google analytics':'/technology-logos/googleanalytics.svg',
  'google tag manager':'/technology-logos/googletagmanager.svg',
  'google web server':'/technology-logos/google.svg',
  'doubleclick':'/technology-logos/googleads.svg',
  'doubleclick floodlight':'/technology-logos/googleads.svg',
  'hotjar':'/technology-logos/hotjar.svg',
  'hugo':'/technology-logos/hugo.svg',
  'joomla':'/technology-logos/joomla.svg',
  'laravel':'/technology-logos/laravel.svg',
  'matomo':'/technology-logos/matomo.svg',
  'matomo tag manager':'/technology-logos/matomo.svg',
  'meta pixel':'/technology-logos/meta.svg',
  'new relic browser':'/technology-logos/newrelic.svg',
  'next.js':'/technology-logos/nextdotjs.svg',
  'nuxt':'/technology-logos/nuxt.svg',
  'plausible analytics':'/technology-logos/plausibleanalytics.svg',
  'preact':'/technology-logos/preact.svg',
  'sentry':'/technology-logos/sentry.svg',
  'shopify':'/technology-logos/shopify.svg',
  'squarespace':'/technology-logos/squarespace.svg',
  'svelte':'/technology-logos/svelte.svg',
  'webflow':'/technology-logos/webflow.svg',
  'webpack':'/technology-logos/webpack.svg',
  'wix':'/technology-logos/wix.svg',
  'woocommerce':'/technology-logos/woocommerce.svg',
  'wordpress':'/technology-logos/wordpress.svg',
  'jetpack':'/technology-logos/wordpress.svg',
  'php':'/technology-logos/php.svg',
  'nginx':'/technology-logos/nginx.svg',
  'apache http server':'/technology-logos/apache.svg',
  'caddy':'/technology-logos/caddy.svg',
  'gunicorn':'/technology-logos/gunicorn.svg',
  'express':'/technology-logos/express.svg',
  'font-awesome':'/technology-logos/fontawesome.svg',
  'gatsby':'/technology-logos/gatsby.svg',
  'ghost':'/technology-logos/ghost.svg',
  'asp.net':'/technology-logos/dotnet.svg',
};
function technologyFallback(name){
  const words=String(name||'?').replace(/^@/,'').match(/[A-Za-z0-9]+/g)||['?'];
  const initials=(words.length>1?words[0][0]+words[1][0]:words[0].slice(0,2)).toUpperCase();
  const mark=node('span',initials,'technology-logo technology-logo-fallback');
  mark.setAttribute('aria-hidden','true');
  return mark;
}
function technologyMark(name){
  const path=technologyLogoPaths[String(name||'').toLowerCase()];
  if(!path)return technologyFallback(name);
  const img=node('img',null,'technology-logo');
  img.src=path;img.alt='';img.loading='lazy';img.decoding='async';
  img.addEventListener('error',()=>img.replaceWith(technologyFallback(name)),{once:true});
  return img;
}
const agentMarks={
  chromium:{browser:'chromium',browserName:'Chromium',os:'linux',osName:'Linux'},
  edge_windows:{browser:'edge',browserName:'Edge',os:'windows',osName:'Windows'},
  edge_macos:{browser:'edge',browserName:'Edge',os:'macos',osName:'macOS'},
  safari_macos:{browser:'safari',browserName:'Safari',os:'macos',osName:'macOS'},
  chrome_linux:{browser:'chrome',browserName:'Chrome',os:'linux',osName:'Linux'},
  firefox_linux:{browser:'firefox',browserName:'Firefox',os:'linux',osName:'Linux'},
  safari_ios:{browser:'safari',browserName:'Safari',os:'ios',osName:'iOS'},
  chrome_android:{browser:'chrome',browserName:'Chrome',os:'android',osName:'Android'},
};
function agentIdentity(scan){
  const identity=node('span','','agent-identity');
  const marks=agentMarks[scan.user_agent_icon_profile||scan.user_agent_profile];
  if(marks){
    const pair=node('span','','agent-icon-pair');
    for(const [kind,name] of [[marks.browser,`${marks.browserName} browser`],[marks.os,`${marks.osName} operating system`]]){
      const icon=node('img',null,'agent-icon');icon.src=`/agent-icons/${kind}.svg`;icon.alt=name;icon.width=18;icon.height=18;pair.append(icon);
    }
    identity.append(pair);
    identity.title=scan.user_agent_inferred?`Inferred legacy browser and OS: ${scan.user_agent_label}. Exact User-Agent was not recorded.`:`Selected User-Agent profile: ${scan.user_agent_label}. Browser engine: Chromium.`;
  }
  identity.append(node('span',scan.user_agent_label||'Not recorded','agent-label'));
  return identity;
}
function riskMark(score,level){
  const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
  svg.setAttribute('viewBox','0 0 90 100');svg.setAttribute('class','risk-mark');svg.dataset.level=String(level);
  svg.setAttribute('role','img');svg.setAttribute('aria-label',`Trash can fire level ${level} for attention score ${score} out of 100`);
  svg.innerHTML='<path class="flame flame-tall" d="M45 58C25 46 38 27 49 6c1 15 17 23 13 40-2 7-7 11-17 12Z" fill="#f36b36"/>'+
    '<path class="flame flame-mid" d="M29 59C13 50 17 38 20 24c8 7 16 17 16 29ZM45 58C29 45 36 31 42 17c3 10 16 16 14 28-1 6-5 11-11 13ZM61 59c15-9 13-22 9-35-7 9-15 18-16 29Z" fill="#f5a13d"/>'+
    '<path class="flame flame-low" d="M45 58c-11-8-4-17 1-27 2 8 11 16 5 24-2 2-4 3-6 3Z" fill="#ffd17a"/>'+
    '<path d="M23 49h44l-3.3 38a5 5 0 0 1-5 4H31.3a5 5 0 0 1-5-4L23 49Z" fill="#214557" stroke="#102c3b" stroke-width="2"/>'+
    '<path d="M20 44h50v9H20z" fill="#315c69" stroke="#102c3b" stroke-width="2" stroke-linejoin="round"/>'+
    '<path d="M35 39h20v5H35z" fill="#315c69" stroke="#102c3b" stroke-width="2"/>'+
    '<path d="m33 63 4 13 8-9 8 9 4-13" fill="none" stroke="#9ce8d6" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"/>';
  return svg;
}
function add(parent,...children){children.forEach(c=>parent.append(c));return parent}
function clear(parent){parent.replaceChildren();return parent}
function downloadIcon(){
  const icon=document.createElementNS('http://www.w3.org/2000/svg','svg');
  icon.setAttribute('viewBox','0 0 24 24');icon.setAttribute('class','download-icon');icon.setAttribute('aria-hidden','true');
  const path=document.createElementNS('http://www.w3.org/2000/svg','path');
  for(const [name,value] of [['d','M12 3v11m-4-4 4 4 4-4M4 18v2h16v-2'],['fill','none'],['stroke','currentColor'],['stroke-width','2.8'],['stroke-linecap','round'],['stroke-linejoin','round']])path.setAttribute(name,value);
  icon.append(path);return icon;
}
const actionIconPaths={
  '←':'M20 12H4m6-6-6 6 6 6',
  '→':'M4 12h16m-6-6 6 6-6 6',
  '↗':'M13 5h6v6m0-6-9 9M19 13v5a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1h5',
  '↻':'M20 11a8 8 0 1 1-2-5m2-3v5h-5'
};
function actionIcon(symbol){
  const holder=node('span','','action-icon');holder.setAttribute('aria-hidden','true');
  const icon=document.createElementNS('http://www.w3.org/2000/svg','svg');icon.setAttribute('viewBox','0 0 24 24');
  const path=document.createElementNS('http://www.w3.org/2000/svg','path');path.setAttribute('d',actionIconPaths[symbol]);
  icon.append(path);holder.append(icon);return holder;
}
function appendActionLabel(element,text){
  const label=String(text),leading=label.match(/^(←|↻)\s+/),trailing=label.match(/\s+(→|↗)$/);
  if(!leading&&!trailing){element.textContent=label;return}
  element.classList.add('icon-action');
  if(leading){element.append(actionIcon(leading[1]),node('span',label.slice(leading[0].length)))}
  else{element.classList.add('icon-trailing');element.append(node('span',label.slice(0,-trailing[0].length)),actionIcon(trailing[1]))}
}
function link(text,href,download=false){
  const a=node('a','',download?'action download-action':'action');a.href=href;
  if(download){a.download='';a.append(downloadIcon(),node('span',String(text).replace(/^↓\s*/,'')))}
  else {appendActionLabel(a,text);a.target=reportMode?'_self':'_blank';a.rel='noopener noreferrer'}
  return a;
}
function button(text,handler,cls='action'){const b=node('button','',cls);appendActionLabel(b,text);b.type='button';b.addEventListener('click',handler);return b}
function date(value){if(!value)return '—';const timestamp=new Date(value);return Number.isNaN(timestamp.getTime())?'—':timestamp.toISOString().replace('T',' ').slice(0,19)+' UTC'}
function pendingEnrichment(tab,report){
  if(!report)return false;
  const pending=items=>(items||[]).some(item=>item?.status==='queued'||item?.status==='running');
  if(report.bulk_mode){
    const yara=report.bulk_directory?.yara;
    const yaraPending=Boolean(report.bulk_directory?.downloaded&&(!yara||['queued','running'].includes(yara.status)));
    if(tab==='summary')return pending([report.bulk_directory,report.technology_analysis,report.whois])||pending(report.dns_records)||pending(report.ip_intel)||yaraPending;
    if(tab==='bulk')return pending([report.bulk_directory])||yaraPending;
    if(tab==='infrastructure')return pending(report.ip_intel);
    if(tab==='dns')return pending(report.dns_records);
    if(tab==='whois')return pending([report.whois]);
    if(tab==='technologies')return pending([report.technology_analysis]);
    return false;
  }
  if(tab==='infrastructure')return pending(report.ip_intel)||pending(report.shodan_intel);
  if(tab==='dns')return pending(report.dns_records)||pending(report.ip_intel);
  if(tab==='whois')return pending([report.whois]);
  if(tab==='technologies')return pending([report.technology_analysis]);
  if(tab==='api_keys')return pending([report.technology_analysis]);
  if(tab==='qr')return pending([report.qr_codes]);
  if(tab==='summary'&&pending([report.qr_codes]))return true;
  if(tab==='bulk')return pending([report.bulk_directory]);
  if(tab==='summary'&&pending([report.bulk_directory]))return true;
  if(tab==='summary'&&pending([report.technology_analysis]))return true;
  if(['summary','security'].includes(tab)&&report.dast?.replay&&pending([report.dast.replay]))return true;
  if(['summary','security'].includes(tab)){
    if(tab==='summary'&&pending([report.whois]))return true;
    if(pending(report.epss))return true;
    if(report.safe_browsing?.configured&&pending(report.safe_browsing.items))return true;
    const host=hostOf(report.final_url||report.target);
    const snapshot=(report.dns_records||[]).find(item=>item.domain===host);
    if(snapshot&&pending([snapshot]))return true;
    const addresses=new Set((snapshot?.records?.A||[]).map(item=>item.value));
    return pending((report.ip_intel||[]).filter(item=>addresses.has(item.ip)));
  }
  return false;
}
async function json(url,options){const response=await fetch(url,options);let data;try{data=await response.json()}catch{throw Error(`HTTP ${response.status}`)}if(response.status===401){location.replace('/login?next='+encodeURIComponent(location.pathname+location.search+location.hash));throw Error('Login required')}if(response.status===403&&data.error?.includes('default password')){location.replace('/setup?next='+encodeURIComponent(location.pathname+location.search+location.hash));throw Error(data.error)}if(!response.ok)throw Error(data.error||`HTTP ${response.status}`);return data}
function scanBusy(scan){return scan.status==='running'||scan.bulk_status==='running'||scan.yara_status==='running'}
function listSummary(total){
  const shown=state.scans.length,query=$('#search').value.trim();
  $('#total-scans').textContent=total;
  $('#search-status').textContent=query?`${shown} of ${state.matchTotal} matches`:`${shown} of ${total} scans`;
  $('#timeline-status').textContent=query?`${state.matchTotal} matches · Newest first`:'Grouped by status · Newest first';
  $('#search-toggle').classList.toggle('has-query',Boolean(query));
  $('#load-more').hidden=shown>=state.matchTotal;
}
async function refreshList(){
  const request=++state.listRequest,q=$('#search').value.trim();
  try{
    const result=await json('/api/scans'+(q?'?q='+encodeURIComponent(q):''));
    if(request!==state.listRequest)return;
    state.scans=result.scans;state.matchTotal=result.matched_total;
    for(const scan of result.scans)if(scanBusy(scan))state.selectedScanIds.delete(scan.id);
    renderList();listSummary(result.total);
    if(state.selected){const row=result.scans.find(s=>s.id===state.selected);if(row&&(row.status==='running'||row.status==='queued'||!state.report||row.component_count!==state.report.components.length||row.vulnerability_count!==state.report.vulnerabilities.length||pendingEnrichment(state.tab,state.report)))await selectScan(state.selected,false)}
  }catch(e){if(request===state.listRequest)$('#scan-list').textContent=e.message}
}
async function loadMoreScans(){
  const request=++state.listRequest,q=$('#search').value.trim(),offset=state.scans.length;
  const params=new URLSearchParams({offset:String(offset)});if(q)params.set('q',q);
  const more=$('#load-more');more.disabled=true;
  try{const result=await json('/api/scans?'+params);if(request!==state.listRequest)return;state.scans.push(...result.scans);state.matchTotal=result.matched_total;renderList();listSummary(result.total)}
  catch(e){$('#search-status').textContent=e.message}
  finally{more.disabled=false}
}
async function deleteScan(scan){
  if(!window.confirm(`Delete ${scan.host} · ${date(scan.created_at)}? Its report, saved files, and search entries will be permanently removed.`))return;
  try{
    await json(`/api/scans/${scan.id}`,{method:'DELETE'});
    if(reportMode){location.replace('/');return}
    state.selectedScanIds.delete(scan.id);
    if(state.selected===scan.id){state.selected=null;state.report=null;clear($('#report')).append(node('p','Scan deleted.','muted'))}
    await refreshList();
  }catch(error){window.alert(error.message)}
}
function updateSelectionBar(){
  const count=state.selectedScanIds.size;
  $('#selection-count').textContent=`${count} selected`;
  $('#delete-selected').disabled=count===0;
  $('#clear-selection').hidden=count===0;
  for(const checkbox of document.querySelectorAll('[data-scan-select]')){
    checkbox.checked=state.selectedScanIds.has(checkbox.value);
    checkbox.closest('tr')?.classList.toggle('selected',checkbox.checked);
  }
  const selectAll=$('#select-all-scans');
  if(selectAll){
    const eligible=state.scans.filter(scan=>!scanBusy(scan));
    const selected=eligible.filter(scan=>state.selectedScanIds.has(scan.id)).length;
    selectAll.disabled=eligible.length===0;
    selectAll.checked=eligible.length>0&&selected===eligible.length;
    selectAll.indeterminate=selected>0&&selected<eligible.length;
  }
}
async function deleteSelectedScans(){
  const ids=[...state.selectedScanIds];
  if(!ids.length)return;
  const noun=ids.length===1?'scan':'scans';
  if(!window.confirm(`Delete ${ids.length} selected ${noun}? Their reports, saved files, and search entries will be permanently removed.`))return;
  const deleteButton=$('#delete-selected');deleteButton.disabled=true;
  try{
    await json('/api/scans',{method:'DELETE',headers:{'Content-Type':'application/json'},body:JSON.stringify({ids})});
    state.selectedScanIds.clear();
    if(ids.includes(state.selected)){state.selected=null;state.report=null;clear($('#report')).append(node('p','Selected scans deleted.','muted'))}
    await refreshList();
  }catch(error){window.alert(error.message);await refreshList()}
  finally{updateSelectionBar()}
}
function renderList(){
  const list=clear($('#scan-list'));
  if(!state.scans.length){list.append(node('p',$('#search').value.trim()?'No scans match this search.':'No scans saved yet.','muted'));updateSelectionBar();return}
  const table=node('table','','history-table'),head=node('thead'),headRow=node('tr');
  const selectAll=node('input');selectAll.type='checkbox';selectAll.id='select-all-scans';selectAll.setAttribute('aria-label','Select all loaded scans that can be deleted');
  selectAll.addEventListener('change',()=>{for(const scan of state.scans)if(!scanBusy(scan)){if(selectAll.checked)state.selectedScanIds.add(scan.id);else state.selectedScanIds.delete(scan.id)}updateSelectionBar()});
  headRow.append(add(node('th','','history-select'),selectAll));
  for(const label of ['Site','URL','Browser profile','Route','Scanned','Tranco','HTTP codes','Fingerprint','Attention','Delivery / CDN','Traffic hits','Hosting signal','Load balancer','Status','Components','CVEs','Actions'])headRow.append(node('th',label));
  head.append(headRow);table.append(head);
  const inProgress=state.scans.filter(scan=>scan.status==='queued'||scanBusy(scan));
  const completed=state.scans.filter(scan=>scan.status==='completed'&&!scanBusy(scan));
  const failed=state.scans.filter(scan=>!['queued','running','completed'].includes(scan.status));
  const groups=[['In progress',inProgress,'No active scans.'],
                ['Completed',completed,'No completed scans.']];
  if(failed.length)groups.push(['Failed',failed,'']);
  for(const [label,scans,empty] of groups){
    const body=node('tbody','','history-group');
    const heading=node('tr','','history-group-row');
    const headingCell=node('th');headingCell.colSpan=headRow.children.length;headingCell.scope='rowgroup';
    headingCell.append(node('strong',label),node('span',`${scans.length} ${scans.length===1?'scan':'scans'}`,'history-group-count'));
    heading.append(headingCell);body.append(heading);
    if(!scans.length){const row=node('tr','','history-empty-row');const cell=node('td',empty,'muted');cell.colSpan=headRow.children.length;row.append(cell);body.append(row)}
    for(const scan of scans){
    const row=node('tr');row.tabIndex=0;row.setAttribute('aria-label',`Open report for ${scan.host}`);
    const checkbox=node('input');checkbox.type='checkbox';checkbox.value=scan.id;checkbox.dataset.scanSelect='';checkbox.checked=state.selectedScanIds.has(scan.id);checkbox.disabled=scanBusy(scan);checkbox.setAttribute('aria-label',`Select scan for ${scan.host} from ${date(scan.created_at)}`);
    if(checkbox.disabled)checkbox.title='Wait for scanning and file analysis to finish before deleting it';
    checkbox.addEventListener('change',()=>{if(checkbox.checked)state.selectedScanIds.add(scan.id);else state.selectedScanIds.delete(scan.id);updateSelectionBar()});
    const selection=add(node('td','','history-select'),checkbox);
    row.classList.toggle('selected',checkbox.checked);
    const site=node('td'),siteLink=node('a','','history-site');siteLink.href=reportUrl(scan.id);
    if(scan.status==='queued'||scanBusy(scan)){
      const loader=node('span','','timeline-wendy-loader '+(scan.status==='queued'?'queued':'running'));
      loader.setAttribute('aria-hidden','true');
      const activeLogo=node('img',null,'timeline-wendy-active');activeLogo.src='/brand.png';activeLogo.alt='';
      loader.append(activeLogo);siteLink.append(loader);
    }else if(scan.favicon_sha256){const icon=node('img');icon.src=`/api/scans/${scan.id}/favicon`;icon.alt='';siteLink.append(icon)}
    else{const fallback=node('img',null,'scan-icon-fallback');fallback.src='/brand.png';fallback.alt='';siteLink.append(fallback)}
    siteLink.append(node('strong',scan.host));site.append(siteLink);
    const codes=node('td','','history-codes'),values=scan.response_codes||[];
    if(values.length)values.forEach((code,index)=>{if(index)codes.append(node('span','→','code-arrow'));codes.append(node('span',code,'http-code '+(code>=500?'server-error':code>=400?'client-error':code>=300?'redirect':'ok')))});
    else codes.textContent='—';
    const fingerprintCell=node('td','','history-fingerprint');
    if(scan.site_fingerprint){
      const digest=fingerprintDigest(scan.site_fingerprint);
      const match=node('a',digest.slice(0,12),'mono fingerprint-link');
      match.href='/?q='+encodeURIComponent('fingerprint:'+digest);
      match.title='Find scans with site fingerprint '+digest;
      fingerprintCell.append(match);
    }else fingerprintCell.textContent='—';
    const riskCell=node('td','','history-risk');
    if(scan.risk_score!==null){riskCell.append(riskMark(scan.risk_score,scan.risk_level),node('strong',`${scan.risk_score}/100`));riskCell.title=`${scan.risk_label || 'Attention score'} — observed signals only`}
    else riskCell.textContent='—';
    const servingCell=node('td','','history-serving');
    const servingVendors=scan.serving_vendors||[];
    const cdnVendors=(scan.cdn_vendors||[]).filter(item=>item.scope==='External asset CDN');
    if(servingVendors.length||cdnVendors.length){
      const stack=node('div','','timeline-serving');
      for(const finding of servingVendors){
        const item=node('span','','timeline-serving-vendor');
        item.title=`${finding.name} · ${finding.scope||'First-party response'} · ${finding.confidence||'unknown'} confidence`;
        const scope=finding.scope==='Main page'?'main page':finding.scope==='First-party resource'?'resource':'navigation';
        item.append(vendorMark(finding.name),node('span',vendorShortName(finding.name)),node('small',scope));
        stack.append(item);
      }
      for(const finding of cdnVendors){
        const item=node('span','','timeline-serving-vendor');
        item.title=`${finding.name} · external asset CDN · ${finding.host}`;
        item.append(vendorMark(finding.name),node('span',finding.name),node('small','asset CDN'));
        stack.append(item);
      }
      servingCell.append(stack);
    }else servingCell.textContent='—';
    const trafficCell=node('td','','history-number');
    trafficCell.textContent=scan.traffic_status?String(scan.traffic_alert_count||0):'—';
    trafficCell.title=scan.traffic_status?'Zeek notices and Suricata rule matches':'Packet analysis was not captured for this scan';
    const hostingCell=node('td','','history-hosting');
    if(scan.hosting_provider){const badge=node('span','','hosting-badge');badge.append(vendorMark(scan.hosting_provider),node('span',scan.hosting_provider));hostingCell.append(badge);hostingCell.title=scan.hosting_service||'Cookie-based infrastructure signal'}
    else hostingCell.textContent='—';
    const balancerCell=node('td','','history-balancer');
    if(scan.hosting_service){
      const ambiguous=scan.hosting_service.startsWith('ARR affinity');
      const badge=node('span','','load-balancer-badge'+(ambiguous?' uncertain':''));
      badge.append(vendorMark(scan.hosting_provider),node('span',ambiguous?'ARR affinity · type unknown':scan.hosting_service));
      balancerCell.append(badge);
      balancerCell.title=ambiguous?'ARR affinity may indicate Azure App Service or a legacy Application Gateway; the cookie does not identify the exact load balancer.':`${scan.hosting_provider} · ${scan.hosting_service} (cookie evidence)`;
    }else balancerCell.textContent='—';
    const deleteButton=button('Delete',()=>deleteScan(scan),'action delete-action');
    deleteButton.disabled=scanBusy(scan);
    if(deleteButton.disabled)deleteButton.title='Wait for scanning and file analysis to finish before deleting it';
    const trancoCell=node('td',scan.tranco_rank?`#${Number(scan.tranco_rank).toLocaleString()}`:scan.tranco_list_id?'Outside top 1M':'—','history-number');
    trancoCell.title=scan.tranco_list_id?`Tranco list ${scan.tranco_list_id} · ${scan.tranco_list_date}${scan.tranco_domain?' · ranked domain '+scan.tranco_domain:''}`:'Tranco ranking not loaded';
    const statusCell=node('td');
    const postprocessing=scan.bulk_status==='running'?'DOWNLOADING':scan.yara_status==='running'?'ANALYZING':'';
    statusCell.append(node('span',postprocessing||scan.status.toUpperCase(),'status '+(postprocessing?'running':scan.status)));
    if(scan.yara_status==='running')statusCell.append(node('small','YARA-X','muted'));
    row.append(selection,site,node('td',scan.target,'history-url mono'),add(node('td','','history-agent'),agentIdentity(scan)),add(node('td'),node('span',scan.network_mode==='tor'?'Tor':'Direct','route-badge '+(scan.network_mode==='tor'?'tor':'direct'))),node('td',date(scan.created_at),'history-date'),trancoCell,codes,fingerprintCell,riskCell,servingCell,trafficCell,hostingCell,balancerCell,statusCell,node('td',scan.component_count,'history-number'),node('td',scan.vulnerability_count,'history-number'),add(node('td'),deleteButton));
    row.addEventListener('click',event=>{if(!event.target.closest('a,button,input'))siteLink.click()});
    row.addEventListener('keydown',event=>{if(event.target===row&&(event.key==='Enter'||event.key===' ')){event.preventDefault();siteLink.click()}});
    body.append(row);
    }
    table.append(body);
  }
  list.append(table);
  updateSelectionBar();
}
async function selectScan(id,updateAddress=true){
  if(state.selected!==id&&state.screenshotDialog?.open)state.screenshotDialog.close();
  if(state.selected!==id)state.mapView=null;
  state.selected=id;
  if(updateAddress){if(reportMode)history.replaceState(null,'',reportUrl(id));else location.hash='scan='+id}
  if(!reportMode)renderList();
  try{state.report=await json('/api/scans/'+id);state.reportRetry=false;renderReport()}
  catch(e){
    state.report=null;
    state.reportRetry=e.message!=='Scan not found';
    const report=clear($('#report'));
    if(e.message==='Scan not found'){
      report.append(node('h2','Report unavailable'),node('p','This scan has been deleted.','message'));
      const back=node('a','View scan history','action');back.href='/';report.append(back);
    }else{
      report.append(node('p','Report unavailable. Retrying in 4 seconds.','message error'));
      report.append(button('Retry now',()=>selectScan(id,false),'action'));
    }
  }
}
function reportAction(label,path){return link(label,`/api/scans/${state.selected}/${path}`,true)}
function hostOf(url){try{return new URL(url).hostname}catch{return ''}}
async function sha256Text(value){
  const digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map(byte=>byte.toString(16).padStart(2,'0')).join('');
}
function fingerprintDigest(value){return String(value||'').replace(/^sg[12]:/i,'')}
function unique(values){return [...new Set(values.filter(Boolean))]}
function dataList(entries,cls='data-grid'){const grid=node('dl','',cls);for(const [name,value] of entries){const term=node('dd');if(value instanceof Node)term.append(value);else term.textContent=String(value??'—');add(grid,node('dt',name),term)}return grid}
function setReportTab(name,targetSelector=''){
  if(state.report?.bulk_mode&&!openDirectorySections.some(([key])=>key===name))return;
  state.tab=name;renderReport();
  if(targetSelector){const target=$('.tab-panel '+targetSelector)||$('.tab-panel');target?.scrollIntoView({block:'start'})}
}
function summaryCount(value,label,tab,target){
  const count=button(String(value),()=>setReportTab(tab,target),'summary-count-link');
  count.setAttribute('aria-label',`View ${value} ${label}`);return count;
}
function servingReport(s){
  const card=node('section','','summary-panel serving-panel');
  card.append(node('h3','Serving stack'));
  const findings=s.serving?.findings||[];
  if(!findings.length){card.append(node('p','No serving stack signatures found.','muted'));return card}
  card.append(node('p','Based on first-party responses and verified certificates. Open a finding for its signals and source.','muted'));
  for(const finding of findings){
    const row=node('details','','serving-finding');
    const heading=node('summary');
    heading.append(vendorMark(finding.name));
    heading.append(node('strong',finding.name),node('span',finding.category,'tag'),node('span',finding.scope||'First-party response','tag'),node('span',finding.confidence+' confidence','muted'));
    row.append(heading);
    const body=node('div','','serving-finding-body');
    body.append(node('p',finding.explanation,'muted'));
    for(const item of finding.evidence||[])body.append(node('p',`${item.header}: ${item.value} · ${item.status_code||'—'} · ${item.response_url}`,'mono serving-evidence'));
    if(finding.supporting_url)body.append(node('p',`Supporting AEM asset path: ${finding.supporting_url}`,'mono serving-evidence'));
    row.append(body);card.append(row);
  }
  return card;
}
function cdnReport(s){
  const card=node('section','','summary-panel serving-panel cdn-panel');
  card.append(node('h3','CDN and edge delivery'));
  const findings=s.serving?.cdn_findings||[];
  if(!findings.length){card.append(node('p','No CDN signatures found in headers or asset hosts.','muted'));return card}
  card.append(node('p','Site edge signals come from first-party responses and certificates. External asset CDNs do not identify the site’s host or prove caching.','muted'));
  for(const finding of findings){
    const row=node('details','','serving-finding');
    const heading=node('summary');
    heading.append(vendorMark(finding.name),node('strong',finding.name),node('span',finding.scope,'tag'),node('span',finding.host,'mono cdn-host'));
    if(finding.request_count!==null)heading.append(node('span',`${finding.request_count} request${finding.request_count===1?'':'s'}`,'muted'));
    row.append(heading);
    const body=node('div','','serving-finding-body');
    if(finding.cache_status)body.append(node('p',`Main-page cache status: ${finding.cache_status}. This describes that response only.`,'muted'));
    for(const item of finding.evidence||[]){
      const signal=item.header?`${item.header}: ${item.value}`:item.resource_type||'resource';
      body.append(node('p',`${signal} · ${item.status_code??'—'} · ${item.response_url}`,'mono serving-evidence'));
    }
    row.append(body);card.append(row);
  }
  return card;
}
function hostingReport(s){
  const h=s.hosting,card=node('section','','summary-panel hosting-panel');
  card.append(node('h3','Hosting, load balancer & application cookies'));
  if(!h){card.append(node('p','Cookie inspection is pending for this scan.','muted'));return card}
  if(h.providers.length){
    for(const provider of h.providers){
      const line=node('div','','hosting-provider');
      const heading=node('div','','hosting-provider-title');
      heading.append(vendorMark(provider.name),node('strong',provider.name));
      line.append(heading,node('span',provider.service+' · '+provider.confidence+' confidence','muted'));
      line.append(node('small','Cookie evidence: '+provider.evidence.map(item=>item.cookie).join(', '),'mono'));
      card.append(line);
    }
  }else card.append(node('p','No recognized hosting or load balancer cookie was observed.','muted'));
  if(h.applications?.length){
    card.append(node('h4','Application runtime signals','subheading'));
    for(const signal of h.applications){
      const line=node('div','','hosting-provider application-signal');
      line.append(node('strong',`Likely ${signal.name}`),node('span',signal.confidence+' confidence · version unknown','muted'));
      line.append(node('small','Cookie evidence: '+signal.evidence.map(item=>item.cookie).join(', '),'mono'));
      line.append(node('p',signal.explanation,'muted'));
      card.append(line);
    }
  }
  const details=node('details','','cookie-inspector');
  details.append(node('summary',`Inspect cookies (${h.cookies.length})`));
  if(!h.cookies.length)details.append(node('p','No first-party cookies were captured.','muted'));
  for(const cookie of h.cookies){
    const entry=node('details','','cookie-entry');
    const heading=node('summary');
    if(cookie.provider)heading.append(vendorMark(cookie.provider));
    heading.append(node('span',cookie.name+(cookie.provider?' · '+cookie.provider+' / '+cookie.service:'')));
    entry.append(heading);
    entry.append(dataList([['Domain',cookie.domain],['Path',cookie.path],['Sources',cookie.sources.join(', ')],['Seen',cookie.observations],['Secure',cookie.secure?'Yes':'No'],['HttpOnly',cookie.http_only?'Yes':'No'],['SameSite',cookie.same_site||'—'],['First response',cookie.response_url]],'data-grid'));
    details.append(entry);
  }
  card.append(details,node('p','Cookie values are hidden. These signals suggest a delivery or application layer, not the origin stack.','muted'));
  card.append(button('View all captured cookies →',()=>setReportTab('security','.security-cookies'),'text-action'));
  return card;
}
function riskReport(risk){
  const findings=(risk.sections||[]).filter(section=>section.points>0);
  const potential=risk.advisory_matches?.potential||0;
  const card=node('section','','risk-panel risk-level-'+risk.level+(findings.length||potential?'':' no-findings'));
  const identity=node('div','','risk-identity');
  identity.append(riskMark(risk.score,risk.level));
  const value=node('div','','risk-value');value.append(node('strong',String(risk.score)),node('span','/ 100 attention points'),node('small',risk.label));
  identity.append(value);card.append(identity);
  if(!findings.length&&!potential)return card;
  const method=node('div','','risk-method');
  if(findings.length){
    method.append(node('h3','Scored findings'));
    const breakdown=node('div','','risk-breakdown');
    for(const section of findings){
      const row=node('div','','risk-breakdown-row');
      row.append(node('span',section.name),node('strong',`+${section.points}`));
      if(section.details?.length){const list=node('ul','','risk-finding-details');for(const detail of section.details)list.append(node('li',detail));row.append(list)}
      breakdown.append(row);
    }
    method.append(breakdown);
  }
  if(potential){
    const note=node('div','','risk-unscored');
    note.append(node('strong',`${potential} potential advisory ${potential===1?'match':'matches'}`),
      node('p','Based on product fingerprints. These matches add 0 points until a package version is confirmed.','muted'),
      button('Review advisory matches →',()=>setReportTab('security','.advisory-list'),'text-action'));
    method.append(note);
  }
  card.append(method);return card;
}
function scanLoading(s){
  const running=s.status==='running';
  const card=node('section','','scan-loading '+s.status);
  card.setAttribute('role','status');
  const portrait=node('div','','scan-loading-portrait');portrait.setAttribute('aria-hidden','true');
  const image=node('img');image.src='/brand.png';image.alt='';
  portrait.append(image,node('span','','scan-loading-sweep'));
  const copy=node('div','','scan-loading-copy');
  copy.append(node('p',running?'SCAN IN PROGRESS':'SCAN QUEUED','scan-loading-eyebrow'),
              node('h3',running?'Scanning site':'Waiting for a scanner'),
              node('p',running?'Capturing page and network evidence.':'Your scan will start shortly.','scan-loading-description'),
              node('p','Refreshes every 4 seconds.','scan-loading-refresh'));
  card.append(portrait,copy);
  return card;
}
function renderReport(){
  state.mapCleanup?.();state.mapCleanup=null;
  state.imageCleanup?.();state.imageCleanup=null;
  const s=state.report,root=clear($('#report'));if(!s)return;
  state.safeBrowsingStatus=safeBrowsingStatus(s);
  document.title=`${s.host} · Wendy`;
  const header=node('div','','report-head report-head-expanded');
  const identity=node('div','','report-identity');
  if(s.favicon_sha256){const icon=node('img',null,'report-favicon');icon.src=`/api/scans/${s.id}/favicon`;icon.alt='';identity.append(icon)}
  const title=node('div');add(title,node('p',s.bulk_mode?'OPEN DIRECTORY':'SITE ANALYSIS','report-eyebrow'),node('h2',s.host));
  const subtitle=node('div','','report-subtitle');add(subtitle,node('span',s.status.toUpperCase(),'status '+s.status),node('span',date(s.created_at)),node('span',s.target,'mono'),add(node('span','','browser-profile-badge'),agentIdentity(s)),node('span',s.network_mode==='tor'?'Via Tor':'Direct','route-badge '+(s.network_mode==='tor'?'tor':'direct')));title.append(subtitle);identity.append(title);
  const actions=node('div','','report-actions');
  if(reportMode)actions.append(link('← Home','/'))
  if(s.status==='completed'&&!s.bulk_mode)add(actions,reportAction('↓ Report archive','archive'),reportAction('↓ SBOM','sbom'));
  actions.append(button('↻ Rescan',async()=>{try{const r=await json(`/api/scans/${s.id}/rescan`,{method:'POST'});await refreshList();selectScan(r.id)}catch(e){alert(e.message)}}));
  const deleteButton=button('Delete scan',()=>deleteScan(s),'action delete-action');
  deleteButton.disabled=s.status==='running'||s.bulk_directory?.status==='running'||s.bulk_directory?.yara?.status==='running';
  if(deleteButton.disabled)deleteButton.title='Wait for scanning and file analysis to finish before deleting this report';
  actions.append(deleteButton);
  header.append(identity,actions);root.append(header);
  if(s.status!=='completed'){
    if(s.status==='queued'||s.status==='running')root.append(scanLoading(s));
    else root.append(node('div',s.error||'Scan failed','message error'));
    attemptsReport(root,s,s.status==='failed');
    if(s.status==='failed'&&s.browser&&!s.bulk_mode)browserReport(root,s);
    return;
  }
  const responses=s.responses||[];
  const legacy=responses.some(r=>r.capture_mode==='legacy-main');
  const domains=unique([...responses.map(r=>hostOf(r.response_url)),...s.connections.map(c=>c.host)]);
  const ips=unique(s.connections.map(c=>c.ip));
  const sections=s.bulk_mode?openDirectorySections:[['summary','Summary'],['http','HTTP'],['files','Files'],['qr','QR codes'],['definitions','Definitions'],['traffic','Traffic'],['performance','Performance'],['browser','Browser'],['surface','Page surface'],['infrastructure','Domains & IPs'],['dns','DNS records'],['whois','Registration'],['technologies','Technologies'],['api_keys','API keys'],['security','Security'],['content','Content'],['urlscan','urlscan.io']];
  if(!sections.some(([key])=>key===state.tab))state.tab='summary';
  if(!s.bulk_mode){
    const narrative=node('div','','scan-narrative');
    narrative.append(summaryCount(responses.length,'HTTP responses','http','.request-list'),document.createTextNode(legacy?` archived main-page response${responses.length===1?'':'s'} indexed; `:` observed HTTP response${responses.length===1?'':'s'} across `));
    narrative.append(summaryCount(domains.length,'domains','infrastructure','.domain-list'),document.createTextNode(legacy?' contacted domains and ':' domains and '));
    narrative.append(summaryCount(ips.length,'connected IPs','infrastructure','.ip-intel-list'),document.createTextNode(legacy?' connected IPs were observed. ':' connected IPs. '));
    narrative.append(node('span','Findings reflect captured public evidence.'));
    root.append(narrative);
    if(s.risk)root.append(riskReport(s.risk));
  }
  const metrics=node('div','','metrics report-metrics');
  const metricRows=s.bulk_mode?[
    [s.bulk_directory?.downloaded||0,'Directory files','bulk','.bulk-files-list'],
    [domains.length,'Domains','infrastructure','.domain-list'],
    [ips.length,'Connected IPs','infrastructure','.ip-intel-list'],
    [s.components.length,'Technologies','technologies','.tech-list']
  ]:[
    [responses.length,legacy?'Indexed responses':'HTTP responses','http','.request-list'],
    [domains.length,'Domains','infrastructure','.domain-list'],
    [ips.length,'Connected IPs','infrastructure','.ip-intel-list'],
    [s.components.length,'Technologies','technologies','.tech-list'],
    [s.technology_analysis?.api_keys?.findings?.length||0,'API key candidates','api_keys','.api-key-list'],
    [s.qr_codes?.items?.length||0,'QR URLs','qr','.qr-list'],
    [groupDastFindings(s.dast?.findings||[]).length,'Security Rules','security','.dast-panel'],
    [s.vulnerabilities.length,'Advisory matches','security','.advisory-list']
  ];
  for(const [value,label,tab,target] of metricRows){
    const card=button('',()=>setReportTab(tab,target),'metric metric-link');
    card.setAttribute('aria-label',`View ${value} ${label}`);
    card.append(node('strong',value),node('span',label));metrics.append(card);
  }
  root.append(metrics);
  const tabs=node('div','','tabs report-tabs');
  for(const [key,label] of sections)tabs.append(button(label,()=>setReportTab(key),'tab'+(state.tab===key?' active':'')));
  root.append(tabs);
  const panel=node('div','','tab-panel');root.append(panel);
  ({summary:summaryReport,http:httpReport,files:filesReport,qr:qrReport,bulk:bulkReport,definitions:definitionsReport,traffic:trafficReport,performance:performanceReport,browser:browserReport,surface:surfaceReport,infrastructure:infrastructureReport,dns:dnsReport,whois:whoisReport,technologies,api_keys:apiKeysReport,security:securityReport,content:contentReport,urlscan})[state.tab](panel,s);
}
function attemptsReport(panel,s,open=false){
  const attempts=s.target_attempts||[];if(!attempts.length)return;
  const selected=attempts.find(item=>item.outcome==='selected'||item.outcome==='selected_http_error');
  const section=node('details','','network-raw address-attempts');section.open=open;
  section.append(node('summary',`Address attempts (${attempts.length})${selected?' · '+selected.url:''}`));
  for(const item of attempts){
    const row=node('div','','attempt-row');
    row.append(node('code',item.status_code??'—','status-code'),node('span',item.url,'mono'),node('strong',item.outcome==='selected'?'Selected':item.outcome==='available'?'Available':item.outcome==='selected_http_error'?'Selected (HTTP error)':item.outcome==='http_error'?'HTTP error':'Failed'));
    if(item.final_url&&item.final_url!==item.url)row.append(node('small','→ '+item.final_url,'muted'));
    if(item.error)row.append(node('small',item.error,'muted'));
    section.append(row);
  }
  panel.append(section);
}
function openScreenshotViewer(s,preferred=null){
  const kind=preferred&&(preferred==='screenshot'?s.screenshot_path:s.viewport_path)?preferred:s.screenshot_path?'screenshot':s.viewport_path?'viewport':null;
  if(!kind)return;
  if(state.screenshotDialog?.open)state.screenshotDialog.close();
  const dialog=node('dialog','','screenshot-viewer');
  dialog.setAttribute('aria-label',`Screenshot of ${s.host}`);
  const toolbar=node('div','','screenshot-viewer-toolbar');
  const title=node('div','','screenshot-viewer-title');
  title.append(node('strong',s.host),node('span',kind==='screenshot'?'Full-page screenshot':'Viewport screenshot','muted'));
  const controls=node('div','','screenshot-viewer-controls');
  const image=node('img',null,'screenshot-viewer-image');
  image.src=`/api/scans/${s.id}/${kind}`;
  image.alt=`${kind==='screenshot'?'Full-page':'Viewport'} screenshot of ${s.host}`;
  const canvas=node('div','','screenshot-viewer-canvas');canvas.append(image);
  let zoom=1,fitMode=true;
  const zoomLabel=node('span','Fit','screenshot-zoom-label');
  function setZoom(value){
    if(!image.naturalWidth)return;
    fitMode=false;
    zoom=Math.max(0.05,Math.min(3,value));
    image.style.width=`${Math.round(image.naturalWidth*zoom)}px`;
    zoomLabel.textContent=`${Math.round(zoom*100)}%`;
  }
  function fitWidth(){
    if(!image.naturalWidth)return;
    fitMode=true;
    zoom=Math.min(1,Math.max(0.05,(canvas.clientWidth-32)/image.naturalWidth));
    image.style.width=`${Math.round(image.naturalWidth*zoom)}px`;
    zoomLabel.textContent='Fit';
    canvas.scrollTo(0,0);
  }
  const fitButton=button('Fit width',fitWidth,'action');
  const zoomOut=button('−',()=>setZoom(zoom/1.25),'action screenshot-zoom-button');zoomOut.setAttribute('aria-label','Zoom out');
  const actualButton=button('100%',()=>setZoom(1),'action');
  const zoomIn=button('+',()=>setZoom(zoom*1.25),'action screenshot-zoom-button');zoomIn.setAttribute('aria-label','Zoom in');
  const download=reportAction('↓ Download',kind);
  const close=button('Close',()=>dialog.close(),'action');
  controls.append(fitButton,zoomOut,zoomLabel,zoomIn,actualButton,download,close);
  toolbar.append(title,controls);dialog.append(toolbar,canvas);
  image.addEventListener('load',fitWidth);
  image.addEventListener('error',()=>{canvas.replaceChildren(node('p','Screenshot could not be loaded.','message error'))});
  dialog.addEventListener('click',event=>{if(event.target===dialog)dialog.close()});
  const resizeController=new AbortController();
  dialog.addEventListener('close',()=>{resizeController.abort();dialog.remove();if(state.screenshotDialog===dialog)state.screenshotDialog=null});
  window.addEventListener('resize',()=>{if(dialog.open&&fitMode)fitWidth()},{signal:resizeController.signal});
  document.body.append(dialog);state.screenshotDialog=dialog;dialog.showModal();
  if(image.complete&&image.naturalWidth)fitWidth();
  close.focus();
}
function openResponseImageViewer(s,item){
  if(state.screenshotDialog?.open)state.screenshotDialog.close();
  const dialog=node('dialog','','screenshot-viewer');
  dialog.setAttribute('aria-label',`Captured image ${item.filename||item.response_url}`);
  const toolbar=node('div','','screenshot-viewer-toolbar');
  const title=node('div','','screenshot-viewer-title response-viewer-title');
  title.append(node('strong',item.filename||'Captured image'),node('span',item.response_url,'muted'));
  const controls=node('div','','screenshot-viewer-controls');
  const canvas=node('div','','screenshot-viewer-canvas');
  const image=node('img',null,'screenshot-viewer-image');
  image.alt=`Larger preview of ${item.filename||item.response_url}`;
  canvas.append(image);
  let zoom=1,fitMode=true;
  const zoomLabel=node('span','Fit','screenshot-zoom-label');
  function setZoom(value){
    if(!image.naturalWidth)return;
    fitMode=false;zoom=Math.max(0.1,Math.min(4,value));
    image.style.width=`${Math.round(image.naturalWidth*zoom)}px`;
    zoomLabel.textContent=`${Math.round(zoom*100)}%`;
  }
  function fitWidth(){
    if(!image.naturalWidth)return;
    fitMode=true;zoom=Math.min(1,Math.max(0.1,(canvas.clientWidth-32)/image.naturalWidth));
    image.style.width=`${Math.round(image.naturalWidth*zoom)}px`;
    zoomLabel.textContent='Fit';canvas.scrollTo(0,0);
  }
  const fit=button('Fit width',fitWidth,'action');
  const zoomOut=button('−',()=>setZoom(zoom/1.25),'action screenshot-zoom-button');zoomOut.setAttribute('aria-label','Zoom out');
  const actual=button('100%',()=>setZoom(1),'action');
  const zoomIn=button('+',()=>setZoom(zoom*1.25),'action screenshot-zoom-button');zoomIn.setAttribute('aria-label','Zoom in');
  const download=link('↓ Download image',`/api/scans/${s.id}/responses/${item.response_index}/body`,true);
  const close=button('Close',()=>dialog.close(),'action');
  controls.append(fit,zoomOut,zoomLabel,zoomIn,actual,download,close);
  toolbar.append(title,controls);dialog.append(toolbar,canvas);
  image.addEventListener('load',fitWidth);
  image.addEventListener('error',()=>canvas.replaceChildren(node('p','Larger image preview is unavailable.','message error')));
  image.src=`/api/scans/${s.id}/responses/${item.response_index}/image-preview`;
  dialog.addEventListener('click',event=>{if(event.target===dialog)dialog.close()});
  const resizeController=new AbortController();
  dialog.addEventListener('close',()=>{resizeController.abort();dialog.remove();if(state.screenshotDialog===dialog)state.screenshotDialog=null});
  window.addEventListener('resize',()=>{if(dialog.open&&fitMode)fitWidth()},{signal:resizeController.signal});
  document.body.append(dialog);state.screenshotDialog=dialog;dialog.showModal();
  if(image.complete&&image.naturalWidth)fitWidth();
  close.focus();
}
function pageInformationPanel(s){
  const mainHost=hostOf(s.final_url||s.target);
  const mainConnection=s.connections.find(c=>c.host===mainHost);
  const dnsSnapshot=(s.dns_records||[]).find(item=>item.domain===mainHost)||
    (s.dns_records||[]).find(item=>item.domain===s.host);
  const resolverAnswers=node('div');
  for(const [key,label] of [['local','Local'],['cloudflare','Cloudflare'],['google','Google'],['opendns','OpenDNS']]){
    const source=dnsSnapshot?.resolvers?.[key]||(key==='local'?dnsSnapshot:null);
    for(const record of source?.records?.A||[]){
      if(record.value)resolverAnswers.append(node('div',`${label}: ${record.value}`));
    }
  }
  const facts=node('section','','summary-panel');
  facts.append(node('h3','Page information'));
  const factsData=[['Submitted URL',s.target],['Final URL',s.final_url],['Network route',s.network_mode==='tor'?'Tor':'Direct'],['Browser profile',s.user_agent_label],['User-Agent',s.user_agent||'Not recorded'],['HTTP referrer',s.referrer_url||'Not set'],['Main IP',s.network_mode==='tor'?'Not observed via Tor':mainConnection?.ip||s.resolved_ips[0]]];
  const trancoValue=node('span');
  if(s.tranco_list_id){
    const source=node('a',s.tranco_rank?`#${Number(s.tranco_rank).toLocaleString()}`:'Outside top 1,000,000');
    source.href=`https://tranco-list.eu/list/${encodeURIComponent(s.tranco_list_id)}/1000000`;
    source.target='_blank';source.rel='noopener noreferrer';
    trancoValue.append(source,node('span',` · ${s.tranco_domain||s.host} · ${s.tranco_list_date} · list ${s.tranco_list_id}`,'muted'));
  }else trancoValue.textContent='Ranking pending';
  factsData.push(['Tranco rank',trancoValue]);
  if(resolverAnswers.childElementCount)factsData.push(['DNS answers',resolverAnswers]);
  if(!s.whois?.provider_raw&&s.whois?.nameserver_products?.length)factsData.push(['Nameserver',s.whois.nameserver_products.join(', ')]);
  factsData.push(['HTTP status',s.status_code],['TLS',s.tls?.tls_version],['Certificate trust',certificateTrust(s.tls).label],['Google Safe Browsing',safeBrowsingStatus(s)],['Scanned',date(s.finished_at)]);
  facts.append(dataList(factsData,'data-grid summary-facts'));
  return facts;
}
function summaryReport(panel,s){
  if(s.bulk_mode){panel.append(pageInformationPanel(s));return}
  const responses=s.responses||[];
  const domains=unique([...responses.map(r=>hostOf(r.response_url)),...s.connections.map(c=>c.host)]);
  const hero=node('div','','summary-layout');
  const visual=node('section','','summary-panel screenshot-panel');
  visual.append(node('h3','Screenshot'));
  if(s.viewport_path){const preview=button('',()=>openScreenshotViewer(s),'screenshot-preview');preview.setAttribute('aria-label',`View full-page screenshot of ${s.host}`);const image=node('img',null,'report-screenshot');image.src=`/api/scans/${s.id}/viewport`;image.alt=`Viewport screenshot of ${s.host}`;preview.append(image);visual.append(preview)}
  else visual.append(node('p','Screenshot unavailable.','muted'));
  if(s.screenshot_path){const actions=node('div','','screenshot-actions');actions.append(button('View screenshot',()=>openScreenshotViewer(s),'action'),reportAction('↓ Download','screenshot'));visual.append(actions)}
  hero.append(visual,pageInformationPanel(s));panel.append(hero);
  panel.append(servingReport(s));
  panel.append(cdnReport(s));
  panel.append(hostingReport(s));
  panel.append(verificationSummary(s));
  const fingerprint=node('section','','summary-panel fingerprint-panel');
  fingerprint.append(node('h3','Site fingerprint'));
  if(s.site_fingerprint){
    const digest=fingerprintDigest(s.site_fingerprint);
    fingerprint.append(node('code',digest,'mono fingerprint-value'));
  fingerprint.append(node('p',s.site_fingerprint.startsWith('sg2:')?'SHA-256 of page structure, declared assets, generator, and normalized body text. Excludes the title.':'Legacy fingerprint. Rescan to include page structure and body text.','muted'));
    const actions=node('div','','inline-actions');
    const copy=button('Copy fingerprint',async()=>{try{await navigator.clipboard.writeText(digest);copy.textContent='Copied'}catch{copy.textContent='Copy unavailable'}});
    const matches=link('Find matching scans →','/?q='+encodeURIComponent('fingerprint:'+digest));
    actions.append(copy,matches);fingerprint.append(actions);
    const details=node('details','','fingerprint-inputs');details.append(node('summary',`Fingerprint inputs (${s.fingerprint_features.length})`),node('pre',s.fingerprint_features.join('\n'),'code'));fingerprint.append(details);
  }else fingerprint.append(node('p','No fingerprint is available for this scan.','muted'));
  panel.append(fingerprint);
  attemptsReport(panel,s);
  const split=node('div','','summary-layout summary-details');
  const tech=node('section','','summary-panel');tech.append(node('h3','Detected technologies'));
  if(s.components.length){const chips=node('div','','tech-chips');const conflicts=new Set((s.technology_analysis?.findings||[]).filter(item=>item.version_conflict).map(item=>item.name.toLowerCase()));for(const component of s.components){const chip=button('',()=>setReportTab('technologies'),'tech-chip');const suffix=component.version?' '+component.version:conflicts.has(component.name.toLowerCase())?' · conflicting versions':'';chip.append(technologyMark(component.name),node('span',component.name+suffix));chips.append(chip)}tech.append(chips)}
  else tech.append(node('p','No identifiable public components.','muted'));
  tech.append(button('View evidence →',()=>setReportTab('technologies'),'text-action'));
  const infra=node('section','','summary-panel');infra.append(node('h3','Domains & IPs'));
  const counts=node('p','','muted summary-counts');
  counts.append(summaryCount(domains.length,'observed domains','infrastructure','.domain-list'),document.createTextNode(' observed domains · '),
    summaryCount(unique(s.connections.map(c=>c.ip)).length,'connected IPs','infrastructure','.ip-intel-list'),document.createTextNode(' connected IPs · '),
    summaryCount(s.resolved_ips.length,'primary DNS answers','infrastructure','.ip-pills'),document.createTextNode(' primary DNS answers'));
  infra.append(counts);
  const list=node('div','','mini-list');for(const host of domains.slice(0,6)){const addresses=unique(s.connections.filter(c=>c.host===host).map(c=>c.ip));add(list,add(node('div','','mini-list-row'),node('strong',host),node('span',addresses.join(', ')||'No connection recorded','mono')))}infra.append(list);
  infra.append(button('View infrastructure →',()=>setReportTab('infrastructure'),'text-action'));
  split.append(tech,infra);panel.append(split);
  const flow=node('section','','summary-panel summary-flow');flow.append(node('h3','Navigation chain'));
  if(s.redirects.length){
    const diagram=node('ol','','navigation-diagram');
    diagram.setAttribute('aria-label','HTTP navigation response sequence');
    s.redirects.forEach((hop,index)=>{
      const step=node('li','','navigation-step');
      const card=node('div','','navigation-node');
      const top=node('div','','navigation-node-top');
      const phase=s.redirects.length===1?'Start and final':index===0?'Start':index===s.redirects.length-1?'Final':'Redirect';
      const status=Number(hop.status);
      const code=Number.isInteger(status)&&status>0?String(status):'—';
      const statusKind=status>=200&&status<300?'success':status>=300&&status<400?'redirect':status>=400?'error':'unknown';
      top.append(node('span',`${index+1} · ${phase}`,'navigation-phase'),node('span',code,'navigation-status '+statusKind));
      card.append(top,node('strong',hostOf(hop.url)||'Unknown host','navigation-host'),node('span',hop.url||'URL unavailable','navigation-url'));
      step.append(card);
      if(index<s.redirects.length-1){const arrow=node('span','→','navigation-arrow');arrow.setAttribute('aria-hidden','true');step.append(arrow)}
      diagram.append(step);
    });
    flow.append(diagram);
  }else flow.append(node('p','No navigation responses recorded.','muted'));
  panel.append(flow);
  if(responses.some(r=>r.capture_mode==='legacy-main'))panel.append(node('p','Older archive: rescan to capture loaded resources.','message'));
  panel.append(node('p','Server-side dependencies may not be visible.','message'));
}
function verificationSummary(s){
  const card=node('section','','summary-panel verification-panel');
  card.append(node('h3','Domain verification TXT records'));
  const groups=[];
  for(const snapshot of s.dns_records||[]){
    const seen=new Set(),counts=new Map();
    const sources=Object.values(snapshot.resolvers||{});
    for(const source of sources.length?sources:[snapshot]){
      for(const record of source.records?.TXT||[]){
        const marker=record.verification_marker;
        if(!marker||seen.has(record.value))continue;
        seen.add(record.value);
        counts.set(marker,(counts.get(marker)||0)+1);
      }
    }
    if(seen.size)groups.push({domain:snapshot.domain,count:seen.size,markers:counts});
  }
  if(!groups.length){
    card.append(node('p','No recognizable verification strings were found in the captured TXT records.','muted'));
    return card;
  }
  const totals=new Map();
  for(const group of groups)for(const [marker,count] of group.markers)totals.set(marker,(totals.get(marker)||0)+count);
  const total=groups.reduce((sum,group)=>sum+group.count,0);
  const frequent=[...totals].sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0])).slice(0,5)
    .map(([marker,count])=>marker+(count>1?` (${count})`:''));
  const description=node('p','','muted verification-counts');
  description.append(document.createTextNode('Found '),summaryCount(total,'verification TXT strings','dns','.dns-resolver'),
    document.createTextNode(` unique verification TXT ${total===1?'string':'strings'} across `),
    summaryCount(groups.length,'observed domains with verification records','dns','.dns-resolver'),
    document.createTextNode(` observed ${groups.length===1?'domain':'domains'}. Most frequent markers: ${frequent.join(', ')}. These are published strings, not a live verification status.`));
  card.append(description);
  groups.sort((a,b)=>b.count-a.count||a.domain.localeCompare(b.domain));
  for(const group of groups){
    const details=node('details','','verification-domain');
    details.append(node('summary',`${group.domain} · ${group.count} ${group.count===1?'string':'strings'}`));
    const list=node('ul');
    for(const [marker,count] of [...group.markers].sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0]))){
      list.append(node('li',`${marker}: ${count}`));
    }
    details.append(list);card.append(details);
  }
  card.append(button('View TXT records →',()=>setReportTab('dns'),'text-action'));
  return card;
}
function technologies(panel,s){
  panel.append(node('h3','Detected technologies','section-heading'));
  panel.append(node('p','Detected in saved source, headers, cookies, or browser runtime. Source matches show delivered code; runtime matches show observed use.','muted'));
  const analysis=s.technology_analysis||{};
  const status=node('p','','message technology-analysis-status');
  if(analysis.status==='queued'||analysis.status==='running')status.textContent=`Source analysis ${analysis.status}. The report refreshes every 4 seconds.`;
  else if(analysis.status==='failed')status.textContent=`Source analysis failed: ${analysis.error||'Unknown error'}`;
  else if(analysis.status==='completed')status.textContent=`${analysis.findings?.length||0} source or runtime findings from ${analysis.analyzed_files||0} saved script and style files · ${analysis.runtime_available?'runtime checked':'runtime checks require a rescan'}`;
  else status.textContent='Source analysis has not started yet.';
  panel.append(status);
  if(analysis.runtime_truncated)panel.append(node('p',`Runtime sampled ${analysis.runtime_checked_nodes||5000} DOM elements; all saved scripts and stylesheets were analyzed.`, 'muted'));
  if(analysis.runtime_error)panel.append(node('p',`Runtime probe: ${analysis.runtime_error}`, 'muted'));
  if(analysis.unreadable?.length)panel.append(node('p',`${analysis.unreadable.length} saved source file${analysis.unreadable.length===1?' was':'s were'} unreadable.`, 'muted'));
  const reanalyze=button('Reanalyze saved source',async()=>{
    try{await json(`/api/scans/${s.id}/reanalyze-technologies`,{method:'POST'});await selectScan(s.id,false)}catch(error){alert(error.message)}
  },'action');
  reanalyze.disabled=s.status!=='completed'||analysis.status==='running';
  panel.append(reanalyze);
  components(panel,s);
}
function apiKeysReport(panel,s){
  panel.append(node('h3','API key candidates','section-heading'));
  panel.append(node('p','Candidates found in saved pages, responses, headers, and URL parameters. Values are masked here; open saved evidence to inspect them. Validity and access are unknown.','muted'));
  const analysis=s.technology_analysis||{},info=analysis.api_keys||{},findings=info.findings||[];
  if(analysis.status==='queued'||analysis.status==='running')panel.append(node('p',`Evidence analysis ${analysis.status}. The report refreshes every 4 seconds.`,'message'));
  else if(analysis.status==='failed')panel.append(node('p',`Evidence analysis failed: ${analysis.error||'Unknown error'}`,'message'));
  else if(!info.version)panel.append(node('p','API key analysis has not run for this scan yet.','message'));
  else panel.append(node('p',`${findings.length} distinct candidate${findings.length===1?'':'s'} in ${info.scanned_files||0} saved text response${info.scanned_files===1?'':'s'}. Values were not validated or sent to providers.`,'muted'));
  if(info.unreadable?.length)panel.append(node('p',`${info.unreadable.length} saved response bodies were unreadable.`,'message'));
  if(info.truncated)panel.append(node('p','Candidate limit reached; findings may be incomplete.','message'));
  if(!findings.length){panel.append(node('p',info.version?'No API key candidates matched the saved evidence.':'Findings will appear after analysis completes.','message'));return}
  const controls=node('div','','api-key-controls');
  const kind=node('select');kind.setAttribute('aria-label','Filter API keys by type');
  const all=node('option','All key types');all.value='';kind.append(all);
  for(const value of [...new Set(findings.map(item=>item.type))].sort()){const option=node('option',value);option.value=value;kind.append(option)}
  const filter=node('input');filter.type='search';filter.placeholder='Filter type, source host, or fingerprint…';filter.setAttribute('aria-label','Filter API key candidates');
  controls.append(kind,filter);panel.append(controls);
  const count=node('p','','muted'),list=node('div','','api-key-list');panel.append(count,list);
  function draw(){
    clear(list);const query=filter.value.trim().toLowerCase();
    const matches=findings.filter(item=>(!kind.value||item.type===kind.value)&&(!query||`${item.type} ${item.sha256} ${item.confidence} ${item.locations.map(location=>`${location.host} ${location.source} ${location.field||''} ${location.key_name||''}`).join(' ')}`.toLowerCase().includes(query)));
    count.textContent=`${matches.length} of ${findings.length} candidates`;
    for(const item of matches){
      const row=node('details','','api-key-result');
      const summary=node('summary');summary.append(node('strong',item.type));
      if(item.names?.length)summary.append(node('span',item.names.join(', '),'tag'));
      summary.append(node('code',item.masked,'mono'),node('span',item.confidence+' confidence','tag'),node('span',`${item.occurrences} observation${item.occurrences===1?'':'s'}`,'muted'));row.append(summary);
      const body=node('div','','api-key-body');
      body.append(dataList([['SHA-256 fingerprint',item.sha256],['Value length',item.length],['Observations',item.occurrences]],'data-grid'));
      const locations=node('div','','api-key-locations');
      for(const location of item.locations){
        const place=node('div','','api-key-location');
        const label=[location.source,location.host,location.key_name||location.field,location.response_index===null||location.response_index===undefined?null:`response ${location.response_index}`,location.line?`line ${location.line}`:null,location.offset===null||location.offset===undefined?null:`character ${location.offset}`].filter(Boolean).join(' · ');
        place.append(node('span',label));
        if(location.body_sha1)place.append(node('code',`SHA-1 ${location.body_sha1}`,'mono'));
        if(location.response_index!==null&&location.response_index!==undefined)place.append(button('View captured response →',()=>{
          const bodyLocation=location.source==='response body'?location:
            location.source==='parsed definition'?item.locations.find(other=>other.source==='response body'&&other.response_index===location.response_index&&Number.isSafeInteger(other.offset)):null;
          state.sourceResponseIndex=location.response_index;
          state.sourceResponseTarget={response_index:location.response_index,sha256:item.sha256,
            body_focus:bodyLocation&&Number.isSafeInteger(bodyLocation.offset)?{offset:bodyLocation.offset,length:item.length,sha256:item.sha256}:
              location.source==='parsed definition'&&Number.isSafeInteger(location.line)?{line:location.line,length:item.length,sha256:item.sha256}:null,
            header_field:location.source==='response header'?location.field:null,
            url_field:location.source==='request URL'?location.field:null};
          setReportTab('http','.transaction-select');
        },'text-action'));
        locations.append(place);
      }
      body.append(locations);row.append(body);list.append(row);
    }
  }
  kind.addEventListener('change',draw);filter.addEventListener('input',draw);draw();
}
function components(panel,s){
  if(!s.components.length){panel.append(node('p','No identifiable components were found in the public page evidence.','message'));return}
  const analyzed=s.technology_analysis?.findings||[];
  const byName=new Map(analyzed.map(item=>[item.name.toLowerCase(),item]));
  const categoryOf=c=>byName.get(c.name.toLowerCase())?.category||({header:'Delivery or server',asset:'Asset',dom:'Site markup',cookie:'Application runtime'}[c.source]||'Other');
  const scopeOf=c=>byName.get(c.name.toLowerCase())?.scope||({header:'site header',asset:'observed asset',dom:'site markup',cookie:'site cookie'}[c.source]||'observed signal');
  const controls=node('div','','technology-controls');
  const category=node('select',null,'files-type-select');category.setAttribute('aria-label','Filter technologies by category');
  const allCategory=node('option','All categories');allCategory.value='';category.append(allCategory);
  for(const value of [...new Set(s.components.map(categoryOf))].sort()){const option=node('option',value);option.value=value;category.append(option)}
  const scope=node('select',null,'files-type-select');scope.setAttribute('aria-label','Filter technologies by scope');
  const allScope=node('option','All scopes');allScope.value='';scope.append(allScope);
  for(const value of [...new Set(s.components.map(scopeOf))].sort()){const option=node('option',value);option.value=value;scope.append(option)}
  const count=node('span','','muted');controls.append(category,scope,count);panel.append(controls);
  const list=node('div','','tech-list'),rows=[];
  for(const c of s.components){
    const finding=byName.get(c.name.toLowerCase());
    const row=node('details','','tech-result');
    const summary=node('summary');
    add(summary,technologyMark(c.name),node('strong',c.name),node('span',c.version||(finding?.version_conflict?'Conflicting versions':'Version unknown'),'tech-version'),
        node('span',categoryOf(c),'tag'),node('span',scopeOf(c),'tag'),node('span',c.confidence+' confidence','muted'));
    row.append(summary);
    const body=node('div','','tech-body');
    body.append(dataList([['Evidence',c.evidence],['Package URL',c.purl],['CPE',c.cpe]],'data-grid'));
    if(finding?.evidence?.length){
      const signals=node('div','','technology-signals');signals.append(node('h4',`Source and runtime signals (${finding.evidence.length})`));
      if(finding.version_conflict)signals.append(node('p','Conflicting versions: '+(finding.versions||[]).join(' · ')+'. Wendy did not assign a single package version.','muted'));
      for(const item of finding.evidence){
        const signal=node('div','','technology-signal');
        signal.append(node('strong',`${item.rule} · ${item.scope}`));
        if(item.excerpt)signal.append(node('code',item.excerpt,'technology-excerpt'));
        if(item.url)signal.append(node('span',item.url,'mono technology-source-url'));
        if(item.sha1)signal.append(node('span',`SHA-1 ${item.sha1}`,'mono'));
        if(item.reference)signal.append(link('Rule documentation ↗',item.reference));
        if(!s.bulk_mode&&item.response_index!==null&&item.response_index!==undefined){
          signal.append(button('View saved response →',()=>{
            state.sourceResponseIndex=item.response_index;
            setReportTab('http','.transaction-select');
            const preview=[...document.querySelectorAll('.tab-panel .resource-file button')].find(control=>control.textContent.includes('Preview text'));
            preview?.click();
          },'text-action'));
        }
        signals.append(signal);
      }
      body.append(signals);
    }
    row.append(body);list.append(row);rows.push({row,category:categoryOf(c),scope:scopeOf(c)});
  }
  const update=()=>{let visible=0;for(const item of rows){item.row.hidden=!!((category.value&&item.category!==category.value)||(scope.value&&item.scope!==scope.value));if(!item.row.hidden)visible++}count.textContent=`${visible} of ${rows.length} shown`};
  category.addEventListener('change',update);scope.addEventListener('change',update);update();
  panel.append(list);
}
function vulnerabilities(panel,s){
  const heading=node('div','','section-line');
  heading.append(node('h3',`Advisory matches (${s.vulnerabilities.length})`,'section-heading'));
  heading.append(button('Refresh CVE lookups',async()=>{try{await json(`/api/scans/${s.id}/refresh-vulnerabilities`,{method:'POST'});await selectScan(s.id,false)}catch(e){alert(e.message)}}));
  if((s.epss||[]).some(item=>item.status==='failed'))heading.append(button('Retry FIRST EPSS',async()=>{try{await json(`/api/scans/${s.id}/retry-epss-enrichment`,{method:'POST'});await selectScan(s.id,false)}catch(e){alert(e.message)}}));
  panel.append(heading);
  panel.append(node('p','FIRST EPSS estimates 30-day exploitation likelihood for a CVE. It does not confirm this site is vulnerable or affect the attention score.','muted'));
  for(const error of s.lookup_errors||[])panel.append(node('p',error,'message error'));
  if(!s.vulnerabilities.length){panel.append(node('p','No advisory matches for identified versions.','message'));return}
  const epssByCve=new Map((s.epss||[]).map(item=>[item.cve_id,item]));
  const list=node('div','','advisory-list');
  for(const v of s.vulnerabilities){
    const c=s.components.find(x=>x.id===v.component_id);
    const row=node('details','','advisory-result');
    const summary=node('summary');
    add(summary,node('strong',v.cve_id||v.vuln_id),node('span',`${c?.name||'Component'}${c?.version?' '+c.version:''}`,'advisory-product'));
    if(v.severity)summary.append(node('span',v.severity,'tag'));
    if(v.cvss_score!==null&&v.cvss_score!==undefined)summary.append(node('span',`CVSS ${v.cvss_version} ${v.cvss_score.toFixed(1)}`,'tag'));
    const forecast=epssByCve.get(v.cve_id);
    if(forecast?.status==='completed')summary.append(node('span',`EPSS ${formatEpss(forecast.epss)}`,'tag epss-tag'));
    row.append(summary);
    const body=node('div','','advisory-body');
    body.append(node('p',v.summary||'No summary available.'));
    body.append(node('p',`${v.source} · ${v.match_status}`,'muted'));
    if(v.cvss_vector){body.append(node('p',`NVD CVSS v${v.cvss_version} Base: ${v.cvss_score.toFixed(1)} · ${v.cvss_vector}`,'muted'));body.append(link('FIRST CVSS specification ↗',v.cvss_version==='4.0'?'https://www.first.org/cvss/v4.0/specification-document':'https://www.first.org/cvss/v3.1/specification-document'))}
    if(forecast?.status==='completed')body.append(node('p',`FIRST EPSS: ${formatEpss(forecast.epss)} probability of observed exploitation worldwide in the next 30 days · percentile rank ${formatPercentile(forecast.percentile)}/100 · score date ${forecast.score_date} · retrieved ${date(forecast.fetched_at)}`,'muted'));
    else if(forecast?.status==='not-scored')body.append(node('p','FIRST EPSS: no published score for this CVE.','muted'));
    else if(forecast?.status==='failed')body.append(node('p',`FIRST EPSS lookup failed: ${forecast.error||'unknown error'}`,'message error'));
    else if(forecast)body.append(node('p','FIRST EPSS lookup pending…','muted'));
    if(v.cve_id)body.append(link('FIRST EPSS methodology ↗','https://www.first.org/epss/'));
    if(v.url)body.append(link('Source ↗',v.url));
    row.append(body);list.append(row);
  }
  panel.append(list);
}
function formatEpss(value){const percent=Number(value)*100;return `${percent<.01?percent.toFixed(4):percent>99.99?percent.toFixed(3):percent.toFixed(2)}%`}
function formatPercentile(value){const rank=Number(value)*100;return rank>99.99?rank.toFixed(3):rank.toFixed(2)}
function httpReport(panel,s){
  const responses=s.responses||[];
  let jump=state.sourceResponseTarget;
  state.sourceResponseTarget=null;
  const headerJump=jump?.header_field?jump:null;
  panel.append(node('h3','HTTP transactions','section-heading'));
  const legacy=responses.some(r=>r.capture_mode==='legacy-main');
  const hashed=responses.filter(r=>r.body_sha1).length;
  const retained=responses.filter(r=>r.body_available).length;
  panel.append(node('p',`${responses.length} ${legacy?'archived main-page':'browser'} response${responses.length===1?'':'s'} · ${hashed} SHA-1 hashes · ${retained} saved bodies.${legacy?' Rescan to capture loaded resources.':' Durations include body transfer.'}`,legacy?'message':'muted'));
  const labels={document:'Documents',script:'Scripts',stylesheet:'Stylesheets',image:'Images',font:'Fonts',media:'Media',data:'Data & API',other:'Other files'};
  const order=Object.keys(labels),types=new Map();for(const item of responses){const kind=item.file_group||'other';types.set(kind,(types.get(kind)||0)+1)}
  const breakdown=node('div','','type-breakdown');for(const kind of order)if(types.has(kind))breakdown.append(add(node('div','','type-stat'),node('strong',types.get(kind)),node('span',labels[kind])));
  panel.append(breakdown);
  const filter=node('select',null,'transaction-select');filter.setAttribute('aria-label','Filter HTTP transactions');
  const all=node('option',`All responses (${responses.length})`);all.value='all';filter.append(all);
  for(const kind of order){
    const items=responses.filter(item=>(item.file_group||'other')===kind);if(!items.length)continue;
    const options=node('optgroup');options.label=`${labels[kind]} (${items.length})`;
    const whole=node('option',`All ${labels[kind].toLowerCase()} (${items.length})`);whole.value='group:'+kind;options.append(whole);
    for(const item of items){const option=node('option',`${item.status_code||'—'} · ${item.response_url}`);option.value='response:'+item.response_index;options.append(option)}
    filter.append(options);
  }
  const count=node('p','','urlscan-summary');const list=node('div','','request-list');panel.append(filter,count,list);
  let headerInput,thumbnailObserver;
  state.imageCleanup=()=>thumbnailObserver?.disconnect();
  function renderRequests(){
    thumbnailObserver?.disconnect();
    thumbnailObserver=typeof IntersectionObserver==='undefined'?null:new IntersectionObserver(entries=>{
      for(const entry of entries)if(entry.isIntersecting){const thumb=entry.target;if(!thumb.getAttribute('src'))thumb.src=thumb.dataset.src;thumbnailObserver.unobserve(thumb)}
    },{rootMargin:'200px'});
    clear(list);const choice=filter.value;
    const matches=choice==='all'?responses:choice.startsWith('group:')?responses.filter(item=>(item.file_group||'other')===choice.slice(6)):responses.filter(item=>item.response_index===Number(choice.slice(9)));
    count.textContent=`${matches.length} of ${responses.length} response${responses.length===1?'':'s'}`;
    for(const kind of order){
      const items=matches.filter(item=>(item.file_group||'other')===kind);if(!items.length)continue;
      const group=node('details','','request-group');group.open=choice!=='all';
      const heading=node('summary');add(heading,node('strong',labels[kind]),node('span',`${items.length} file${items.length===1?'':'s'} · ${items.filter(item=>item.body_available).length} saved`,'muted'));group.append(heading);
      const files=node('div','','request-group-items');
      const thumbnails=[];
      for(const item of items){
        const row=node('details','','resource-file'),summary=node('summary','','resource-file-summary');row.open=choice.startsWith('response:');
        add(summary,node('span',item.status_code||'—','status-code'),node('span',hostOf(item.response_url)||'—','resource-host'),node('span',item.response_url,'resource-url mono'),node('span',item.duration_ms===null?'—':`${item.duration_ms} ms`,'request-duration'),node('code',item.body_sha1?item.body_sha1.slice(0,12)+'…':'No SHA-1','resource-digest'));
        if(kind==='image'){
          summary.classList.add('has-thumbnail');
          if(item.body_available){
            const thumb=node('img',null,'response-thumb');
            thumb.alt='Captured image preview';thumb.loading='lazy';thumb.decoding='async';
            thumb.dataset.src=`/api/scans/${s.id}/responses/${item.response_index}/thumbnail`;
            const previewButton=button('',event=>{event.preventDefault();event.stopPropagation();openResponseImageViewer(s,item)},'response-thumb-button');
            previewButton.setAttribute('aria-label',`View larger captured image ${item.filename||item.response_url}`);
            thumb.addEventListener('error',()=>previewButton.replaceWith(node('span','Preview unavailable','response-thumb-missing')));
            previewButton.append(thumb);thumbnails.push(thumb);summary.prepend(previewButton);
          }else summary.prepend(node('span','No saved image','response-thumb-missing'));
        }
        row.append(summary);
        const body=node('div','','resource-file-body');
        const target=jump?.response_index===item.response_index?jump:null;
        if(target)jump=null;
        body.append(dataList([['URL',item.response_url],['Browser type',item.resource_type],['Content type',item.content_type||'—'],['Status',item.status_code],['Duration',item.duration_ms===null?'—':`${item.duration_ms} ms`],['Body bytes',item.body_size??'—'],['SHA-1',item.body_sha1||'—'],['Saved body',item.body_available?'Available':'Unavailable'],['Hash note',item.body_error||(!item.body_sha1?'Response body did not complete or was not saved.':null)]],'data-grid'));
        if(kind==='image'&&item.body_available){
          const metadata=node('section','','image-exif');
          const fields=Object.entries(item.exif||{});
          metadata.append(node('h4',`EXIF metadata${fields.length?` (${fields.length})`:''}`));
          if(fields.length)metadata.append(dataList(fields,'data-grid'));
          else metadata.append(node('p','No EXIF fields were found in this saved image.','muted'));
          body.append(metadata);
        }
        const headers=button(`${item.header_count} response headers →`,()=>{if(headerInput){headerInput.value=item.response_url;headerInput.dispatchEvent(new Event('input'));headerInput.scrollIntoView({behavior:'smooth',block:'center'})}},'text-action');headers.disabled=!item.header_count;body.append(headers);
        if(item.body_available){
          const url=`/api/scans/${s.id}/responses/${item.response_index}/body`,actions=node('div','','inline-actions');
          if(kind==='image')actions.append(button('View larger image',()=>openResponseImageViewer(s,item),'action'));
          actions.append(link('↓ Download saved body',url,true));
          if(['document','script','stylesheet','data'].includes(item.file_group)||item.content_type?.startsWith('text/')||target?.body_focus){
            let preview;
            const previewButton=button('Preview text',async()=>{
              if(!preview){preview=node('pre','Loading…','code');body.append(preview)}else preview.textContent='Loading…';
              try{
                const params=new URLSearchParams({preview:'1'});
                if(target?.body_focus){
                  params.set(target.body_focus.offset===undefined?'focus_line':'focus_offset',String(target.body_focus.offset??target.body_focus.line));
                  params.set('focus_length',String(target.body_focus.length));params.set('focus_sha256',target.body_focus.sha256);
                }
                const result=await fetch(url+'?'+params);
                const data=await result.json();
                if(!result.ok){preview.textContent=data.error||`HTTP ${result.status}`;return}
                if(target?.body_focus){
                  const hit=node('mark',data.match,'api-key-hit');
                  preview.replaceChildren(document.createTextNode((data.before_truncated?'… ':'')+data.before),hit,
                    document.createTextNode(data.after+(data.after_truncated?' …':'')));
                  hit.scrollIntoView({block:'center'});
                }else if(target?.body_marker){
                  const text=data.text+(data.truncated?'\n… preview truncated; download for the full body':'');
                  const marker=String(target.body_marker);
                  const start=text.toLowerCase().indexOf(marker.toLowerCase());
                  if(start<0)preview.textContent=text;
                  else{
                    const hit=node('mark',text.slice(start,start+marker.length),'api-key-hit');
                    preview.replaceChildren(document.createTextNode(text.slice(0,start)),hit,
                      document.createTextNode(text.slice(start+marker.length)));
                    hit.scrollIntoView({block:'center'});
                  }
                }else preview.textContent=data.text+(data.truncated?'\n… preview truncated; download for the full body':'');
              }catch(e){preview.textContent=e.message}
            },'action');
            actions.append(previewButton);
            if(target?.body_focus||target?.auto_preview)queueMicrotask(()=>previewButton.click());
          }
          body.append(actions);
        }else body.append(node('p','This response body was not saved. Rescan the site to retain it.','muted'));
        if(target?.url_field){
          const urlField=target.url_field;
          const focus=node('div','Finding URL parameter…','api-key-url-focus');body.prepend(focus);
          (async()=>{
            try{
              const queryValue=new URL(item.response_url).searchParams.getAll(urlField);
              const matched=[];
              for(const value of queryValue)if(await sha256Text(value)===target.sha256)matched.push(value);
              if(matched.length){focus.replaceChildren(node('strong',`${urlField}: `),node('mark',matched[0],'api-key-hit'));focus.scrollIntoView({block:'center'})}
              else focus.textContent='The saved URL parameter no longer matches this candidate.';
            }catch{focus.textContent='URL parameter preview is unavailable.'}
          })();
        }
        row.append(body);files.append(row);
      }
      if(thumbnails.length){
        const loadThumbnails=()=>{for(const thumb of thumbnails){if(!group.open)thumbnailObserver?.unobserve(thumb);else if(!thumb.getAttribute('src')){if(thumbnailObserver)thumbnailObserver.observe(thumb);else thumb.src=thumb.dataset.src}}};
        group.addEventListener('toggle',loadThumbnails);loadThumbnails();
      }
      group.append(files);list.append(group);
    }
  }
  if(state.sourceResponseIndex!==null){
    const wanted='response:'+state.sourceResponseIndex;
    if([...filter.options].some(option=>option.value===wanted))filter.value=wanted;
    state.sourceResponseIndex=null;
  }
  filter.addEventListener('change',renderRequests);renderRequests();
  headerInput=network(panel,s,headerJump);
}
function filesReport(panel,s){
  const responses=s.responses||[];
  panel.append(node('h3','Files','section-heading'));
  panel.append(node('p','File types use saved bytes, response headers, and filenames. Conflicts are shown per file.','muted'));
  const controls=node('div','','files-controls');
  const query=node('input',null,'files-filter');query.type='search';query.placeholder='Filter filename, request, SHA-1, or file type…';query.setAttribute('aria-label','Filter files');
  const types=unique(responses.map(item=>item.file_type).filter(Boolean)).sort();
  const type=node('select',null,'files-type-select');type.setAttribute('aria-label','Filter files by detected type');
  const all=node('option','All detected file types');all.value='';type.append(all);
  for(const mime of types){const option=node('option',mime);option.value=mime;type.append(option)}
  const missing=node('option','Unknown file type');missing.value='__missing__';type.append(missing);
  controls.append(query,type);panel.append(controls);
  const count=node('p','','urlscan-summary');panel.append(count);
  const wrapper=node('div','','files-table-wrap');
  const table=node('table','','files-table'),head=node('thead'),heading=node('tr');
  for(const label of ['Filename','Request URL','SHA-1','File type','Saved file'])heading.append(node('th',label));
  head.append(heading);table.append(head);
  const body=node('tbody');table.append(body);wrapper.append(table);panel.append(wrapper);
  function renderFiles(){
    clear(body);
    const term=query.value.trim().toLowerCase();
    const matches=responses.filter(item=>{
      if(type.value==='__missing__'&&item.file_type)return false;
      if(type.value&&type.value!=='__missing__'&&item.file_type!==type.value)return false;
      return !term||[item.filename,item.response_url,item.body_sha1,item.file_type,item.content_mime,item.header_mime,item.filename_mime].some(value=>String(value||'').toLowerCase().includes(term));
    });
    count.textContent=`${matches.length} of ${responses.length} observed response${responses.length===1?'':'s'} · ${matches.filter(item=>item.body_available).length} saved file${matches.filter(item=>item.body_available).length===1?'':'s'}`;
    if(!matches.length){const row=node('tr');const cell=node('td',responses.length?'No files match these filters.':'No HTTP responses were recorded.','muted');cell.colSpan=5;row.append(cell);body.append(row);return}
    for(const item of matches){
      const row=node('tr');
      const name=node('td','','files-name');name.append(node('strong',item.filename||'—'));
      name.append(node('small',item.filename_source||'Generated','muted'));
      const request=node('td','','files-request mono');request.append(node('span',item.response_url||'—'));
      const digest=node('td','','files-sha1 mono');digest.append(node('code',item.body_sha1||'—'));
      const mime=node('td','','files-mime');mime.append(node('strong',item.type_label||item.file_type||'Unknown'));
      mime.append(node('small',`Source: ${(item.type_source||'unknown').replace('content','saved bytes')}`,'muted'));
      if(item.type_conflict)mime.append(node('small',`Header: ${item.header_mime||'—'} · bytes: ${item.content_mime||'—'}`,'muted'));
      const saved=node('td','','files-download');
      if(item.body_available)saved.append(link('↓ Download',`/api/scans/${s.id}/responses/${item.response_index}/body`,true));
      else saved.append(node('span','Unavailable','muted'));
      row.append(name,request,digest,mime,saved);body.append(row);
    }
  }
  query.addEventListener('input',renderFiles);type.addEventListener('change',renderFiles);renderFiles();
}
function qrReport(panel,s){
  const report=s.qr_codes||{},items=report.items||[];
  panel.append(node('h3','QR code URLs','section-heading'));
  panel.append(node('p','Decoded from saved images and screenshots. URLs are visited only if you select Scan URL.','muted'));
  if(['queued','running'].includes(report.status)){panel.append(node('p','Checking saved images for QR codes…','message'));return}
  if(report.status==='error'){panel.append(node('p',report.error||'QR code analysis failed.','message error'));return}
  panel.append(node('p',`${report.checked_images||0} images checked · ${report.skipped_images||0} skipped`+(report.truncated?' · Analysis limit reached':''),'muted'));
  if(!items.length){panel.append(node('p','No HTTP(S) QR code URLs were found in the saved images.','message'));return}
  const list=node('div','','qr-list');panel.append(list);
  for(const [index,item] of items.entries()){
    const card=node('article','','qr-result');
    const heading=node('div','','qr-result-head');heading.append(node('code',item.url,'qr-url'));
    const action=button('Scan URL',async()=>{
      if(!window.confirm(`Start a separate scan of this QR code URL?\n\n${item.url}`))return;
      action.disabled=true;action.textContent='Queuing…';
      try{const result=await json(`/api/scans/${s.id}/qr/${index}/scan`,{method:'POST'});location.assign(reportUrl(result.id))}
      catch(error){action.disabled=false;action.textContent='Scan URL';window.alert(error.message)}
    },'action');
    action.disabled=!item.scannable;
    if(!item.scannable)action.title=item.reason||'This URL cannot be scanned';
    heading.append(action);card.append(heading);
    if(item.scannable)card.append(node('p',`Secondary scan route: ${item.network_mode==='tor'?'Tor':'Direct'}`,'muted'));
    else card.append(node('p',item.reason||'This URL is not a supported scan target.','muted'));
    const references=node('div','','qr-references');
    for(const reference of item.references||[]){
      const row=node('div','','qr-reference');
      if(reference.kind==='response'){
        const response=(s.responses||[]).find(candidate=>candidate.response_index===reference.response_index);
        if(response){
          const preview=button('',()=>openResponseImageViewer(s,response),'qr-reference-preview');
          const image=node('img');image.src=`/api/scans/${s.id}/responses/${reference.response_index}/thumbnail`;image.alt='Captured QR code image preview';image.loading='lazy';
          preview.append(image);preview.setAttribute('aria-label',`View QR image from response ${reference.response_index}`);row.append(preview);
        }
        const detail=node('div','','qr-reference-detail');detail.append(node('strong',`Response #${reference.response_index}`),node('code',reference.image_url||'','mono'));row.append(detail);
      }else{
        row.append(button(reference.kind==='viewport'?'View viewport screenshot':'View full-page screenshot',()=>openScreenshotViewer(s,reference.kind),'action'));
      }
      references.append(row);
    }
    card.append(references);list.append(card);
  }
}
async function openBulkInspector(s,item,index){
  if(state.bulkInspectorDialog){
    if(state.bulkInspectorDialog.open)state.bulkInspectorDialog.close();
    state.bulkInspectorDialog.remove();state.bulkInspectorDialog=null;
  }
  const dialog=node('dialog','','bulk-inspector');dialog.setAttribute('aria-label',`Inspect ${item.name||'saved file'}`);
  const dismiss=()=>{if(dialog.open)dialog.close();dialog.remove();if(state.bulkInspectorDialog===dialog)state.bulkInspectorDialog=null};
  const head=node('div','','bulk-inspector-head');
  const title=node('div','','bulk-inspector-title');title.append(node('h3','Saved file inspector'),node('code',item.name||'file','mono'));
  const controls=node('div','','bulk-inspector-actions');
  controls.append(link('↓ Download ZIP',`/api/scans/${s.id}/bulk/${index}`,true),button('Close',dismiss,'action'));
  head.append(title,controls);
  const body=node('div','','bulk-inspector-body');body.append(node('p','Reading and verifying the saved file…','message'));
  dialog.append(head,body);
  dialog.addEventListener('click',event=>{if(event.target===dialog)dismiss()});
  dialog.addEventListener('close',dismiss);
  document.body.append(dialog);state.bulkInspectorDialog=dialog;dialog.showModal();controls.lastChild.focus();
  try{
    const data=await json(`/api/scans/${s.id}/bulk/${index}/inspect`);
    if(!dialog.open)return;
    clear(body);
    body.append(dataList([['File type',data.file_type||'Unknown'],['Size',formatBytes(data.size)],['SHA-1',data.sha1],['Source URL',data.url]],'data-grid bulk-inspector-facts'));
    body.append(node('p','Saved bytes appear as text or hex. Files do not run, and source URLs are not contacted.','muted'));
    const preview=node('section','','bulk-inspector-section');preview.append(node('h4','Content preview'));
    const modes=node('div','','bulk-inspector-modes');
    const textButton=button('Text',()=>showPreview('text'),'action');
    const hexButton=button('Hex',()=>showPreview('hex'),'action');
    modes.append(textButton,hexButton);preview.append(modes);
    const previewNote=node('p','','muted'),contents=node('pre','','code bulk-inspector-pre');
    preview.append(previewNote,contents);body.append(preview);
    function showPreview(mode){
      textButton.classList.toggle('active',mode==='text');hexButton.classList.toggle('active',mode==='hex');
      textButton.setAttribute('aria-pressed',String(mode==='text'));hexButton.setAttribute('aria-pressed',String(mode==='hex'));
      contents.textContent=mode==='text'?(data.text||'Empty file.'):(data.hex||'Empty file.');
      previewNote.textContent=`${mode==='text'?'Text':'Hex'} view · ${formatBytes(mode==='text'?data.text_bytes:data.hex_bytes)} shown`+
        ((mode==='text'?data.text_truncated:data.hex_truncated)?' · preview limited; download ZIP for the complete file':'');
    }
    showPreview(data.text_like?'text':'hex');
    const strings=node('details','','bulk-inspector-section bulk-inspector-strings');
    const entries=data.strings||[];
    strings.append(node('summary',`Printable strings (${entries.length})`));
    const stringBody=node('div','','bulk-inspector-string-body');
    stringBody.append(node('p',`ASCII and UTF-16LE strings from ${formatBytes(data.strings_bytes)} of saved content`+
      (data.strings_truncated?' · result or byte limit reached':''),'muted'));
    const filter=node('input');filter.type='search';filter.className='files-filter';filter.placeholder='Filter strings or offsets…';filter.setAttribute('aria-label','Filter extracted strings');
    stringBody.append(filter);
    const count=node('p','','muted'),list=node('div','','bulk-inspector-string-list');stringBody.append(count,list);strings.append(stringBody);body.append(strings);
    function drawStrings(){
      clear(list);const term=filter.value.trim().toLowerCase();
      const matches=entries.filter(entry=>!term||`${entry.text} ${entry.encoding} ${entry.offset.toString(16)}`.toLowerCase().includes(term));
      count.textContent=`${matches.length} of ${entries.length} shown`;
      if(!matches.length){list.append(node('p',entries.length?'No strings match this filter.':'No printable strings found.','muted'));return}
      for(const entry of matches){
        const row=node('div','','bulk-inspector-string');
        row.append(node('span',`0x${entry.offset.toString(16).padStart(8,'0')} · ${entry.encoding}`,'mono muted'),
                   node('code',entry.text+(entry.truncated?' …':''),'mono'));
        list.append(row);
      }
    }
    filter.addEventListener('input',drawStrings);
    strings.addEventListener('toggle',()=>{if(strings.open)drawStrings()});
  }catch(error){if(dialog.open)clear(body).append(node('p',error.message,'message error'))}
}
function bulkReport(panel,s){
  const report=s.bulk_directory||{},items=report.items||[];
  panel.append(node('h3','Open directory files','section-heading'));
  panel.append(node('p','Follows same-site links within this directory. Files include SHA-1 and SHA-256 hashes; downloads are AES-256 ZIP archives.','muted'));
  const passwordNote=node('p','','message bulk-archive-password');passwordNote.append('ZIP password: ',node('code','infected'));panel.append(passwordNote);
  if(['queued','running'].includes(report.status)){
    panel.append(node('p',report.status==='running'?'Downloading listed files…':'Waiting to download directory files…','message'));
    return;
  }
  if(report.status==='unavailable'||report.status==='error'){
    panel.append(node('p',report.reason||'The directory could not be downloaded.','message '+(report.status==='error'?'error':'')));
    return;
  }
  const downloaded=report.downloaded||0;
  const directoryCount=report.directories_checked||0;
  const totals=node('p',`${downloaded} file${downloaded===1?'':'s'} saved · ${formatBytes(report.total_bytes||0)} · ${directoryCount} director${directoryCount===1?'y':'ies'} checked`+(report.truncated?' · Limit reached':''),'muted');
  panel.append(totals);
  if(downloaded)panel.append(reportAction('↓ Download all directory files (.zip)','bulk/archive'));
  if(downloaded){
    const yara=report.yara||{},scanPanel=node('section','','summary-panel bulk-yara-panel');
    const heading=node('div','','section-line');heading.append(node('h3','YARA-X file analysis'));
    if(['completed','partial','failed'].includes(yara.status))heading.append(button('Rescan saved files',async()=>{
      try{await json(`/api/scans/${s.id}/rescan-yara`,{method:'POST'});await selectScan(s.id,false)}catch(error){alert(error.message)}
    },'action'));
    scanPanel.append(heading);
    const scanned=yara.files_scanned||0,matched=yara.matched_files||0,ruleMatches=yara.match_count||0;
    const status=yara.status==='completed'||yara.status==='partial'
      ?`${scanned} file${scanned===1?'':'s'} scanned · ${matched} file${matched===1?'':'s'} with matches · ${ruleMatches} rule match${ruleMatches===1?'':'es'}${yara.files_failed?` · ${yara.files_failed} error${yara.files_failed===1?'':'s'}`:''}`
      :yara.status==='running'?`${scanned} of ${yara.files_total||downloaded} files checked…`
      :yara.status==='failed'?`Analysis failed: ${yara.error||'Unknown error'}`:'Queued for offline analysis';
    scanPanel.append(node('p',status,yara.status==='failed'?'message error':'muted'));
    scanPanel.append(node('p',`Nextron Signature-Base${yara.rules_compiled?` · ${yara.rules_compiled} rules`:''}${yara.revision?` · Revision ${yara.revision.slice(0,12)}`:''}. No match does not mean a file is safe.`,'muted'));
    scanPanel.append(link('Rule set ↗',yara.source||'https://github.com/Neo23x0/signature-base'),link('Detection Rule License ↗',yara.license_url||'https://github.com/Neo23x0/signature-base/blob/master/LICENSE'));
    panel.append(scanPanel);
  }
  if(downloaded){
    const indicators=report.indicators||{},scanPanel=node('section','','summary-panel bulk-yara-panel');
    scanPanel.append(node('h3','Domains & URLs in files'));
    const checked=indicators.files_checked||0;
    const status=['completed','partial'].includes(indicators.status)
      ?`${indicators.domains||0} domain references · ${indicators.urls||0} URL references in ${checked} files${indicators.truncated_files?` · ${indicators.truncated_files} capped`:''}${indicators.files_failed?` · ${indicators.files_failed} errors`:''}`
      :indicators.status==='running'?`Checking saved files · ${checked} of ${downloaded}`:'Queued for offline extraction';
    scanPanel.append(node('p',status,'muted'),node('p','Found in saved bytes only. No domains or URLs are visited.','muted'));
    panel.append(scanPanel);
  }
  if(report.directory_errors?.length){
    const errors=node('details','','network-raw');errors.append(node('summary',`${report.directory_errors.length} directory errors`));
    for(const entry of report.directory_errors)errors.append(node('p',`${entry.url}: ${entry.error}`,'mono'));
    panel.append(errors);
  }
  if(!items.length){panel.append(node('p','No files were listed in this directory.','message'));return}
  const filter=node('input',null,'files-filter');filter.type='search';filter.placeholder='Filter filename, hash, YARA rule, domain, or URL…';filter.setAttribute('aria-label','Filter directory files');panel.append(filter);
  const count=node('p','','muted');panel.append(count);
  const wrapper=node('div','','files-table-wrap bulk-files-list');
  const table=node('table','','files-table'),head=node('thead'),header=node('tr');
  for(const title of ['Filename','Download','Request URL','SHA-1','SHA-256','Size / type'])header.append(node('th',title));
  head.append(header);table.append(head);
  const body=node('tbody');table.append(body);wrapper.append(table);panel.append(wrapper);
  const more=button('Show more files',()=>{visible+=200;render()},'action');panel.append(more);
  let visible=200;
  function render(){
    clear(body);
    const query=filter.value.trim().toLowerCase();
    const matches=items.map((item,index)=>({item,index})).filter(({item})=>!query||
      [item.name,item.url,item.sha1,item.sha256,item.status,item.content_type,item.file_type,item.content_mime,item.filename_mime,
       ...(item.yara?.matches||[]).flatMap(match=>[match.rule,match.author,match.description]),
       ...(item.indicators?.domains||[]).map(entry=>entry.value),
       ...(item.indicators?.urls||[]).map(entry=>entry.value)].some(value=>String(value||'').toLowerCase().includes(query)));
    count.textContent=`${matches.length} of ${items.length} listed files · ${Math.min(visible,matches.length)} shown`;
    for(const {item,index} of matches.slice(0,visible)){
      const row=node('tr');
      const name=node('td','','files-name');name.append(node('strong',item.name||'—'));
      if(item.status!=='downloaded')name.append(node('small',item.error||item.status,'muted'));
      const request=node('td',item.url||'—','files-request mono');
      const sha1=node('td',item.sha1||'—','files-sha1 mono');
      const sha256=node('td',item.sha256||'—','files-sha1 mono');
      const type=node('td','','files-mime');
      if(item.status==='downloaded'){
        type.append(node('strong',`${formatBytes(item.size||0)} · ${item.type_label||item.file_type||item.content_type||'Unknown type'}`));
        if(item.type_source)type.append(node('small',`Source: ${item.type_source.replace('content','saved bytes')}`,'muted'));
        if(item.type_conflict)type.append(node('small',`Header: ${item.header_mime||'—'} · bytes: ${item.content_mime||'—'}`,'muted'));
      }else type.textContent='Not saved';
      const yaraCell=node('div','','bulk-yara-cell');
      if(item.status==='downloaded'){
        const analysis=item.yara||{};
        if(analysis.status==='matched'){
          const detail=node('details','','bulk-yara-result');detail.append(node('summary',`YARA-X · ${analysis.match_count} rule match${analysis.match_count===1?'':'es'}`));
          for(const match of analysis.matches||[]){
            const hit=node('div','','bulk-yara-hit');hit.append(node('strong',match.rule));
            if(match.author)hit.append(node('small',`Author: ${match.author}`,'muted'));
            if(match.description)hit.append(node('p',match.description,'muted'));
            hit.append(link('View rule ↗',match.source));detail.append(hit);
          }
          if(analysis.truncated)detail.append(node('p','Only the first 100 matches are shown.','muted'));
          yaraCell.append(detail);
        }else yaraCell.textContent='YARA-X · '+(analysis.status==='no_match'?'No match':analysis.status==='timeout'?'Timed out':analysis.status==='error'?'Scan error':'Pending');
        if(analysis.error)yaraCell.title=analysis.error;
        name.append(yaraCell);
        const found=item.indicators||{},domains=found.domains||[],urls=found.urls||[];
        if(domains.length||urls.length){
          const detail=node('details','','bulk-yara-result bulk-indicator-result');
          detail.append(node('summary',`${domains.length} domain${domains.length===1?'':'s'} · ${urls.length} URL${urls.length===1?'':'s'}${found.truncated?' · capped':''}`));
          detail.addEventListener('toggle',()=>{
            if(!detail.open||detail.dataset.loaded)return;
            detail.dataset.loaded='1';
            for(const [title,entries] of [['Domains',domains],['URLs',urls]]){
              if(!entries.length)continue;
              detail.append(node('strong',title,'bulk-indicator-heading'));
              for(const entry of entries){
                const row=node('div','','bulk-indicator-item');
                row.append(node('code',entry.value),node('small',`${entry.encoding} · offset ${entry.offset}`,'muted'));
                detail.append(row);
              }
            }
          });
          name.append(detail);
        }else if(found.status==='error')name.append(node('small',`Domain/URL extraction failed: ${found.error||'Unknown error'}`,'muted'));
      }
      const action=node('td','','files-download');
      if(item.status==='downloaded'){
        const actions=node('div','','bulk-file-actions');
        actions.append(button('Inspect',()=>openBulkInspector(s,item,index),'action'),
                       link('↓ Download ZIP',`/api/scans/${s.id}/bulk/${index}`,true));
        action.append(actions);
      }
      row.append(name,action,request,sha1,sha256,type);body.append(row);
    }
    more.hidden=matches.length<=visible;
  }
  filter.addEventListener('input',()=>{visible=200;render()});render();
}
function renderIpMap(panel,scanId,allIps,byIp){
  const section=node('section','','ip-map-section');
  section.append(node('h3','IP location map','section-heading'));
  const locations=[];
  for(const ip of allIps){
    const info=byIp.get(ip);
    if(info?.status==='completed'&&typeof info.latitude==='number'&&typeof info.longitude==='number'&&
       Number.isFinite(info.latitude)&&Number.isFinite(info.longitude)&&Math.abs(info.latitude)<=90&&Math.abs(info.longitude)<=180){
      locations.push({ip,lat:info.latitude,lon:info.longitude,info});
    }
  }
  section.append(node('p',`${locations.length} of ${allIps.length} IP${allIps.length===1?'':'s'} mapped · Approximate GeoIP locations. Select a marker for details.`,'muted'));
  if(!locations.length){
    section.append(node('p',allIps.length?'No coordinates are available yet. IP details remain listed below.':'No IP addresses were captured for this report.','ip-map-empty'));
    panel.append(section);
    return;
  }
  const projectX=lon=>(lon+180)/360;
  const projectY=lat=>{
    const radians=Math.max(-85.05112878,Math.min(85.05112878,lat))*Math.PI/180;
    return (1-Math.asinh(Math.tan(radians))/Math.PI)/2;
  };
  const groups=new Map();
  for(const location of locations){
    const key=`${location.lat.toFixed(4)},${location.lon.toFixed(4)}`;
    if(!groups.has(key))groups.set(key,{lat:location.lat,lon:location.lon,x:projectX(location.lon),y:projectY(location.lat),ips:[]});
    groups.get(key).ips.push(location);
  }
  const points=[...groups.values()];
  const viewport=node('div','','ip-map');
  viewport.tabIndex=0;
  viewport.setAttribute('role','region');
  viewport.setAttribute('aria-label',`Map of ${locations.length} observed IP locations`);
  const tiles=node('div','','ip-map-tiles'),pins=node('div','','ip-map-pins');
  const controls=node('div','','ip-map-controls');
  const zoomIn=button('+',()=>zoom(1),'ip-map-control'),zoomOut=button('−',()=>zoom(-1),'ip-map-control'),fitButton=button('Fit',()=>fit(),'ip-map-control');
  zoomIn.setAttribute('aria-label','Zoom in on IP map');
  zoomOut.setAttribute('aria-label','Zoom out on IP map');
  fitButton.setAttribute('aria-label','Fit all IPs on map');
  controls.append(zoomIn,zoomOut,fitButton);
  const popup=node('div','','ip-map-popup');popup.hidden=true;
  const tileStatus=node('span','Base map unavailable; IP markers remain visible.','ip-map-tile-status');tileStatus.hidden=true;
  const attribution=node('a','© OpenStreetMap contributors','ip-map-attribution');
  attribution.href='https://www.openstreetmap.org/copyright';attribution.target=reportMode?'_self':'_blank';attribution.rel='noopener noreferrer';
  viewport.append(tiles,pins,controls,popup,tileStatus,attribution);
  section.append(viewport);panel.append(section);
  let view=state.mapView?.scanId===scanId?state.mapView:{scanId,centerX:.5,centerY:.5,zoom:2,userMoved:false};
  state.mapView=view;
  const tileNodes=new Map(),pinNodes=new Map();
  function closePopup(){popup.hidden=true}
  function showPopup(point,x,y){
    clear(popup);
    const head=node('div','','ip-map-popup-head');head.append(node('strong',point.ips.length===1?point.ips[0].ip:`${point.ips.length} IPs at this location`));
    const close=button('×',closePopup,'ip-map-popup-close');close.setAttribute('aria-label','Close map marker details');head.append(close);popup.append(head);
    for(const item of point.ips){
      const place=[item.info.city,item.info.region,item.info.country].filter(Boolean).join(', ');
      const row=node('div','','ip-map-popup-row');row.append(node('strong',item.ip),node('span',[item.info.org||item.info.asn,place].filter(Boolean).join(' · ')||'Location estimate'));
      popup.append(row);
    }
    const half=Math.min(150,viewport.clientWidth/2-12);
    popup.style.left=`${Math.max(half,Math.min(viewport.clientWidth-half,x))}px`;
    const below=y<165;popup.classList.toggle('below',below);
    popup.style.top=`${below?y+17:y-17}px`;
    popup.hidden=false;
  }
  for(const point of points){
    const pin=node('button',point.ips.length>1?String(point.ips.length):'','ip-map-pin');pin.type='button';
    pin.setAttribute('aria-label',`${point.ips.length} IP${point.ips.length===1?'':'s'} near ${point.lat.toFixed(3)}, ${point.lon.toFixed(3)}: ${point.ips.map(item=>item.ip).join(', ')}`);
    pin.title=point.ips.map(item=>item.ip).join(', ');
    pin.addEventListener('click',()=>showPopup(point,parseFloat(pin.style.left),parseFloat(pin.style.top)));
    pins.append(pin);pinNodes.set(point,pin);
  }
  function fit(){
    if(!viewport.clientWidth)return;
    const xs=points.map(point=>point.x).sort((a,b)=>a-b);
    let span=0,start=xs[0];
    if(xs.length>1){
      let largest=-1,index=0;
      for(let i=0;i<xs.length;i++){
        const next=i===xs.length-1?xs[0]+1:xs[i+1],gap=next-xs[i];
        if(gap>largest){largest=gap;index=i}
      }
      span=1-largest;start=xs[(index+1)%xs.length];
    }
    const ys=points.map(point=>point.y),north=Math.min(...ys),south=Math.max(...ys);
    view.centerX=(start+span/2)%1;view.centerY=(north+south)/2;
    view.zoom=points.length===1?5:1;
    if(points.length>1){
      for(let z=8;z>=1;z--){
        const size=256*2**z;
        if(span*size<=viewport.clientWidth-96&&(south-north)*size<=viewport.clientHeight-96){view.zoom=z;break}
      }
    }
    view.userMoved=false;closePopup();draw();
  }
  function zoom(direction){view.zoom=Math.max(1,Math.min(8,view.zoom+direction));view.userMoved=true;closePopup();draw()}
  function draw(){
    const width=viewport.clientWidth,height=viewport.clientHeight;
    if(!width||!height)return;
    const count=2**view.zoom,size=256*count;
    const half=Math.min(.5,height/(2*size));
    view.centerY=Math.max(half,Math.min(1-half,view.centerY));
    const left=view.centerX*size-width/2,top=view.centerY*size-height/2;
    const visible=new Set();
    const firstX=Math.floor(left/256),lastX=Math.floor((left+width)/256);
    const firstY=Math.max(0,Math.floor(top/256)),lastY=Math.min(count-1,Math.floor((top+height)/256));
    for(let y=firstY;y<=lastY;y++)for(let x=firstX;x<=lastX;x++){
      const key=`${view.zoom}/${x}/${y}`;visible.add(key);
      let tile=tileNodes.get(key);
      if(!tile){
        tile=node('img',null,'ip-map-tile');tile.alt='';tile.draggable=false;
        tile.src=`https://tile.openstreetmap.org/${view.zoom}/${((x%count)+count)%count}/${y}.png`;
        tile.addEventListener('error',()=>{tileStatus.hidden=false});
        tile.addEventListener('load',()=>{tileStatus.hidden=true});
        tiles.append(tile);tileNodes.set(key,tile);
      }
      tile.style.left=`${x*256-left}px`;tile.style.top=`${y*256-top}px`;
    }
    for(const [key,tile] of tileNodes)if(!visible.has(key)){tile.remove();tileNodes.delete(key)}
    for(const [point,pin] of pinNodes){
      const wrapped=((point.x-view.centerX+1.5)%1)-.5;
      const x=width/2+wrapped*size,y=point.y*size-top;
      pin.style.left=`${x}px`;pin.style.top=`${y}px`;
      pin.hidden=x<-20||x>width+20||y<-20||y>height+20;
    }
    zoomIn.disabled=view.zoom===8;zoomOut.disabled=view.zoom===1;
  }
  let dragging=null;
  viewport.addEventListener('pointerdown',event=>{
    if(event.target.closest('button,a,.ip-map-popup'))return;
    dragging={id:event.pointerId,x:event.clientX,y:event.clientY};
    viewport.setPointerCapture(event.pointerId);
    viewport.classList.add('dragging');viewport.focus();closePopup();
  });
  viewport.addEventListener('pointermove',event=>{
    if(!dragging||event.pointerId!==dragging.id)return;
    const dx=event.clientX-dragging.x,dy=event.clientY-dragging.y;
    dragging.x=event.clientX;dragging.y=event.clientY;
    const size=256*2**view.zoom;
    view.centerX=((view.centerX-dx/size)%1+1)%1;
    view.centerY+=dy/size;view.userMoved=true;draw();
  });
  function stopDrag(){dragging=null;viewport.classList.remove('dragging')}
  viewport.addEventListener('pointerup',stopDrag);viewport.addEventListener('pointercancel',stopDrag);
  viewport.addEventListener('keydown',event=>{
    if(event.key==='Escape'){closePopup();return}
    if(event.key==='+'||event.key==='='){event.preventDefault();zoom(1);return}
    if(event.key==='-'){event.preventDefault();zoom(-1);return}
    const step=80/(256*2**view.zoom);
    if(event.key==='ArrowLeft'){view.centerX=((view.centerX-step)%1+1)%1}
    else if(event.key==='ArrowRight'){view.centerX=(view.centerX+step)%1}
    else if(event.key==='ArrowUp')view.centerY-=step;
    else if(event.key==='ArrowDown')view.centerY+=step;
    else return;
    event.preventDefault();view.userMoved=true;closePopup();draw();
  });
  const observer=new ResizeObserver(()=>{if(!view.userMoved)fit();else draw()});
  observer.observe(viewport);
  state.mapCleanup=()=>observer.disconnect();
  requestAnimationFrame(()=>{if(viewport.isConnected){if(!view.userMoved)fit();else draw()}});
}
function infrastructureReport(panel,s){
  const responses=s.responses||[];
  const groups=new Map();
  function get(host){if(!groups.has(host))groups.set(host,{host,ips:new Set(),ports:new Set(),responses:0,connections:0});return groups.get(host)}
  for(const response of responses){const host=hostOf(response.response_url);if(host)get(host).responses++}
  for(const connection of s.connections){const group=get(connection.host);group.ips.add(connection.ip);group.ports.add(connection.port);group.connections++}
  const mainHost=hostOf(s.final_url||s.target);
  panel.append(node('h3','Domain & IP information','section-heading'));
  panel.append(node('p','Hosts and IPs observed during the browser visit.','muted'));
  if(s.network_mode==='tor')panel.append(node('p','Tor uses remote DNS. Direct DNS, target IPs, ASN, and GeoIP were not collected.','message'));
  if(!s.bulk_mode)panel.append(hostingReport(s));
  const overview=node('div','','infra-metrics');
  for(const [label,value] of [['Observed domains',groups.size],['Connected IPs',unique(s.connections.map(c=>c.ip)).length],['Primary DNS answers',s.resolved_ips.length]])overview.append(add(node('div','','metric'),node('strong',value),node('span',label)));
  panel.append(overview);
  panel.append(node('h4','Primary host DNS answers','subheading'));
  const dns=node('div','','ip-pills');for(const ip of s.resolved_ips)dns.append(node('code',ip,'ip-pill'));panel.append(dns);
  const list=node('div','','domain-list');
  for(const item of groups.values()){
    const row=node('section','','domain-row');
    const heading=node('div','','domain-heading');add(heading,node('strong',item.host),node('span',`${item.responses} responses · ${item.connections} connections`,'muted'));
    if(item.host===mainHost)heading.append(node('span','Primary','tag'));
    row.append(heading);
    row.append(dataList([['Connected IPs',[...item.ips].join(', ')||'—'],['Ports',[...item.ports].join(', ')||'—']],'data-grid'));
    list.append(row);
  }
  panel.append(list);
  const intel=s.ip_intel||[];
  const byIp=new Map(intel.map(item=>[item.ip,item]));
  const allIps=unique([...s.resolved_ips,...s.connections.map(c=>c.ip)]);
  const failed=intel.filter(item=>item.status==='failed');
  const title=node('div','','section-line');
  title.append(node('h3','ASN & GeoIP associations','section-heading'));
  if(failed.length)title.append(button('Retry failed lookups',async()=>{try{await json(`/api/scans/${s.id}/retry-ip-enrichment`,{method:'POST'});await selectScan(s.id,false)}catch(e){alert(e.message)}}));
  panel.append(title);
  panel.append(node('p','Approximate IP geolocation from ipwho.is; coordinates do not locate the physical server.','muted'));
  renderIpMap(panel,s.id,allIps,byIp);
  const ipList=node('div','','ip-intel-list');
  for(const ip of allIps){
    const info=byIp.get(ip);
    const row=node('div','','ip-intel-row');
    const heading=node('div','','domain-heading');heading.append(node('strong',ip));
    if(info?.status==='completed')heading.append(node('span',info.asn||'ASN unavailable','tag'));
    else heading.append(node('span',info?.status||'pending','tag'));
    row.append(heading);
    if(info?.status==='completed'){
      const place=[info.city,info.region,info.country].filter(Boolean).join(', ');
      const coordinates=info.latitude!==null&&info.longitude!==null?`${info.latitude.toFixed(5)}, ${info.longitude.toFixed(5)}`:'—';
      row.append(dataList([['Organization',info.org],['ISP',info.isp],['Location',place||'—'],['Coordinates',coordinates]],'data-grid'));
      if(coordinates!=='—')row.append(link('Open approximate location on OpenStreetMap ↗',`https://www.openstreetmap.org/?mlat=${info.latitude}&mlon=${info.longitude}#map=8/${info.latitude}/${info.longitude}`));
    }else if(info?.status==='failed')row.append(node('p',info.error||'Lookup failed.','muted'));
    else row.append(node('p','Lookup queued.','muted'));
    ipList.append(row);
  }
  panel.append(ipList);
  if(s.bulk_mode)return;
  const shodan=s.shodan_intel||[],shodanByIp=new Map(shodan.map(item=>[item.ip,item]));
  const shodanFailed=shodan.some(item=>item.status==='failed');
  const shodanTitle=node('div','','section-line');
  shodanTitle.append(node('h3','Shodan InternetDB','section-heading'));
  if(shodanFailed)shodanTitle.append(button('Retry failed lookups',async()=>{try{await json(`/api/scans/${s.id}/retry-shodan-enrichment`,{method:'POST'});await selectScan(s.id,false)}catch(e){alert(e.message)}}));
  panel.append(shodanTitle,node('p','Historical InternetDB observations, not a live scan. Review listed ports and CVEs as leads.','muted'));
  const shodanList=node('div','','shodan-list');
  for(const ip of allIps){
    const info=shodanByIp.get(ip),entry=node('details','','shodan-ip');
    const heading=node('summary');
    heading.append(node('strong',ip));
    const count=info?.status==='completed'?`${info.ports.length} ports · ${info.vulns.length} CVEs`:info?.status||'pending';
    heading.append(node('span',count,'tag'));
    entry.append(heading);
    if(info?.status==='completed'){
      entry.append(dataList([['Open ports',info.ports.join(', ')||'—'],['Hostnames',info.hostnames.join(', ')||'—'],['Tags',info.tags.join(', ')||'—'],['CPEs',info.cpes.join(', ')||'—'],['Observed CVEs',info.vulns.join(', ')||'—'],['Retrieved',date(info.fetched_at)]],'data-grid'));
      if(info.vulns.length){
        const links=node('div','','shodan-vulns');
        for(const cve of info.vulns)links.append(link(cve,`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`));
        entry.append(links);
      }
      entry.append(link('Open IP on Shodan ↗',`https://www.shodan.io/host/${encodeURIComponent(ip)}`));
    }else if(info?.status==='not_found')entry.append(node('p','No InternetDB record for this IP.','muted'));
    else if(info?.status==='unsupported')entry.append(node('p','InternetDB only covers public IP addresses.','muted'));
    else if(info?.status==='failed')entry.append(node('p',info.error||'Lookup failed.','muted'));
    else entry.append(node('p','Lookup queued.','muted'));
    shodanList.append(entry);
  }
  panel.append(shodanList);
}
function whoisReport(panel,s){
  const record=s.whois;
  const header=node('div','','section-line whois-heading');
  header.append(node('h3','Domain registration','section-heading'));
  if(record?.fetched_at)header.append(node('span',`Queried ${date(record.fetched_at)}`,'whois-queried'));
  panel.append(header);
  panel.append(node('p','Registry RDAP is preferred. Registry WHOIS is used when RDAP has no service or record.','muted'));
  if(s.network_mode==='tor'){
    panel.append(node('p','Registration lookup was skipped for this Tor scan to avoid a direct domain lookup.','message'));return;
  }
  if(!record){panel.append(node('p','No eligible domain was available for registration lookup.','message'));return}
  if(record.status==='queued'||record.status==='running'){
    panel.append(node('p',`Registration lookup ${record.status} for ${record.query_domain}.`,'message'));return;
  }
  const retry=()=>button('↻ Retry registration lookup',async()=>{
    try{await json(`/api/scans/${s.id}/retry-whois-enrichment`,{method:'POST'});await selectScan(s.id,false)}catch(error){alert(error.message)}
  });
  if(record.status==='failed'||record.status==='not_found'){
    panel.append(node('p','Registration data is unavailable for this domain.','message'));
    panel.append(retry());return;
  }
  if(record.provider_raw){
  panel.append(node('p','Legacy registration snapshot. Refresh for current RDAP data.','message'));
    panel.append(retry());return;
  }
  const cloudflareSource=record.source==='Cloudflare Registrar';
  const whoisSource=record.source==='Registry WHOIS';
  if(record.cloudflare_rdap_status==='unavailable')panel.append(node('p','Cloudflare Registrar RDAP was unavailable; the registry record is shown.','message'));
  const rows=[['Submitted domain',record.query_domain],['Registered domain',record.domain],
    ['Source',whoisSource?'Registry WHOIS':cloudflareSource?'Cloudflare Registrar RDAP':'Registry RDAP']];
  for(const [label,value] of [['Registrar',record.registrar],['Registrar IANA ID',record.registrar_iana_id],
    ['Registered',record.created_at?(whoisSource?record.created_at:date(record.created_at)):null],
    ['Last changed',record.updated_at?(whoisSource?record.updated_at:date(record.updated_at)):null],
    ['Expires',record.expires_at?(whoisSource?record.expires_at:date(record.expires_at)):null],
    [whoisSource?'Registry ID':'RDAP handle',record.handle],
    ['WHOIS server',record.source_server],
    ['Nameserver product',record.nameserver_products?.join(', ')]])if(value&&value!=='—')rows.push([label,value]);
  if(record.dnssec===true||record.dnssec===false)rows.push(['DNSSEC',record.dnssec?'Signed':'Not signed']);
  const facts=node('section','','summary-panel whois-facts');
  facts.append(node('h3','Domain registration'),dataList(rows,'data-grid'));
  if(record.source_url)facts.append(link(`Open ${cloudflareSource?'Cloudflare Registrar':'registry'} RDAP record ↗`,record.source_url));
  if(record.registry_source_url)facts.append(link('Open registry RDAP record ↗',record.registry_source_url));
  if(!record.version||record.version<5)facts.append(retry());
  panel.append(facts);
  if(record.statuses?.length){
    const statuses=node('section','','summary-panel whois-detail');statuses.append(node('h3','Domain status'));
    const tags=node('div','','whois-tags');for(const status of record.statuses)tags.append(node('span',status,'tag'));
    statuses.append(tags);panel.append(statuses);
  }
  if(record.nameservers?.length){
    const nameservers=node('section','','summary-panel whois-detail');nameservers.append(node('h3','Nameservers'));
    const list=node('ul','','whois-list');for(const name of record.nameservers)list.append(node('li',name,'mono'));
    nameservers.append(list);panel.append(nameservers);
  }
  const contacts=record.contacts||{registrant:record.registrant||{}};
  const contactList=node('div','','whois-contacts');
  for(const [key,title] of [['registrant','Registrant'],['administrative','Administrative contact'],
    ['technical','Technical contact'],['billing','Billing contact']]){
    const details=contacts[key]||{};
    const fields=[['Name',details.fn],['Organization',details.org],['Email',details.email],
      ['Address',details.address],['Phone',details.tel]].filter(([,value])=>value);
    if(!fields.length)continue;
    const card=node('div','','whois-contact');card.append(node('h4',title),dataList(fields,'data-grid'));
    contactList.append(card);
  }
  if(contactList.childElementCount){
    const section=node('section','','summary-panel whois-detail');
    section.append(node('h3','Published contacts'),contactList);panel.append(section);
  }
  if(record.events?.length){
    const events=node('details','','whois-extra');events.append(node('summary',`Registration events (${record.events.length})`));
    events.append(dataList(record.events.map(item=>[item.action,date(item.date)]),'data-grid'));panel.append(events);
  }
  if(record.raw){
    const raw=node('details','','whois-extra');
    raw.append(node('summary',whoisSource?'Full registry WHOIS response':`Full ${cloudflareSource?'Cloudflare Registrar':'registry'} RDAP response`),
               node('pre',whoisSource?record.raw:JSON.stringify(record.raw,null,2),'code'));
    panel.append(raw);
  }
  if(record.registry_raw){
    const raw=node('details','','whois-extra');
    raw.append(node('summary','Full registry RDAP response'),node('pre',JSON.stringify(record.registry_raw,null,2),'code'));
    panel.append(raw);
  }
}

function dnsReport(panel,s){
  const snapshots=s.dns_records||[];
  const title=node('div','','section-line');
  title.append(node('h3','A, TXT & MX records by resolver','section-heading'));
  if(snapshots.some(item=>item.status==='failed'||Object.values(item.resolvers||{}).some(source=>['failed','partial'].includes(source.status)))){
    title.append(button('Retry incomplete lookups',async()=>{try{await json('/api/scans/'+s.id+'/retry-dns-enrichment',{method:'POST'});await selectScan(s.id,false)}catch(e){alert(e.message)}}));
  }
  panel.append(title,node('p','Compare local, Cloudflare, Google, and OpenDNS answers. Results vary by resolver, location, and time. Provider labels are inferred; A records do not identify the origin host.','muted'));
  if(!snapshots.length){panel.append(node('p',s.network_mode==='tor'?'Direct DNS lookups were skipped for this Tor scan.':'No DNS names were observed for this scan.','muted'));return}
  const byIp=new Map((s.ip_intel||[]).map(item=>[item.ip,item]));
  const list=node('div','','dns-list');
  const sources=[['local','Local system resolver'],['cloudflare','Cloudflare 1.1.1.1'],['google','Google Public DNS 8.8.8.8'],['opendns','OpenDNS 208.67.222.222']];
  for(const snapshot of snapshots){
    const entry=node('details','','dns-domain');
    const heading=node('summary');heading.append(node('strong',snapshot.domain));
    const available=snapshot.resolvers||{};
    const answerCount=Object.values(available).reduce((total,source)=>total+Object.values(source.records||{}).reduce((sum,records)=>sum+records.length,0),0)||
      (available.local?0:Object.values(snapshot.records||{}).reduce((sum,records)=>sum+records.length,0));
    const completed=Object.values(available).filter(source=>source.status==='completed'||source.status==='partial').length;
    heading.append(node('span',snapshot.status==='completed'?(available.local?completed+'/'+sources.length+' resolvers · '+answerCount+' answers':answerCount+' records'):snapshot.status,'tag'));
    entry.append(heading);
    if(snapshot.status==='failed'&&snapshot.error)entry.append(node('p',snapshot.error,'muted'));
    for(const [key,label] of sources){
      const legacy=key==='local'&&snapshot.records?{status:Object.keys(snapshot.errors||{}).length?'partial':'completed',queried_at:snapshot.queried_at||snapshot.fetched_at,records:snapshot.records,errors:snapshot.errors||{}}:null;
      const resolver=available[key]||legacy;
      const section=node('section','','dns-resolver');
      const sourceHeading=node('div','','dns-resolver-heading');
      const sourceStatus=resolver?.status||(['queued','running'].includes(snapshot.status)?snapshot.status:'unavailable');
      sourceHeading.append(node('h4',label),node('span',sourceStatus,'tag'));
      section.append(sourceHeading);
      if(!resolver){
        section.append(node('p',sourceStatus==='unavailable'?'No saved response from this resolver.':'Lookup '+sourceStatus+'…','muted'));
        entry.append(section);continue;
      }
      section.append(node('p','Queried '+date(resolver.queried_at||snapshot.fetched_at),'muted'));
      if(resolver.status==='failed'){
        section.append(node('p',resolver.error||'Resolver lookup failed.','message error'));
        entry.append(section);continue;
      }
      for(const kind of ['A','TXT','MX']){
        const records=resolver.records?.[kind]||[];
        const group=node('div','','dns-group');group.append(node('h5',kind+' · '+records.length,'subheading'));
        if(resolver.errors?.[kind])group.append(node('p','Lookup error: '+resolver.errors[kind],'muted'));
        else if(!records.length)group.append(node('p','No records returned.','muted'));
        for(const record of records){
          const row=node('div','','dns-record');
          row.append(node('code',record.value,'mono dns-value'));
          const context=node('div','','dns-context');
          if(kind==='MX')context.append(node('span','Priority '+record.priority,'tag'));
          if(record.ttl!==null&&record.ttl!==undefined)context.append(node('span','TTL '+record.ttl+'s','tag'));
          if(record.service)context.append(node('span',record.service,'tag'));
          for(const provider of record.providers||[])context.append(node('span',provider,'tag'));
          if(kind==='A'){
            const intel=byIp.get(record.value);
            if(intel?.status==='completed'&&(intel.org||intel.asn))context.append(node('span','IP allocation: '+[intel.org,intel.asn].filter(Boolean).join(' · '),'tag'));
            else context.append(node('span','Address mapping','tag'));
          }
          row.append(context);group.append(row);
        }
        section.append(group);
      }
      entry.append(section);
    }
    list.append(entry);
  }
  panel.append(list);
}
function network(panel,s,focus=null){
  panel.append(node('h3','Response details','section-heading'));
  const main=node('details','','network-raw');
  add(main,node('summary','Main-page response headers'),node('pre',JSON.stringify(s.headers,null,2),'code'));
  const redirects=node('details','','network-raw');
  add(redirects,node('summary','Redirect chain'),node('pre',JSON.stringify(s.redirects,null,2),'code'));
  panel.append(main,redirects,node('h3','All observed response header fields','subheading'));
  panel.append(node('p','Search header fields, values, URLs, types, and status codes.','muted'));
  const input=node('input');input.type='search';input.placeholder='Filter this scan’s response headers…';input.setAttribute('aria-label','Filter response headers');
  if(focus?.header_field)input.value=focus.header_field;
  const summary=node('p','','urlscan-summary');
  const results=node('div','','header-results');
  const more=button('Load more',()=>load(false));
  panel.append(input,summary,results,more);
  let offset=0,request=0,timer,focused=focus,scopeIndex=focus?.response_index;
  const groups=new Map();
  async function load(reset){
    if(reset){offset=0;groups.clear();clear(results)}
    const current=++request;more.disabled=true;summary.textContent='Loading response headers…';
    try{
      const params=new URLSearchParams({q:input.value.trim(),offset:String(offset)});
      if(scopeIndex!==undefined&&scopeIndex!==null)params.set('response_index',String(scopeIndex));
      const data=await json(`/api/scans/${s.id}/response-headers?${params}`);
      if(current!==request)return;
      for(const field of data.items){
        let group=groups.get(field.response_index);
        if(!group){
          const container=node('details','','header-response');
          const heading=node('summary');
          const fields=node('div','','header-fields');
          container.append(heading,fields);results.append(container);
          group={container,heading,fields,count:0};groups.set(field.response_index,group);
        }
        group.count++;
        group.heading.textContent=`${field.status_code||'—'} · ${field.resource_type} · ${field.response_url} (${group.count} fields loaded)`;
        const entry=node('details','','header-field');
        add(entry,node('summary',field.name),node('pre',field.value,'code'));
        if(focused&&field.response_index===focused.response_index&&field.name.toLowerCase()===focused.header_field?.toLowerCase()){
          group.container.open=true;entry.open=true;
          queueMicrotask(()=>entry.scrollIntoView({block:'center'}));
          focused=null;
        }
        if(field.capture_mode==='legacy-main')entry.append(node('p','Archived main-page header; duplicate fields may have been combined.','muted'));
        group.fields.append(entry);
      }
      offset+=data.items.length;
      summary.textContent=`${offset} of ${data.total} header fields across ${groups.size} response${groups.size===1?'':'s'}`;
      more.disabled=offset>=data.total||!data.items.length;
    }catch(e){if(current===request)summary.textContent=e.message}
  }
  input.addEventListener('input',()=>{focused=null;scopeIndex=null;clearTimeout(timer);timer=setTimeout(()=>load(true),250)});
  load(true);
  return input;
}
function definitionsReport(panel,s){
  panel.classList.add('definitions-panel');
  panel.append(node('h3','Extracted definitions','section-heading'));
  panel.append(node('p','Values extracted from saved DOM, JavaScript, HTML, and JSON. Open an item to inspect inert source text.','muted'));
  const extracted=s.extractions;
  if(!extracted){panel.append(node('p','No extracted definitions were saved for this scan. Rescan to collect them.','muted'));return}
  const counts=node('div','','type-breakdown');
  for(const [kind,count] of Object.entries(extracted.counts||{}))counts.append(add(node('div','','type-stat'),node('strong',count),node('span',kind.replaceAll('_',' '))));
  panel.append(counts);
  if(extracted.truncated)panel.append(node('p','Older extraction was limited. Rescan for all definitions and values.','message'));
  if(extracted.unreadable?.length)panel.append(node('p',`${extracted.unreadable.length} saved response bodies could not be read during extraction.`,'message'));
  const controls=node('div','','definition-filters');
  const typeLabel=node('label','Type','definition-type-label');
  const typeFilter=node('select');typeFilter.setAttribute('aria-label','Filter definitions by type');
  const allTypes=node('option',`All types (${(extracted.items||[]).length})`);allTypes.value='';typeFilter.append(allTypes);
  for(const [kind,count] of Object.entries(extracted.counts||{}).sort(([a],[b])=>a.localeCompare(b))){
    const option=node('option',`${kind.replaceAll('_',' ')} (${count})`);option.value=kind;typeFilter.append(option);
  }
  typeLabel.append(typeFilter);
  const filter=node('input');filter.type='search';filter.placeholder='Filter name, type, or source URL…';filter.setAttribute('aria-label','Search extracted definitions');
  controls.append(typeLabel,filter);panel.append(controls);
  const list=node('div','','definition-list'),pager=node('div','','definition-pager');panel.append(list,pager);
  let pageIndex=0;const pageSize=300;
  function draw(){clear(list);clear(pager);const query=filter.value.trim().toLowerCase();const selectedType=typeFilter.value;const items=(extracted.items||[]).filter(item=>(!selectedType||item.kind===selectedType)&&(!query||`${item.kind} ${item.name} ${item.url} ${item.value??''}`.toLowerCase().includes(query)));
    const pages=Math.max(1,Math.ceil(items.length/pageSize));pageIndex=Math.min(pageIndex,pages-1);
    const start=pageIndex*pageSize,end=Math.min(start+pageSize,items.length);
    list.append(node('p',items.length?`Showing ${start+1}–${end} of ${items.length} matching definitions`:'No matching definitions','muted'));
    for(const item of items.slice(start,end)){
      const row=node('details','','definition-row');
      const heading=node('summary','','definition-summary');
      heading.append(node('span',item.kind.replaceAll('_',' '),'tag'),node('code',item.name,'mono'));
      heading.append(node('small',`${item.source}${item.line?' · line '+item.line:''}${item.response_index!==null?' · response '+item.response_index:''}`,'muted'));
      row.append(heading);
      row.addEventListener('toggle',()=>{if(!row.open||row.querySelector('.definition-value'))return;
        const value=node('div','','definition-value');
        value.append(node('strong','Captured value / source'));
        value.append(node('pre',item.value===null||item.value===undefined?(extracted.version<2?'Value was not saved in this scan. Rescan to capture it.':'No initializer or value was captured.'):item.value===''?'(empty value)':item.value,'code'));
        if(item.url)value.append(node('small',item.url,'mono definition-url'));
        row.append(value);
      });
      list.append(row);
    }
    if(items.length>pageSize){
      const previous=button('← Previous',()=>{pageIndex--;draw()},'action');previous.disabled=pageIndex===0;
      const next=button('Next →',()=>{pageIndex++;draw()},'action');next.disabled=pageIndex>=pages-1;
      pager.append(previous,node('span',`Page ${pageIndex+1} of ${pages}`,'muted'),next);
    }
  }
  typeFilter.addEventListener('change',()=>{pageIndex=0;draw()});filter.addEventListener('input',()=>{pageIndex=0;draw()});draw();
}
function trafficEventLabel(kind,item){
  if(kind==='conn')return `${item['id.orig_h']||'?'}:${item['id.orig_p']||'?'} → ${item['id.resp_h']||'?'}:${item['id.resp_p']||'?'} · ${item.service||item.proto||'TCP'}`;
  if(kind==='http')return `${item.method||'HTTP'} ${item.host||''}${item.uri||''} · ${item.status_code||'—'}`;
  if(kind==='ssl')return `${item.server_name||item['id.resp_h']||'TLS peer'} · ${item.version||'TLS'}`;
  if(kind==='notice')return `${item.note||'Notice'} · ${item.msg||''}`;
  return [item.host,item.name,item.msg,item['id.resp_h']].filter(Boolean).join(' · ')||kind+' event';
}
function performanceReport(panel,s){
  panel.append(node('h3','Request timing waterfall','section-heading'));
  const report=s.performance;
  if(!report){panel.append(node('p','Timing data was not retained for this scan. Rescan to capture a waterfall.','muted'));return}
  if(report.status!=='captured'){panel.append(node('p',report.status==='too_large'?'The saved HAR exceeds the waterfall analysis limit. Download the HAR for raw timings.':'The saved HAR could not be analyzed.','muted'));return}
  const entries=report.entries||[],span=Math.max(report.span_ms||0,1);
  const stats=node('div','','infra-metrics');
  for(const [label,value] of [['Requests',report.total_count||0],['Timeline span',`${Math.round(span)} ms`],['Response bytes',formatBytes(report.response_bytes||0)],['Browser cache hits',report.cache_hits||0],['Protocols',Object.entries(report.protocols||{}).map(([name,count])=>`${name} ${count}`).join(' · ')||'—']])stats.append(add(node('div','','metric'),node('strong',value),node('span',label)));
  panel.append(stats);
  const pageTimings=(report.pages||[]).filter(item=>item.dom_content_loaded_ms!=null||item.load_ms!=null).at(-1);
  if(pageTimings){const pageStats=node('section','','summary-panel performance-page');pageStats.append(node('h3','Page milestones'),dataList([['DOMContentLoaded',pageTimings.dom_content_loaded_ms!=null?`${pageTimings.dom_content_loaded_ms} ms`:'—'],['Load',pageTimings.load_ms!=null?`${pageTimings.load_ms} ms`:'—']],'data-grid'));panel.append(pageStats)}
  panel.append(node('p','Bars show request start and duration. Phase timings come from the saved HAR; SSL is included in connect.','muted'));
  const section=node('section','','summary-panel waterfall-section');section.append(node('h3',`Waterfall (${entries.length})`));
  if(report.truncated_count)section.append(node('p',`${report.truncated_count} later requests exceeded the 2,000-row display limit. Download the HAR for all captured traffic.`, 'muted'));
  if(!entries.length){section.append(node('p','No timed HTTP entries were captured.','muted'));panel.append(section);return}
  const controls=node('div','','waterfall-controls');
  const filter=node('input');filter.type='search';filter.placeholder='Filter URL, method, protocol, or status…';filter.setAttribute('aria-label','Filter waterfall');controls.append(filter);
  const evidenceTarget=state.sourcePerformanceTarget;
  if(evidenceTarget){filter.value=evidenceTarget;state.sourcePerformanceTarget=null}
  const type=node('select');type.setAttribute('aria-label','Filter waterfall by resource type');
  for(const value of ['All types',...Object.keys(report.types||{}).sort()]){const option=node('option',value);option.value=value;type.append(option)}controls.append(type);section.append(controls);
  const axis=node('div','','waterfall-axis');axis.append(node('span','0 ms'),node('span',`${Math.round(span/2)} ms`),node('span',`${Math.round(span)} ms`));section.append(axis);
  const list=node('div','','waterfall-list');section.append(list);
  const render=()=>{
    list.replaceChildren();const query=filter.value.trim().toLowerCase();let shown=0;
    for(const item of entries){
      if(type.value!=='All types'&&type.value!==item.resource_type)continue;
      if(query&&![item.url,item.method,item.protocol,item.status,item.resource_type,item.mime_type].join(' ').toLowerCase().includes(query))continue;
      shown++;
      const detail=node('details','','waterfall-row');const summary=node('summary','','waterfall-summary');
      summary.append(node('span',`${item.method} ${item.status??'—'}`,'waterfall-code'),node('span',item.url||'Unknown URL','waterfall-url'));
      const track=node('span','','waterfall-track'),bar=node('span','','waterfall-bar');
      bar.style.left=`${Math.min(100,100*(item.start_ms||0)/span)}%`;
      bar.style.width=`${Math.max(0.7,100*(item.duration_ms||0)/span)}%`;
      bar.title=`${item.start_ms||0} ms start · ${item.duration_ms??'unknown'} ms duration`;
      track.append(bar);summary.append(track,node('span',item.duration_ms!=null?`${Math.round(item.duration_ms)} ms`:'—','waterfall-time'));detail.append(summary);
      const phases=item.phases_ms||{};
      detail.append(dataList([['Resource type',item.resource_type],['Protocol',item.protocol],['MIME type',item.mime_type],['Started (UTC)',item.started_utc],['Start offset',`${item.start_ms||0} ms`],['Duration',item.duration_ms!=null?`${item.duration_ms} ms`:'Unknown'],['Blocked',phases.blocked],['DNS',phases.dns],['Connect',phases.connect],['SSL (within connect)',phases.ssl],['Send',phases.send],['Wait',phases.wait],['Receive',phases.receive],['Response bytes',item.response_bytes!=null?formatBytes(item.response_bytes):null],['Browser cache',item.from_cache===null?'Unknown':item.from_cache?'Hit':'No']].filter(([,value])=>value!==null&&value!==undefined&&value!==''),'data-grid'));
      list.append(detail);
    }
    if(!shown)list.append(node('p','No requests match these filters.','muted'));
  };
  filter.addEventListener('input',render);type.addEventListener('change',render);render();panel.append(section);
  if(evidenceTarget){const first=list.querySelector('details.waterfall-row');if(first)first.open=true}
}
function browserReport(panel,s){
  panel.append(node('h3','Browser diagnostics and request provenance','section-heading'));
  const report=s.browser;
  if(!report){panel.append(node('p','Browser observations were not collected for this archived scan. Rescan to capture them.','muted'));return}
  panel.append(node('p','Captured during the visit. Query field names are shown; body and cookie values are hidden.','muted'));
  const diagnostics=report.diagnostics||[],requests=report.requests||[];
  const stats=node('div','','infra-metrics');
  for(const [label,value] of [['Requests',requests.length],['Failed requests',diagnostics.filter(item=>item.kind==='request_failed').length],['Console / page errors',diagnostics.filter(item=>item.kind==='console'||item.kind==='page_exception').length],['CSP violations',diagnostics.filter(item=>item.kind==='csp_violation').length],['Blocked cookies',diagnostics.filter(item=>item.kind==='cookie_blocked').length],['Frames',(report.frames||[]).length],['Workers',(report.workers||[]).length],['WebSockets',(report.websockets||[]).length]])stats.append(add(node('div','','metric'),node('strong',value),node('span',label)));
  panel.append(stats);
  const diagSection=node('section','','summary-panel browser-diagnostics');diagSection.append(node('h3',`Diagnostics (${diagnostics.length})`));
  if(!diagnostics.length)diagSection.append(node('p','No browser diagnostics were observed.','muted'));
  for(const item of diagnostics){
    const label={request_failed:'Failed request',console:'Console '+(item.level||'message'),page_exception:'Page exception',csp_violation:'CSP violation',cookie_blocked:'Blocked cookie'}[item.kind]||item.kind;
    const details=node('details','','network-raw browser-event');
    details.append(node('summary',`${label} · ${item.url||item.blocked_url||item.cookie||item.directive||item.message||item.reason||'Browser event'}`));
    details.append(dataList([['Reason',item.reason],['Message',item.message],['Blocked reason',item.blocked_reason],['CORS error',item.cors_error],['Cookie',item.cookie],['Directive',item.directive],['Blocked URL',item.blocked_url],['Request URL',item.url],['Document',item.document_url],['Source',item.source_url],['Line',item.line],['Disposition',item.disposition]].filter(([,value])=>value!==undefined&&value!==null&&value!==''),'data-grid'));
    diagSection.append(details);
  }
  panel.append(diagSection);
  const activity=node('section','','summary-panel browser-activity');activity.append(node('h3','Frames, workers, and WebSockets'));
  for(const frame of report.frames||[]){const detail=node('details','','network-raw browser-frame');detail.append(node('summary',`Frame · ${frame.url||'about:blank'}`),dataList([['Parent',frame.parent_url||'Main frame'],['Name',frame.name],['Navigations',frame.navigations],['Detached',frame.detached?'Yes':'No']].filter(([,value])=>value!==''),'data-grid'));activity.append(detail)}
  for(const worker of report.workers||[]){const detail=node('details','','network-raw browser-worker');detail.append(node('summary',`Worker · ${worker.url||'Unknown URL'}`),dataList([['Closed',worker.closed?'Yes':'No']],'data-grid'));activity.append(detail)}
  for(const socket of report.websockets||[]){const detail=node('details','','network-raw browser-websocket');detail.append(node('summary',`WebSocket · ${socket.url||'Unknown URL'}`),dataList([['Sent frames',socket.sent_frames],['Received frames',socket.received_frames],['Sent bytes',formatBytes(socket.sent_bytes||0)],['Received bytes',formatBytes(socket.received_bytes||0)],['Closed',socket.closed?'Yes':'No'],['Error',socket.error]].filter(([,value])=>value!==''),'data-grid'));activity.append(detail)}
  if(!(report.frames||[]).length&&!(report.workers||[]).length&&!(report.websockets||[]).length)activity.append(node('p','No frame, worker, or WebSocket activity was captured for this scan.','muted'));
  if(Object.values(report.truncated||{}).some(Boolean))activity.append(node('p','Some browser activity exceeded capture limits.','muted'));
  panel.append(activity);
  const requestsSection=node('section','','summary-panel browser-requests');requestsSection.append(node('h3',`Requests and initiators (${requests.length})`));
  if(!requests.length)requestsSection.append(node('p','No browser requests were recorded.','muted'));
  else{
    const filter=node('input');filter.type='search';filter.placeholder='Filter URL, method, initiator, field, or operation…';filter.setAttribute('aria-label','Filter browser requests');requestsSection.append(filter);
    const list=node('div','','browser-request-list');requestsSection.append(list);
    const render=()=>{
      list.replaceChildren();const query=filter.value.trim().toLowerCase();let shown=0;
      for(const item of requests){
        const searchable=[item.url,item.method,item.resource_type,item.document_url,item.initiator_type,item.initiator_url,item.initiator_function,item.operation,item.redirect_from,...(item.query_fields||[]),...(item.body_fields||[]),...(item.response_fields||[])].join(' ').toLowerCase();
        if(query&&!searchable.includes(query))continue;
        shown++;
        const details=node('details','','network-raw browser-request');details.append(node('summary',`${item.method||'GET'} · ${item.status??item.failure??'—'} · ${item.url||'Unknown URL'}`));
        details.append(dataList([['Resource type',item.resource_type],['Initiator',item.initiator_type],['Initiating script',item.initiator_url],['Function',item.initiator_function],['Source line',item.initiator_line],['Frame ID',item.frame_id],['Document URL',item.document_url],['Redirected from',item.redirect_from],['Query fields',(item.query_fields||[]).join(', ')],['Request body fields',(item.body_fields||[]).join(', ')],['Response body fields',(item.response_fields||[]).join(', ')],['API operation',item.operation],['Protocol',item.protocol],['From cache',item.from_cache?'Yes':null],['Failure',item.failure]].filter(([,value])=>value!==undefined&&value!==null&&value!==''),'data-grid'));
        list.append(details);
      }
      if(!shown)list.append(node('p','No requests match this filter.','muted'));
    };
    filter.addEventListener('input',render);render();
  }
  if(report.truncated?.requests||report.truncated?.diagnostics)requestsSection.append(node('p',`Capture limit reached: ${report.truncated.requests||0} requests and ${report.truncated.diagnostics||0} diagnostics omitted. Download the HAR for raw traffic.`, 'muted'));
  panel.append(requestsSection);
}
function surfaceReport(panel,s){
  panel.append(node('h3','Forms, browser storage, and PWA surface','section-heading'));
  const report=s.surface;
  if(!report){panel.append(node('p','Page surface inventory was not collected for this archived scan. Rescan to capture it.','muted'));return}
  if(report.status==='unavailable')panel.append(node('p',`Inventory was unavailable: ${report.error||'browser snapshot failed'}`,'message error'));
  panel.append(node('p','Forms are not submitted. Storage values are hidden; service worker references come from saved source and are not run.','muted'));
  const forms=report.forms||[],storage=report.storage||[],manifests=report.manifests||[],references=report.service_worker_references||[];
  const stats=node('div','','infra-metrics');
  for(const [label,value] of [['Forms',forms.length],['Form controls',forms.reduce((total,item)=>total+(item.controls||[]).length,0)],['Storage origins',storage.length],['Manifest links',manifests.length],['Service worker references',references.length]])stats.append(add(node('div','','metric'),node('strong',value),node('span',label)));
  panel.append(stats);
  const formSection=node('section','','summary-panel surface-forms');formSection.append(node('h3',`Forms (${forms.length})`));
  if(!forms.length)formSection.append(node('p','No forms were found in the captured frames.','muted'));
  else{
    const filter=node('input');filter.type='search';filter.placeholder='Filter actions, field names, and types…';filter.setAttribute('aria-label','Filter form inventory');formSection.append(filter);
    const list=node('div','','surface-form-list');formSection.append(list);
    const render=()=>{
      list.replaceChildren();const query=filter.value.trim().toLowerCase();let shown=0;
      for(const form of forms){
        if(query&&![form.action,form.method,form.frame_url,form.id,form.name,...(form.controls||[]).flatMap(item=>[item.name,item.id,item.type,item.autocomplete])].join(' ').toLowerCase().includes(query))continue;
        shown++;
        const detail=node('details','','network-raw surface-form');detail.append(node('summary',`${form.method||'GET'} · ${form.action||'No web action'} · ${(form.controls||[]).length} controls`));
        detail.append(dataList([['Frame',form.frame_url],['Form ID',form.id],['Form name',form.name],['Encoding',form.enctype]].filter(([,value])=>value),'data-grid'));
        for(const control of form.controls||[]){const row=node('div','','surface-control');row.append(node('strong',control.name||control.id||'(unnamed)'),node('span',`${control.tag} · ${control.type}`,'muted'));if(control.autocomplete)row.append(node('span',`autocomplete: ${control.autocomplete}`,'muted'));if(control.required)row.append(node('span','required','tag'));if(control.disabled)row.append(node('span','disabled','tag'));detail.append(row)}
        list.append(detail);
      }
      if(!shown)list.append(node('p','No forms match this filter.','muted'));
    };
    filter.addEventListener('input',render);render();
  }
  panel.append(formSection);
  const storageSection=node('section','','summary-panel surface-storage');storageSection.append(node('h3',`Storage by origin (${storage.length})`));
  if(!storage.length)storageSection.append(node('p','No HTTP(S) frame origin was available for storage inventory.','muted'));
  for(const item of storage){
    const detail=node('details','','network-raw surface-storage-origin');detail.append(node('summary',item.origin));
    const local=item.local_storage||{},session=item.session_storage||{},indexed=item.indexed_db||{},cache=item.cache_storage||{};
    detail.append(dataList([['Local storage keys',local.count??'Unavailable'],['Session storage keys',session.count??'Unavailable'],['IndexedDB databases',indexed.count??'Unavailable'],['Cache Storage caches',cache.count??'Unavailable']],'data-grid'));
    for(const [name,values] of [['Local storage',local.keys],['Session storage',session.keys],['Cache Storage',cache.names]])if(values?.length){const group=node('details','','network-raw');group.append(node('summary',`${name} names (${values.length})`));for(const value of values)group.append(node('div',value,'surface-name mono'));detail.append(group)}
    for(const database of indexed.databases||[]){const group=node('details','','network-raw');group.append(node('summary',`IndexedDB · ${database.name}${database.version!=null?' · v'+database.version:''}`));for(const name of database.object_stores||[])group.append(node('div',name,'surface-name mono'));detail.append(group)}
    if(item.error)detail.append(node('p',item.error,'muted'));storageSection.append(detail);
  }
  panel.append(storageSection);
  const pwa=node('section','','summary-panel surface-pwa');pwa.append(node('h3','PWA manifest and service worker references'));
  if(!manifests.length&&!references.length)pwa.append(node('p','No manifest link or static service worker registration was found in the captured content.','muted'));
  for(const manifest of manifests){
    const detail=node('details','','network-raw surface-manifest');detail.append(node('summary',`Manifest · ${manifest.url}${manifest.captured?'':' · body not captured'}`));
    if(manifest.captured){detail.append(dataList([['Source',manifest.source],['Fetched at',manifest.fetched_at?date(manifest.fetched_at):null],['Name',manifest.name],['Short name',manifest.short_name],['Description',manifest.description],['Start URL',manifest.start_url],['Scope',manifest.scope],['Display',manifest.display],['Theme color',manifest.theme_color],['Background color',manifest.background_color],['Categories',(manifest.categories||[]).join(', ')],['SHA-1',manifest.sha1],['Body size',manifest.body_size!=null?formatBytes(manifest.body_size):null]].filter(([,value])=>value!==null&&value!==undefined&&value!==''),'data-grid'));
      for(const icon of manifest.icons||[])detail.append(node('div',`${icon.url} · ${icon.sizes||'size unknown'} · ${icon.type||'type unknown'}`,'surface-name mono'));
      if(manifest.raw_artifact)detail.append(link('↓ Download saved manifest',`/api/scans/${s.id}/${manifest.raw_artifact}`,true));
    }
    else if(manifest.reason)detail.append(node('p',manifest.reason,'muted'));
    pwa.append(detail);
  }
  for(const reference of references){const detail=node('details','','network-raw surface-sw');detail.append(node('summary',`Service worker reference · ${reference.registration_url||'dynamic target'}`),dataList([['Captured source',reference.source_url],['Basis',reference.basis]],'data-grid'));pwa.append(detail)}
  if(Object.values(report.truncated||{}).some(Boolean))pwa.append(node('p','Some page surface entries exceeded capture limits.','muted'));
  panel.append(pwa);
}
function trafficReport(panel,s){
  panel.append(node('h3','Network traffic analysis','section-heading'));
  const responses=s.responses||[];
  const schemes={http:0,https:0,other:0};
  for(const response of responses){const scheme=new URL(response.response_url).protocol.replace(':','');schemes[scheme in schemes?scheme:'other']++}
  const webTotal=schemes.http+schemes.https;
  const durations=responses.map(item=>item.duration_ms).filter(value=>typeof value==='number');
  const selected=(s.target_attempts||[]).find(item=>item.outcome==='selected'||item.outcome==='selected_http_error');
  const measuredBytes=responses.reduce((total,item)=>total+(item.body_size||0),0);
  const stats=node('section','','summary-panel traffic-stats');stats.append(node('h3','Page and HTTP response statistics'));
  stats.append(dataList([['Main page to DOMContentLoaded',selected?.load_time_ms!=null?`${selected.load_time_ms} ms`:'Not measured'],['HTTP responses',responses.length],['HTTP share',webTotal?`${Math.round(100*schemes.http/webTotal)}% (${schemes.http})`:'—'],['HTTPS share',webTotal?`${Math.round(100*schemes.https/webTotal)}% (${schemes.https})`:'—'],['Other schemes',schemes.other],['Saved response bytes',formatBytes(measuredBytes)],['Mean response time',durations.length?`${Math.round(durations.reduce((a,b)=>a+b,0)/durations.length)} ms`:'Not measured'],['Longest response',durations.length?`${Math.max(...durations)} ms`:'Not measured']],'data-grid'));
  stats.append(node('p','Protocol share uses observed responses. Load time ends at DOMContentLoaded; response time includes body transfer.','muted'));
  panel.append(stats);
  const t=s.traffic;
  if(!t){panel.append(node('p','Packet analysis was not captured for this scan. Rescan this site to collect Zeek and Suricata results.','muted'));return}
  panel.append(node('p','PCAP covers browser traffic through the scan proxy, excluding separate certificate and favicon probes. Rule matches require review.','muted'));
  if(s.network_mode==='tor')panel.append(node('p','For Tor scans, this PCAP observes the local Tor connection and cannot show the remote exit connection.','message'));
  const metrics=node('div','','infra-metrics');
  for(const [label,value] of [['TCP flows',t.capture?.flows||0],['Packets',t.capture?.packets||0],['Suricata rule matches',t.suricata?.alert_count||0],['Zeek notices',t.zeek?.counts?.notice||0]])metrics.append(add(node('div','','metric'),node('strong',value),node('span',label)));
  panel.append(metrics);
  const status=node('section','','summary-panel traffic-status');
  status.append(node('h3','Analysis status'));
  status.append(dataList([['Overall',t.status],['Zeek',t.zeek?.status||'unavailable'],['Suricata',t.suricata?.status||'unavailable'],['PCAP size',formatBytes(t.capture?.bytes||0)],['Capture limit reached',t.capture?.truncated?'Yes · analysis may be incomplete':'No']],'data-grid'));
  for(const [engine,data] of [['Zeek',t.zeek],['Suricata',t.suricata]])if(data?.error)status.append(node('p',`${engine}: ${data.error}`,'message error'));
  const downloads=node('div','','traffic-downloads');
  if(t.capture?.packets)downloads.append(reportAction('↓ PCAP','traffic/pcap'));
  if(t.suricata?.event_counts&&Object.keys(t.suricata.event_counts).length){const eventDownload=reportAction('↓ Suricata events','traffic/suricata/eve');eventDownload.title='Download Suricata EVE JSON';downloads.append(eventDownload)}
  for(const name of Object.keys(t.zeek?.counts||{}))downloads.append(reportAction(`↓ Zeek ${name}`,'traffic/zeek/'+name));
  status.append(downloads);panel.append(status);
  const alerts=node('section','','summary-panel traffic-alerts');
  const suricataGroups=groupSuricataAlerts(t.suricata?.alerts||[]);
  alerts.append(node('h3',`Suricata rule matches (${t.suricata?.alert_count||0} matches · ${suricataGroups.length} rule${suricataGroups.length===1?'':'s'} shown)`));
  if(!t.suricata?.alert_count)alerts.append(node('p','No Suricata rule matched the captured traffic.','muted'));
  for(const group of suricataGroups){
    const detail=node('details','','traffic-rule'),summary=node('summary');
    const builtIn=[9000001,9000002].includes(Number(group.signature_id));
    summary.append(node('strong',group.signature),node('span',builtIn?'Observation':'Rule alert','tag'),node('span',`SID ${group.signature_id||'—'}`,'muted'),node('span',`${group.hits.length} unique flow${group.hits.length===1?'':'s'}`,'tag'));
    if(group.matches>group.hits.length)summary.append(node('span',`${group.matches} matches total`,'muted'));
    detail.append(summary);
    const body=node('div','','traffic-rule-body');
    for(const hit of group.hits){
      const item=hit.item,row=node('details','','traffic-hit'),title=node('summary','','traffic-hit-title');
      title.append(node('strong',`${item.src_ip||'?'}:${item.src_port||'?'} → ${item.dest_ip||'?'}:${item.dest_port||'?'}`));
      if(hit.matches>1)title.append(node('span',`${hit.matches} matches`,'tag'));
      row.append(title,dataList([['First seen',hit.first],['Last seen',hit.last!==hit.first?hit.last:null],['Protocol',item.app_proto||item.proto],['Category',item.category],['Severity',item.severity],['Action',item.action]].filter(([,value])=>value!==null),'data-grid'));
      body.append(row);
    }
    detail.append(body);alerts.append(detail);
  }
  if((t.suricata?.alert_count||0)>(t.suricata?.alerts||[]).length)alerts.append(node('p','The report shows the first 500 matches. Download EVE for the full set.','muted'));
  panel.append(alerts);
  const zeek=node('section','','summary-panel traffic-zeek');zeek.append(node('h3','Zeek protocol logs'));
  if(!Object.keys(t.zeek?.counts||{}).length)zeek.append(node('p','No Zeek protocol records were produced.','muted'));
  for(const [name,count] of Object.entries(t.zeek?.counts||{})){
    const group=node('details','','traffic-log'),heading=node('summary',`${name.toUpperCase()} · ${count} event${count===1?'':'s'}`);group.append(heading);
    for(const item of t.zeek.logs?.[name]||[]){const detail=node('details','','traffic-event');detail.append(node('summary',trafficEventLabel(name,item)),node('pre',JSON.stringify(item,null,2),'code'));group.append(detail)}
    if(count>(t.zeek.logs?.[name]||[]).length)group.append(node('p','The report shows the first 250 events. Download the log for the full set.','muted'));
    zeek.append(group);
  }
  panel.append(zeek);
}
function groupSuricataAlerts(alerts){
  const groups=new Map();
  for(const item of alerts){
    const rule=JSON.stringify([item.signature_id??'',item.signature||'']);
    if(!groups.has(rule))groups.set(rule,{signature_id:item.signature_id,signature:item.signature||'Rule match',matches:0,hits:[],flows:new Map()});
    const group=groups.get(rule);group.matches++;
    const flow=JSON.stringify([item.src_ip||'',item.src_port??'',item.dest_ip||'',item.dest_port??'',item.proto||'',item.app_proto||'']);
    if(!group.flows.has(flow)){const hit={item,matches:0,first:item.timestamp,last:item.timestamp};group.flows.set(flow,hit);group.hits.push(hit)}
    const hit=group.flows.get(flow);hit.matches++;hit.last=item.timestamp||hit.last;
  }
  return [...groups.values()];
}
function cookieSecurityReport(panel,s){
  const inventory=s.cookies||{cookies:[]},cookies=inventory.cookies||[];
  const section=node('section','','summary-panel security-cookies');
  section.append(node('h3',`Cookies (${cookies.length})`));
  section.append(node('p','Captured cookie names and attributes. Values are hidden.','muted'));
  if(inventory.coverage?.startsWith('archived'))section.append(node('p','Archived scan: response cookies and available saved browser cookie names are shown. Older browser-only cookies from other hosts may not be recoverable.','muted'));
  if(!cookies.length){section.append(node('p','No cookies were captured for this scan.','muted'));panel.append(section);return}
  const filter=node('input',null,'cookie-filter');filter.type='search';filter.placeholder='Filter cookies by name, domain, or source';filter.setAttribute('aria-label','Filter captured cookies');
  const count=node('p',`${cookies.length} shown`,'muted cookie-result-count');
  const list=node('div','','cookie-inventory-list');
  const rows=[];
  for(const cookie of cookies){
    const detail=node('details','','cookie-record'),heading=node('summary');
    heading.append(node('strong',cookie.name),node('span',cookie.domain,'mono'),node('span',cookie.sources.join(' + '),'tag'));
    if((s.hosting?.applications||[]).some(signal=>signal.evidence.some(item=>item.cookie.toLowerCase()===cookie.name.toLowerCase())))heading.append(node('span','Likely PHP runtime','tag cookie-runtime-tag'));
    detail.append(heading,dataList([['Domain',cookie.domain],['Path',cookie.path],['Sources',cookie.sources.join(', ')],['Observations',cookie.observations],['Secure',cookie.secure?'Yes':'No'],['HttpOnly',cookie.http_only?'Yes':'No'],['SameSite',cookie.same_site||'Not specified'],['Expires',cookie.expires||'Not specified'],['Max-Age',cookie.max_age||'Not specified'],['Partitioned',cookie.partitioned?'Yes':'No'],['Priority',cookie.priority||'Not specified'],['HTTP status codes',cookie.status_codes.join(', ')||'—'],['Response URLs',cookie.response_urls.join(' · ')||'Browser storage only']],'data-grid'));
    list.append(detail);
    rows.push({detail,search:[cookie.name,cookie.domain,cookie.path,...cookie.sources,...cookie.response_urls].join(' ').toLowerCase()});
  }
  filter.addEventListener('input',()=>{
    const query=filter.value.trim().toLowerCase();let shown=0;
    for(const row of rows){row.detail.hidden=!!query&&!row.search.includes(query);if(!row.detail.hidden)shown++}
    count.textContent=`${shown} of ${cookies.length} shown`;
  });
  section.append(filter,count,list);panel.append(section);
}

function groupDastFindings(findings){
  const groups=new Map();
  for(const finding of findings){
    const rule=String(finding.rule||finding.title||'Other finding');
    if(!groups.has(rule))groups.set(rule,{rule,title:finding.title||rule,severity:finding.severity||'informational',owasp:finding.owasp||null,matches:0,hits:[],seen:new Set()});
    const group=groups.get(rule);group.matches++;
    const rank={informational:0,low:1,medium:2,high:3,critical:4};
    if((rank[finding.severity]??0)>(rank[group.severity]??0))group.severity=finding.severity;
    const key=JSON.stringify([finding.response_url||'',finding.evidence||'',finding.source||'',finding.basis||'']);
    if(!group.seen.has(key)){group.seen.add(key);group.hits.push(finding)}
  }
  return [...groups.values()];
}
function dastReport(panel,s){
  const section=node('section','','summary-panel dast-panel');
  section.append(node('h3','Single-visit security analysis','section-heading'));
  const report=s.dast;
  if(!report){section.append(node('p','This archived scan predates the single-visit checks. Rescan to add offline replay.','muted'));panel.append(section);return}
  const coverage=report.coverage||{},replay=report.replay||{};
  section.append(node('p','OWASP-aligned findings use captured traffic and offline replay. They are observed signals, not a full OWASP assessment.','muted'));
  const findings=report.findings||[];
  const checks=node('section','','dast-subsection dast-checks');
  checks.append(node('h4','Security checks'));
  if(!findings.length)checks.append(node('p','No findings in captured pages or tested inputs. This does not confirm site security.','muted'));
  const list=node('div','','dast-finding-list');
  for(const group of groupDastFindings(findings)){
    const detail=node('details','','dast-rule');
    const head=node('summary');
    head.append(node('strong',group.title),node('span',group.severity,'tag dast-severity '+group.severity));
    if(group.owasp?.category)head.append(node('span',group.owasp.category,'tag dast-owasp'));
    head.append(node('span',`${group.hits.length} unique hit${group.hits.length===1?'':'s'}`,'tag'));
    if(group.matches>group.hits.length)head.append(node('span',`${group.matches} matches total`,'muted'));
    detail.append(head);
    const body=node('div','','dast-rule-body');body.append(node('p',`Rule: ${group.rule}`,'muted mono'));
    if(group.owasp){
      const guidance=node('div','','dast-guidance');
      for(const [label,url] of [[`${group.owasp.category} ${group.owasp.category_name}`,group.owasp.category_url],[group.owasp.test_id,group.owasp.test_url]]){
        if(!label||!/^https:\/\/(?:top10|wstg)\.owasp\.org\//.test(url||''))continue;
        const source=node('a',label+' ↗');source.href=url;source.target='_blank';source.rel='noopener noreferrer';guidance.append(source);
      }
      body.append(guidance);
    }
    for(const finding of group.hits){
      const hit=node('details','','dast-hit');
      const title=node('summary','','dast-hit-title');
      title.append(node('strong',finding.response_url||'Site page'),node('span',finding.basis==='observed_live'?'Observed live':finding.basis==='reproduced_offline'?'Reproduced offline':'Potential offline','tag'),node('span',`${finding.confidence||'unknown'} confidence`,'muted'));
      hit.append(title);
      const grid=node('dl','','data-grid');
      for(const [label,value] of [['Evidence',finding.evidence],['Patch status',finding.patch_status],['Source',finding.source],['Response',finding.response_index===null||finding.response_index===undefined?'—':`#${finding.response_index}`]])if(value!==null&&value!==undefined)grid.append(node('dt',label),node('dd',value));
      hit.append(grid);
      const references=Array.isArray(finding.evidence_refs)&&finding.evidence_refs.length?finding.evidence_refs:
        finding.response_index===null||finding.response_index===undefined?[]:[{label:'Captured response',response_index:finding.response_index}];
      if(references.length){
        const evidence=node('div','','dast-evidence-links');
        for(const reference of references){
          if(reference.kind==='performance'){
            evidence.append(button(`${reference.label||'Captured protocol'} →`,()=>{
              state.sourcePerformanceTarget=reference.response_url||reference.marker||'';
              setReportTab('performance','.waterfall-section');
            },'text-action'));
            continue;
          }
          if(reference.kind==='tls'){
            evidence.append(button(`${reference.label||'TLS ALPN'} →`,()=>setReportTab('security','.tls-grid'),'text-action'));
            continue;
          }
          const index=Number(reference.response_index);
          if(!Number.isSafeInteger(index)||!(s.responses||[]).some(item=>item.response_index===index))continue;
          evidence.append(button(`${reference.label||'Captured response'} · #${index} →`,()=>{
            state.sourceResponseIndex=index;
            state.sourceResponseTarget={response_index:index,
              header_field:reference.kind==='header'?reference.field:null,
              body_marker:reference.kind==='body'?reference.marker:null,
              auto_preview:reference.kind==='body'};
            setReportTab('http','.transaction-select');
          },'text-action'));
        }
        if(evidence.childElementCount)hit.append(evidence);
      }
      if(finding.stack){const stack=node('details','','dast-stack');stack.append(node('summary','Browser stack'),node('pre',finding.stack,'code'));hit.append(stack)}
      body.append(hit);
    }
    detail.append(body);list.append(detail);
  }
  checks.append(list);section.append(checks);
  const replaySection=node('section','','dast-subsection dast-replay');
  replaySection.append(node('h4','Capture and replay coverage'));
  const stats=node('div','','infra-metrics');
  for(const [label,value] of [['Observed responses',coverage.observed_responses??'—'],['Saved bodies',coverage.saved_bodies??'—'],['Replay status',replay.status||'—'],['Replay requests',replay.requests_served??'—'],['Blocked in replay',replay.requests_blocked??'—']])stats.append(add(node('div','','metric'),node('strong',value),node('span',label)));
  replaySection.append(stats);
  if(replay.reason)replaySection.append(node('p',`Replay limit: ${replay.reason}`,'muted'));
  if(replay.blocked_examples?.length){const blocked=node('details','','dast-coverage');blocked.append(node('summary','Blocked replay requests'));const examples=node('ul');for(const url of replay.blocked_examples)examples.append(node('li',url));blocked.append(examples);replaySection.append(blocked)}
  section.append(replaySection);panel.append(section);
}
function securityReport(panel,s){
  panel.append(node('h3','Security evidence','section-heading'));
  panel.append(node('p','Advisories and TLS details reflect observed software and this scan connection.','muted'));
  panel.append(servingReport(s));
  panel.append(cdnReport(s));
  const stats=node('div','','infra-metrics');
  for(const [label,value] of [['Advisory matches',s.vulnerabilities.length],['TLS version',s.tls?.tls_version||'—'],['Certificate trust',certificateTrust(s.tls).label],['Certificate expiry',s.tls?.certificate?.not_after||'—']])stats.append(add(node('div','','metric'),node('strong',value),node('span',label)));
  panel.append(stats);
  panel.append(safeBrowsingReport(s));
  dastReport(panel,s);
  vulnerabilities(panel,s);
  cookieSecurityReport(panel,s);
  const headerNames=['content-security-policy','content-security-policy-report-only','strict-transport-security','x-frame-options','x-content-type-options','referrer-policy','permissions-policy'];
  const policies=s.content_security_policies||[];
  const seen=headerNames.filter(name=>s.headers[name]||policies.some(policy=>policy.header===name));
  panel.append(node('h3','Observed security headers','section-heading'));
  if(seen.length){const fields=node('div','','security-headers');for(const name of seen){const detail=node('details','','header-field');detail.append(node('summary',name));if(s.headers[name])detail.append(node('pre',s.headers[name],'code'));if(name.startsWith('content-security-policy'))detail.append(cspInspector(policies.filter(policy=>policy.header===name)));fields.append(detail)}panel.append(fields)}
  else panel.append(node('p','None of the selected security headers were observed in the main response.','muted'));
  tls(panel,s);
}
function cspInspector(policies){
  const box=node('div','','csp-inspector');
  if(!policies.length)return box;
  const total=policies.reduce((count,policy)=>count+(policy.directives||[]).reduce((sum,directive)=>sum+(directive.url_values||[]).length,0),0);
  box.append(node('p',`${policies.length} ${policies.length===1?'policy':'policies'} · ${total} URL or host values. Open a response and directive for details.`, 'muted'));
  const filter=node('input',null,'csp-filter');filter.type='search';filter.placeholder='Filter directives, URLs, hosts, or responses';filter.setAttribute('aria-label','Filter captured Content Security Policy values');box.append(filter);
  const count=node('p',`${policies.length} ${policies.length===1?'policy':'policies'} shown`,'muted csp-result-count');box.append(count);
  const list=node('div','','csp-response-list');
  const entries=[];
  for(const policy of policies){
    const response=node('details','','csp-response');
    const heading=node('summary');
    const sources=(policy.directives||[]).reduce((sum,directive)=>sum+(directive.url_values||[]).length,0);
    heading.append(node('span',policy.response_url,'mono csp-response-url'),node('span',`${policy.status_code??'—'} · ${sources} URL/host sources`,'muted'));
    response.append(heading);
    const directives=[];
    for(const directive of policy.directives||[]){
      const row=node('details','','csp-directive');
      row.append(node('summary',`${directive.name} · ${(directive.values||[]).length} values · ${(directive.url_values||[]).length} URL/host sources`));
      const values=node('div','','csp-values');
      for(const value of directive.values||[]){
        const line=node('div','','csp-value');
        line.append(node('code',value,'mono'));
        if((directive.url_values||[]).includes(value)){
          line.append(node('span','URL / host','tag'));
          const search=node('a','Find scans','text-action');search.href='/?q='+encodeURIComponent('csp:'+value);search.title='Find scans with this CSP source';line.append(search);
        }else line.append(node('span','Policy token','muted'));
        values.append(line);
      }
      if(!values.childElementCount)values.append(node('p','No values in this directive.','muted'));
      row.append(values);response.append(row);
      directives.push({row,text:(directive.name+' '+(directive.values||[]).join(' ')).toLowerCase()});
    }
    list.append(response);
    entries.push({response,directives,url:String(policy.response_url||'').toLowerCase()});
  }
  filter.addEventListener('input',()=>{
    const query=filter.value.trim().toLowerCase();let shown=0;
    for(const entry of entries){
      let matching=0;
      for(const directive of entry.directives){directive.row.hidden=Boolean(query)&&!entry.url.includes(query)&&!directive.text.includes(query);directive.row.open=Boolean(query)&&!directive.row.hidden;if(!directive.row.hidden)matching++}
      entry.response.hidden=Boolean(query)&&!matching;entry.response.open=Boolean(query)&&matching>0;
      if(!entry.response.hidden)shown++;
    }
    count.textContent=`${shown} ${shown===1?'policy':'policies'} shown`;
  });
  box.append(list);return box;
}
function safeBrowsingTypes(item){
  const types=Array.isArray(item.threat_types)?item.threat_types:(item.matches||[]).flatMap(match=>match.threat_types||[]);
  return [...new Set(types.filter(type=>typeof type==='string'&&type&&type!=='THREAT_TYPE_UNSPECIFIED'))].sort();
}
function safeBrowsingHistorical(item){
  const checked=Date.parse(item.checked_at||''),expires=Date.parse(item.expires_at||'');
  return item.status==='matched'&&(!Number.isFinite(checked)||Date.now()-checked>=30*60*1000||
    !Number.isFinite(expires)||expires<=Date.now());
}
function safeBrowsingItemLabel(item){
  if(item.status==='matched')return safeBrowsingTypes(item).join(', ')||'Unclassified';
  if(item.status==='no_match')return 'Not found';
  if(item.status==='failed')return 'Lookup failed';
  return 'Checking…';
}
function safeBrowsingStatus(s){
  const info=s.safe_browsing||{};
  const items=info.items||[];
  if(s.network_mode==='tor'&&!items.length)return 'Skipped for Tor scan';
  if(!info.configured&&!items.length)return 'Not checked · API key not configured';
  if(!items.length)return s.status==='completed'?'Not checked':'Waiting for scan';
  const types=[...new Set(items.filter(item=>item.status==='matched').flatMap(safeBrowsingTypes))].sort();
  if(types.length)return types.join(', ');
  if(items.some(item=>item.status==='matched'))return 'Unclassified';
  if(items.some(item=>item.status==='failed'))return 'Lookup incomplete';
  if(items.some(item=>['queued','running'].includes(item.status)))return 'Checking…';
  if(items.every(item=>item.status==='no_match'))return 'Not found';
  return 'No lookup result';
}
function safeBrowsingReport(s){
  const info=s.safe_browsing||{},items=info.items||[],section=node('section','','summary-panel safe-browsing-panel');
  const heading=node('div','','section-line');heading.append(node('h3','Google Safe Browsing'));
  if(info.configured&&items.some(item=>item.status==='failed'))heading.append(button('Retry failed lookups',async()=>{try{await json(`/api/scans/${s.id}/retry-safe-browsing`,{method:'POST'});await selectScan(s.id,false)}catch(e){alert(e.message)}}));
  if(info.configured&&items.some(item=>['matched','no_match'].includes(item.status)&&Date.parse(item.expires_at||'')<=Date.now()))heading.append(button('Recheck expired results',async()=>{try{await json(`/api/scans/${s.id}/recheck-safe-browsing`,{method:'POST'});await selectScan(s.id,false)}catch(e){alert(e.message)}}));
  section.append(heading,node('p',safeBrowsingStatus(s),'muted'));
  section.append(node('p','Google threat types appear as returned. “Not found” means no match for the checked URL, not a safety verdict.','muted'));
  if(items.some(safeBrowsingHistorical))section.append(node('p','Older matches are historical scan records. Recheck them for a current result.','muted'));
  if(s.network_mode==='tor')section.append(node('p','Automatic URL lookups are skipped for Tor scans so the target is not sent directly to Google.','message'));
  else if(!info.configured)section.append(node('p','Add a Safe Browsing API key for new lookups. Saved results remain below.','message'));
  else if(!items.length&&s.status==='completed')section.append(node('p','No lookup result available for this report.','message'));
  for(const item of items){
    const detail=node('details','','safe-browsing-row');
    const category=safeBrowsingHistorical(item)?'historical':item.status==='matched'?(safeBrowsingTypes(item).length?'matched':'unclassified'):item.status;
    const title=node('summary');title.append(node('span',safeBrowsingItemLabel(item),'safe-browsing-status '+category),node('span',item.url,'mono'));
    if(safeBrowsingHistorical(item))title.append(node('span','Historical','muted'));
    if(item.expires_at&&Date.parse(item.expires_at)<=Date.now())title.append(node('span','Expired','muted'));
    detail.append(title);
    const body=node('div','','safe-browsing-body');
    if(item.status==='no_match')body.append(dataList([['Lookup result','No matching threat returned by Google']],'data-grid'));
    if(item.status==='matched')for(const match of item.matches||[])body.append(dataList([['Matched expression',match.expression],['Threat types',(match.threat_types||[]).join(', ')||'Unclassified']],'data-grid'));
    if(item.status==='failed')body.append(node('p',item.error||'Google Safe Browsing lookup failed.','message error'));
    if(item.checked_at)body.append(node('p',`Checked ${date(item.checked_at)} · Google cache expires ${date(item.expires_at)}`,'muted'));
    detail.append(body);section.append(detail);
  }
  section.append(link('About Google Safe Browsing ↗','https://safebrowsing.google.com/'));
  return section;
}
function certCommonName(parts){const pairs=(parts||[]).flat(1);return pairs.find(pair=>pair[0]==='commonName')?.[1]||pairs.map(pair=>pair[1]).filter(Boolean).join(', ')||'—'}
function certificateTrust(t){
  if(t?.status==='not applicable')return {label:'Not applicable',kind:'unknown'};
  if(t?.certificate_trusted===true||(t?.certificate_trusted===undefined&&t?.tls_version))return {label:'Trusted',kind:'trusted'};
  if(t?.certificate_trusted===false)return {label:'Not trusted',kind:'untrusted'};
  return {label:'Unable to verify',kind:'unknown'};
}
function tls(panel,s){
  panel.append(node('h3','TLS & certificate','section-heading'));
  const t=s.tls||{},trust=certificateTrust(t);
  const trustBox=node('div','','tls-trust '+trust.kind);
  const trustNote=t.status==='not applicable'?'The final URL is HTTP, so there is no TLS certificate to check.':trust.kind==='unknown'?'Certificate verification could not complete for this scan.':'Certificate chain and requested hostname checked against the scanner container’s system CA store at scan time.';
  trustBox.append(node('strong',trust.label),node('span',trustNote));
  panel.append(trustBox);
  if(t.certificate_trust_reason)panel.append(node('p',`Verification failed: ${t.certificate_trust_reason}${t.certificate_verify_code?` (code ${t.certificate_verify_code})`:''}`,'tls-trust-reason'));
  else if(t.certificate_error)panel.append(node('p',`TLS probe error: ${t.certificate_error}`,'tls-trust-reason'));
  if(!t.tls_version){
    if(trust.kind==='unknown')panel.append(node('p',t.status==='not applicable'?'The final URL is not HTTPS.':'The TLS probe did not complete; certificate trust is unknown.','muted'));
    panel.append(dataList([['Probe host',t.probe_host],['Probe IP',t.probe_ip],['Probe port',t.probe_port]],'data-grid tls-grid'));
    const raw=node('details','','network-raw');add(raw,node('summary','Full TLS probe data'),node('pre',JSON.stringify(t,null,2),'code'));panel.append(raw);
    return;
  }
  panel.append(node('p','JA3S and JA4S describe this scan’s TLS handshake; values may vary by CDN node or client profile.','muted'));
  const cert=t.certificate||{};
  panel.append(dataList([['TLS version',t.tls_version],['Cipher',t.cipher],['ALPN',t.alpn],['Probe IP',t.probe_ip],['Probe port',t.probe_port||443],['Certificate subject',certCommonName(cert.subject)],['Issuer',certCommonName(cert.issuer)],['Valid from',cert.not_before],['Valid until',cert.not_after],['Certificate SHA-256',cert.sha256],['JA3S',t.ja3s],['JA4S',t.ja4s]],'data-grid tls-grid'));
  const sanEntries=[...(cert.dns_sans||[]).map(value=>({type:'DNS',value})),...(cert.ip_sans||[]).map(value=>({type:'IP',value})),...(cert.uri_sans||[]).map(value=>({type:'URI',value}))];
  const sanBox=node('details','','cert-san-box');sanBox.append(node('summary',`Certificate alternative names (${sanEntries.length})`));
  if(sanEntries.length){
    const sanFilter=node('input',null,'cert-san-filter');sanFilter.type='search';sanFilter.placeholder='Filter certificate names or URIs';sanFilter.setAttribute('aria-label','Filter certificate alternative names');sanBox.append(sanFilter);
    const sanCount=node('p',`${sanEntries.length} shown`,'muted cert-san-count');sanBox.append(sanCount);
    const sanList=node('div','','cert-san-list'),rows=[];
    for(const entry of sanEntries){
      const row=node('div','','cert-san-row');row.append(node('span',entry.type,'tag'),node('code',entry.value,'mono'));
      const search=node('a','Find scans','text-action');search.href='/?q='+encodeURIComponent('cert:'+entry.value);search.title='Find scans with this certificate name';row.append(search);sanList.append(row);
      rows.push({row,text:(entry.type+' '+entry.value).toLowerCase()});
    }
    sanFilter.addEventListener('input',()=>{const query=sanFilter.value.trim().toLowerCase();let shown=0;for(const item of rows){item.row.hidden=Boolean(query)&&!item.text.includes(query);if(!item.row.hidden)shown++}sanCount.textContent=`${shown} shown`});
    sanBox.append(sanList);
  }else sanBox.append(node('p','No alternative names were captured.','muted'));
  panel.append(sanBox);
  if(s.certificate_chain_path)panel.append(reportAction('↓ Certificate chain','certificate'));
  const raw=node('details','','network-raw');add(raw,node('summary','Full TLS probe data'),node('pre',JSON.stringify(t,null,2),'code'));panel.append(raw);
}
function contentReport(panel,s){
  dom(panel,s);
  panel.append(node('h3','Favicon fingerprints','section-heading'));
  const favicon=node('div','','favicon-panel');
  if(s.favicon_path){const image=node('img');image.src=`/api/scans/${s.id}/favicon`;image.alt=`Favicon for ${s.host}`;favicon.append(image)}
  favicon.append(dataList([['Source URL',s.favicon_url],['SHA-256',s.favicon_sha256],['MD5',s.favicon_md5],['Shodan hash',s.favicon_shodan]],'data-grid'));
  panel.append(favicon);
  if(s.favicon_shodan!==null)panel.append(link('Search favicon on Shodan ↗',`https://www.shodan.io/search?query=${encodeURIComponent('http.favicon.hash:'+s.favicon_shodan)}`));
}
function dom(panel,s){
  panel.append(node('h3','Captured page content','section-heading'));
  const actions=node('div','','inline-actions');add(actions,reportAction('↓ Raw HTML','raw'),reportAction('↓ Rendered DOM','dom'));if(s.screenshot_path)actions.append(button('View full-page screenshot',()=>openScreenshotViewer(s),'action'),reportAction('↓ Full screenshot','screenshot'));if(s.viewport_path)actions.append(reportAction('↓ Viewport','viewport'));panel.append(actions);
  const view=state.pageTextView?.scanId===s.id?state.pageTextView:{scanId:s.id,text:null,query:'',index:0,resultPage:0,open:false};
  state.pageTextView=view;
  const textPreview=node('details','','network-raw page-text-view');textPreview.open=view.open;
  const search=node('input');search.type='search';search.placeholder='Search page text';search.maxLength=200;search.value=view.query;search.disabled=view.text===null;search.setAttribute('aria-label','Search extracted page text');
  const previous=button('← Previous',()=>move(-1));const next=button('Next →',()=>move(1));
  const status=node('span','','muted page-text-status');status.setAttribute('role','status');
  const controls=node('div','','page-text-controls');controls.append(search,previous,next,status);
  const results=node('div','','page-text-results');results.hidden=true;
  const resultPages=node('div','','page-text-pages');resultPages.hidden=true;
  const previousPage=button('← Earlier results',()=>{view.resultPage--;updateSearch()});
  const nextPage=button('Later results →',()=>{view.resultPage++;updateSearch()});
  const resultCount=node('span','','muted');resultPages.append(previousPage,resultCount,nextPage);
  const preview=node('pre','Loading saved page text…','code page-text-content');
  textPreview.append(node('summary','Extracted page text'),controls,results,resultPages,preview);panel.append(textPreview);
  let positions=[],matchedQuery=null,loading=false,timer;
  const pageSize=20;
  function contextAround(start,end){
    const whitespace=character=>/\s/.test(character);
    let left=start,right=end;
    while(left>0&&!whitespace(view.text[left-1]))left--;
    for(let words=0;words<5&&left>0;words++){
      while(left>0&&whitespace(view.text[left-1]))left--;
      while(left>0&&!whitespace(view.text[left-1]))left--;
    }
    while(right<view.text.length&&!whitespace(view.text[right]))right++;
    for(let words=0;words<5&&right<view.text.length;words++){
      while(right<view.text.length&&whitespace(view.text[right]))right++;
      while(right<view.text.length&&!whitespace(view.text[right]))right++;
    }
    return {left,right};
  }
  function renderResults(query){
    results.replaceChildren();
    results.hidden=resultPages.hidden=!positions.length;
    if(!positions.length)return;
    const pageCount=Math.ceil(positions.length/pageSize);
    view.resultPage=Math.max(0,Math.min(view.resultPage,pageCount-1));
    const first=view.resultPage*pageSize,last=Math.min(first+pageSize,positions.length);
    for(let index=first;index<last;index++){
      const start=positions[index],end=start+query.length,{left,right}=contextAround(start,end);
      const row=button('',()=>{view.index=index;updateSearch(true)},'page-text-result');
      if(index===view.index){row.classList.add('active');row.setAttribute('aria-current','true')}
      const excerpt=node('span',null,'page-text-excerpt');
      const compact=value=>value.replace(/\s+/g,' ');
      excerpt.append(document.createTextNode((left>0?'… ':'')+compact(view.text.slice(left,start))),
                     node('mark',view.text.slice(start,end)),
                     document.createTextNode(compact(view.text.slice(end,right))+(right<view.text.length?' …':'')));
      row.append(node('span',`#${index+1}`,'page-text-result-number'),excerpt);results.append(row);
    }
    resultCount.textContent=`Results ${first+1}–${last} of ${positions.length}`;
    previousPage.disabled=view.resultPage===0;
    nextPage.disabled=view.resultPage===pageCount-1;
  }
  function updateSearch(scrollToText=false){
    if(view.text===null)return;
    const query=view.query.trim();
    if(query!==matchedQuery){
      matchedQuery=query;positions=[];
      view.resultPage=0;
      if(query){
        const lower=view.text.toLowerCase(),needle=query.toLowerCase();
        for(let offset=0;(offset=lower.indexOf(needle,offset))!==-1;offset+=needle.length)positions.push(offset);
      }
    }
    if(view.index>=positions.length)view.index=0;
    previous.disabled=next.disabled=!positions.length;
    renderResults(query);
    if(!query){status.textContent=`${view.text.length.toLocaleString()} characters`;preview.textContent=view.text||'No text captured.';return}
    if(!positions.length){status.textContent='No matches';preview.textContent=view.text||'No text captured.';return}
    status.textContent=`${view.index+1} of ${positions.length} matches`;
    const start=positions[view.index],end=start+query.length;
    const highlighted=node('mark',view.text.slice(start,end));
    preview.replaceChildren(document.createTextNode(view.text.slice(0,start)),highlighted,document.createTextNode(view.text.slice(end)));
    if(scrollToText)highlighted.scrollIntoView({block:'nearest'});
  }
  function move(direction){view.index=(view.index+direction+positions.length)%positions.length;view.resultPage=Math.floor(view.index/pageSize);updateSearch()}
  async function loadText(){
    if(view.text!==null){search.disabled=false;updateSearch();return}
    if(loading)return;
    loading=true;status.textContent='Loading…';
    try{const result=await json(`/api/scans/${s.id}/text`);view.text=String(result.text||'');search.disabled=false;updateSearch()}
    catch(error){preview.textContent=`Could not load page text: ${error.message}`;status.textContent='Close and reopen to retry'}
    finally{loading=false}
  }
  search.addEventListener('input',()=>{view.query=search.value;view.index=0;clearTimeout(timer);timer=setTimeout(updateSearch,100)});
  search.addEventListener('keydown',event=>{if(event.key==='Enter'&&positions.length){event.preventDefault();move(event.shiftKey?-1:1)}});
  textPreview.addEventListener('toggle',()=>{view.open=textPreview.open;if(view.open)loadText()});
  if(view.open)loadText();
  const domPreview=node('details','','network-raw');domPreview.append(node('summary','Rendered DOM preview'));
  const load=button('Load preview',async()=>{try{load.disabled=true;const response=await fetch(`/api/scans/${s.id}/dom`);const html=await response.text();domPreview.append(node('pre',html.slice(0,200000)+(html.length>200000?'\n… preview truncated; download for full DOM':''),'code'))}catch(e){load.disabled=false;alert(e.message)}});
  domPreview.append(load);panel.append(domPreview);
}
function urlscanClassification(item){
  const verdicts=item.verdicts&&typeof item.verdicts==='object'?item.verdicts:{};
  const overall=verdicts.overall||{},scanner=verdicts.urlscan||{},community=verdicts.community||{},engines=verdicts.engines||{};
  const categories=unique([...(Array.isArray(verdicts.categories)?verdicts.categories:[]),...(Array.isArray(overall.categories)?overall.categories:[]),...(Array.isArray(scanner.categories)?scanner.categories:[]),...(Array.isArray(community.categories)?community.categories:[])].filter(value=>typeof value==='string'));
  const labels=unique((Array.isArray(item.labels)?item.labels:[]).filter(value=>typeof value==='string'));
  const flags=[verdicts.malicious,overall.malicious,scanner.malicious,community.malicious,engines.malicious].filter(value=>typeof value==='boolean');
  const score=[verdicts.score,overall.score,scanner.score].find(value=>typeof value==='number'&&Number.isFinite(value));
  let status='no-verdict',title='No verdict returned';
  if(flags.includes(true)){status='malicious';title='Malicious'}
  else if(score<0){status='legitimate';title='Legitimate score'}
  else if(score>0){status='scored';title='Positive score'}
  else if(flags.includes(false)||score===0){status='not-flagged';title='Not flagged'}
  else if(categories.length){status='categorized';title='Categorized'}
  else if(labels.length){status='labeled';title='System labeled'}
  return {status,title,score,categories,labels};
}
function urlscan(panel,s){
  if(!state.urlscan||state.urlscan.scanId!==s.id)state.urlscan={scanId:s.id,mode:'primary',items:[],cursor:'',total:null,classificationFilter:'all',fullResults:{}};
  const u=state.urlscan;
  panel.append(node('p','Search historical urlscan.io results. Primary site matches the page domain; contacted domain includes resource loads. This does not submit a new scan.','message'));
  const controls=node('div','','inline-actions'),mode=node('select');
  for(const [value,label] of [['primary','Primary site'],['contacted','Contacted domain']]){const option=node('option',label);option.value=value;mode.append(option)}
  mode.value=u.mode;
  controls.append(mode,button('Search urlscan',()=>{u.mode=mode.value;u.items=[];u.cursor='';u.classificationFilter='all';loadUrlscan(s,true)}));
  panel.append(controls);
  const filters=node('div','','urlscan-filters');
  const classification=node('select');classification.className='urlscan-classification-filter';classification.setAttribute('aria-label','Filter urlscan classification');
  classification.addEventListener('change',()=>{u.classificationFilter=classification.value;renderUrlscanItems(s)});
  const filter=node('input');filter.type='search';filter.placeholder='Filter all loaded values…';filter.className='urlscan-filter';filter.setAttribute('aria-label','Filter urlscan values');filter.addEventListener('input',()=>renderUrlscanItems(s));
  filters.append(classification,filter);panel.append(filters);
  panel.append(node('p','Classifications reflect loaded results. Load more to see additional labels; no verdict does not mean safe.','muted'));
  panel.append(node('div','','urlscan-summary'),node('div','','urlscan-results'));
  panel.append(button('Load more results',()=>loadUrlscan(s,false),'action urlscan-more'));
  renderUrlscanItems(s);
  if(!u.items.length&&s.network_mode!=='tor')loadUrlscan(s,false);
  else if(s.network_mode==='tor'&&!u.items.length)panel.append(node('p','Tor scans skip automatic urlscan lookup. Search manually to query urlscan.io.','message'));
}
async function loadUrlscan(s,refresh){
  const u=state.urlscan;if(u.scanId!==s.id)return;
  const summary=$('.urlscan-summary');summary.textContent='Loading urlscan records…';
  try{
    const params=new URLSearchParams({mode:u.mode});
    if(u.cursor)params.set('cursor',u.cursor);
    if(refresh)params.set('refresh','1');
    const result=await json('/api/scans/'+s.id+'/urlscan?'+params);
    const items=result.result?.results||[];
    u.items.push(...items);
    u.total=result.result?.total??null;
    u.apiEnabled=result.api_enabled;
    const last=items.at(-1);
    u.cursor=last?.sort?(Array.isArray(last.sort)?last.sort.join(','):String(last.sort)):'';
    u.hasMore=!!u.cursor&&items.length>0&&(result.result?.has_more===true||u.total===null||u.items.length<u.total);
    u.fetchedAt=result.fetched_at;
    renderUrlscanItems(s);
  }catch(e){summary.textContent=e.message}
}
function renderUrlscanItems(s){
  const u=state.urlscan;if(!u||u.scanId!==s.id)return;
  const results=clear($('.urlscan-results')),summary=$('.urlscan-summary'),select=$('.urlscan-classification-filter');
  if(!results||!summary||!select)return;
  const rows=u.items.map(item=>({item,classification:urlscanClassification(item)}));
  const statusCounts=new Map(),categoryCounts=new Map(),labelCounts=new Map();
  for(const {classification} of rows){
    statusCounts.set(classification.status,(statusCounts.get(classification.status)||0)+1);
    for(const category of classification.categories)categoryCounts.set(category,(categoryCounts.get(category)||0)+1);
    for(const label of classification.labels)labelCounts.set(label,(labelCounts.get(label)||0)+1);
  }
  clear(select);
  const choices=[['all','All classifications ('+rows.length+')']];
  const statusNames={'malicious':'Malicious','legitimate':'Legitimate score','scored':'Positive score','not-flagged':'Not flagged','categorized':'Categorized','labeled':'System labeled','no-verdict':'No verdict returned'};
  for(const [status,label] of Object.entries(statusNames))if(statusCounts.has(status))choices.push(['status:'+status,label+' ('+statusCounts.get(status)+')']);
  for(const [category,count] of [...categoryCounts].sort(([a],[b])=>a.localeCompare(b)))choices.push(['category:'+category,'Category: '+category+' ('+count+')']);
  for(const [label,count] of [...labelCounts].sort(([a],[b])=>a.localeCompare(b)))choices.push(['label:'+label,'System label: '+label+' ('+count+')']);
  for(const [value,label] of choices){const option=node('option',label);option.value=value;select.append(option)}
  if(!choices.some(([value])=>value===u.classificationFilter))u.classificationFilter='all';
  select.value=u.classificationFilter;
  const query=($('.urlscan-filter')?.value||'').toLowerCase();
  const filtered=rows.filter(({item,classification})=>{
    const selected=u.classificationFilter;
    const matchesClassification=selected==='all'||selected==='status:'+classification.status||
      (selected.startsWith('category:')&&classification.categories.includes(selected.slice(9)))||
      (selected.startsWith('label:')&&classification.labels.includes(selected.slice(6)));
    return matchesClassification&&JSON.stringify(item).toLowerCase().includes(query);
  });
  summary.textContent=filtered.length+' shown · '+u.items.length+' loaded'+(u.total===null?'':' · '+u.total+' reported')+
    (u.fetchedAt?' · cached '+date(u.fetchedAt):'')+(u.apiEnabled?'':' · API key needed for complete result JSON');
  for(const {item,classification} of filtered){
    const row=node('div','','data-row urlscan-result');
    const heading=node('div','','urlscan-result-heading');
    const title=item.page?.title||item.page?.url||item.task?.url||'urlscan result';
    heading.append(node('strong',title));
    const badge=node('span',classification.title+(classification.score===undefined?'':' · score '+classification.score),'urlscan-classification '+classification.status);
    heading.append(badge);row.append(heading);
    if(classification.categories.length||classification.labels.length){
      const chips=node('div','','urlscan-classification-labels');
      for(const category of classification.categories)chips.append(node('span',category,'urlscan-label category'));
      for(const label of classification.labels)chips.append(node('span',label,'urlscan-label system'));
      row.append(chips);
    }
    row.append(node('p',(item.page?.domain||'—')+' · '+(item.page?.ip||'—')+' · '+date(item.task?.time),'muted'));
    const uuid=item._id||item.task?.uuid;
    if(uuid&&/^[0-9a-f-]{36}$/.test(uuid)){
      const actions=node('div','','inline-actions');
      actions.append(link('Open on urlscan ↗','https://urlscan.io/result/'+uuid+'/'));
  if(u.apiEnabled)actions.append(button('Load full result',async()=>{
        try{
          const full=await json('/api/scans/'+s.id+'/urlscan/'+uuid);
          u.fullResults[uuid]=full.result;
          if(full.result?.verdicts)item.verdicts=full.result.verdicts;
          if(Array.isArray(full.result?.labels))item.labels=full.result.labels;
          renderUrlscanItems(s);
        }catch(e){row.append(node('p',e.message,'message error'))}
      }));
      row.append(actions);
      if(u.fullResults[uuid]){
        const fullDetail=node('details');
        fullDetail.append(node('summary','Complete result JSON'));
        fullDetail.addEventListener('toggle',()=>{if(fullDetail.open&&!fullDetail.querySelector('pre'))fullDetail.append(node('pre',JSON.stringify(u.fullResults[uuid],null,2),'code'))});
        row.append(fullDetail);
      }
    }
    const details=node('details');
    add(details,node('summary','Show all returned values'),node('pre',JSON.stringify(item,null,2),'code'));
    row.append(details);results.append(row);
  }
  const more=$('.urlscan-more');if(more)more.disabled=!u.hasMore;
}
const uploadInput=$('#files');
const hostnameLabel=/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const topLabel=/^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
function validCsvTarget(value){
  if(!value||value.length>2048||/[\s\\]/.test(value))return false;
  let address;
  try{address=new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(value)?value:'https://'+value)}catch{return false}
  if(!['http:','https:'].includes(address.protocol)||address.username||address.password||address.search||address.hash||address.port==='0')return false;
  const host=address.hostname.toLowerCase();
  if(host.startsWith('['))return host.endsWith(']');
  const labels=host.split('.');
  if(labels.length<2||host.length>253)return false;
  if(labels.every(label=>/^\d+$/.test(label)))return labels.length===4&&labels.every(label=>Number(label)<=255);
  return labels.slice(0,-1).every(label=>hostnameLabel.test(label))&&topLabel.test(labels.at(-1));
}
function validateCsvUpload(content,name){
  const lines=content.replace(/^\uFEFF/,'').split(/\r\n|\n|\r/);
  let first=true,count=0;
  for(let index=0;index<lines.length;index++){
    const raw=lines[index].trim();if(!raw)continue;
    let value;
    if(raw.startsWith('"')){
      if(!/^"(?:[^"]|"")*"$/.test(raw))throw new Error(`${name}, line ${index+1}: expected one domain or URL per row`);
      value=raw.slice(1,-1).replace(/""/g,'"').trim();
    }else{
      if(raw.includes(',')||raw.includes('"'))throw new Error(`${name}, line ${index+1}: expected one domain or URL per row`);
      value=raw;
    }
    if(first&&/^(?:domain|domains|url|urls)$/i.test(value)){first=false;continue}
    first=false;
    if(!validCsvTarget(value))throw new Error(`${name}, line ${index+1}: invalid domain or HTTP(S) URL: ${value.slice(0,80)}`);
    count++;
  }
  if(!count)throw new Error(`${name}: no domains or URLs found`);
}
uploadInput.addEventListener('change',()=>{
  const files=[...uploadInput.files];
  const invalid=files.find(file=>!/(?:\.txt|\.csv)$/i.test(file.name));
  if(invalid){uploadInput.value='';$('#file-count').textContent='';$('#submit-message').textContent=`${invalid.name}: only .txt and .csv files are accepted`;return}
  $('#submit-message').textContent='';
  $('#file-count').textContent=files.length?`${files.length} file${files.length===1?'':'s'} selected`:'';
});
async function loadUserAgentProfiles(){
  const grid=$('#agent-profiles');
  try{
    const data=await json('/api/user-agents');
    for(const profile of data.profiles){
      const label=node('label','','browser-profile-option');
      const input=node('input');input.type='checkbox';input.name='agent-profile';input.value=profile.id;
      input.checked=profile.id==='chromium';
      label.append(input,agentIdentity({user_agent_profile:profile.id,user_agent_label:profile.label}));grid.append(label);
    }
    const update=()=>{
      const selected=[...grid.querySelectorAll('input:checked')];
      $('#profile-count').textContent=selected.length===1?selected[0].parentElement.querySelector('.agent-label').textContent:`${selected.length} selected`;
    };
    grid.addEventListener('change',update);update();
    $('#profile-default').addEventListener('click',()=>{for(const input of grid.querySelectorAll('input'))input.checked=input.value==='chromium';update()});
    $('#profile-all').addEventListener('click',()=>{for(const input of grid.querySelectorAll('input'))input.checked=true;update()});
  }catch(error){$('#profile-count').textContent='Unavailable';$('#submit-message').textContent='Could not load browser profiles: '+error.message}
}
if(!reportMode)loadUserAgentProfiles();
const bulkModeInput=$('#bulk-directory');
const syncBulkMode=()=>{$('#bulk-mode-state').textContent=bulkModeInput.checked?'On':'Off'};
bulkModeInput.addEventListener('change',syncBulkMode);syncBulkMode();
async function refreshTorStatus(){
  try{
    const status=await json('/api/tor-status');
    $('#tor-status').textContent=status.ready?'Tor ready':status.timed_out?'Tor bootstrap timed out':status.running?`Tor bootstrapping · ${status.bootstrap_percent}%`:'Tor unavailable';
    $('#tor-status').classList.toggle('ready',status.ready);
  }catch{$('#tor-status').textContent='Tor status unavailable'}
}
if(!reportMode){refreshTorStatus();setInterval(refreshTorStatus,10000)}
async function submitScans(randomTranco=false){
  const scanButton=$('#scan-button'),randomButton=$('#random-tranco-button');
  scanButton.disabled=true;randomButton.disabled=true;
  const message=$('#submit-message');
  try{
    const userAgentProfiles=[...document.querySelectorAll('#agent-profiles input:checked')].map(input=>input.value);
    if(!userAgentProfiles.length)throw new Error('Select at least one browser profile');
    const selection=randomTranco?await json('/api/tranco/random'):null;
    const files=randomTranco?[]:[...uploadInput.files],uploads=[];
    if(files.length>20)throw new Error('Choose at most 20 .txt or .csv files');
    let totalBytes=0;
    for(const file of files){
      if(!/(?:\.txt|\.csv)$/i.test(file.name))throw new Error(`${file.name}: only .txt and .csv files are accepted`);
      totalBytes+=file.size;
      if(file.size>900000||totalBytes>900000)throw new Error('Uploaded text files must total less than 900 kB');
      const content=await file.text();
      if(/[\u0000\uFFFD]/.test(content))throw new Error(`${file.name}: file must contain valid UTF-8 text`);
      if(/\.csv$/i.test(file.name))validateCsvUpload(content,file.name);
      uploads.push({name:file.name,content});
    }
    const payload=JSON.stringify({targets:selection?.domain||$('#targets').value,uploads,user_agent_profiles:userAgentProfiles,
                                  network_mode:$('#network-mode').value,
                                  referrer_url:randomTranco?null:$('#referrer-url').value.trim()||null,
                                  bulk_directory:randomTranco?false:$('#bulk-directory').checked});
    if(new TextEncoder().encode(payload).length>1000000)throw new Error('Combined scan input is too large');
    const result=await json('/api/scans',{method:'POST',headers:{'Content-Type':'application/json'},body:payload});
    const sites=[...new Set(result.queued.map(item=>hostOf(item.target)))];
    message.textContent=(selection?`Tranco #${selection.rank} · ${selection.domain}. `:'')+
      `${result.queued.length} scan${result.queued.length===1?'':'s'} queued.`+
      (result.queued.length>1?` ${sites.length} site${sites.length===1?'':'s'}: ${sites.slice(0,5).join(', ')}${sites.length>5?', …':''}. Track progress in Scan History.`:'')+
      (result.rejected.length?` Rejected: ${result.rejected.map(x=>x.input+' ('+x.error+')').join('; ')}`:'');
    if(!randomTranco){$('#targets').value='';$('#files').value='';$('#file-count').textContent=''}
    await refreshList();
    if(result.queued.length===1)location.assign(reportUrl(result.queued[0].id));
  }catch(e){message.textContent=e.message}
  finally{scanButton.disabled=false;randomButton.disabled=false}
}
$('#scan-button').addEventListener('click',()=>submitScans());
$('#random-tranco-button').addEventListener('click',()=>submitScans(true));
$('#load-more').addEventListener('click',loadMoreScans);
$('#delete-selected').addEventListener('click',deleteSelectedScans);
$('#clear-selection').addEventListener('click',()=>{state.selectedScanIds.clear();updateSelectionBar()});
const searchToggle=$('#search-toggle'),searchPanel=$('#search-panel'),searchInput=$('#search');
const settingsToggle=$('#settings-toggle'),settingsPanel=$('#settings-panel'),settingsStatus=$('#settings-status');
const settingsKeys=[['NVD_API_KEY','NVD API key'],['URLSCAN_API_KEY','urlscan API key'],['GOOGLE_SAFE_BROWSING_API_KEY','Google Safe Browsing API key']];
const settingsRows=new Map();
for(const [name,label] of settingsKeys){
  const row=node('div','','settings-key-row'),heading=node('div','','settings-key-heading');
  const caption=node('label',label);caption.htmlFor='key-'+name;
  const stateLabel=node('span','Checking…','settings-key-state');heading.append(caption,stateLabel);
  const inputRow=node('div','','settings-key-input-row'),input=node('input');
  input.id='key-'+name;input.type='password';input.name=name;input.autocomplete='new-password';input.placeholder='Enter a new key';input.maxLength=4096;
  const clear=node('button','Remove key','settings-key-clear');clear.type='button';clear.hidden=true;
  clear.addEventListener('click',async()=>{
    clear.disabled=true;settingsStatus.textContent='Removing saved key…';settingsStatus.classList.remove('error');
    try{const result=await saveSettings({[name]:null});input.value='';showSettings(result);settingsStatus.textContent=`${label} removed.`}
    catch(error){settingsStatus.textContent=error.message;settingsStatus.classList.add('error')}
    finally{clear.disabled=false}
  });
  inputRow.append(input,clear);row.append(heading,inputRow);$('#settings-key-fields').append(row);
  settingsRows.set(name,{input,stateLabel,clear});
}
function showSettings(result){
  for(const [name] of settingsKeys){
    const status=result.keys?.[name]||{},row=settingsRows.get(name);
    row.stateLabel.textContent=status.source==='saved'?'Saved in Wendy':'Not configured';
    row.stateLabel.classList.toggle('configured',Boolean(status.configured));
    row.clear.hidden=status.source!=='saved';
  }
}
async function saveSettings(keys){return json('/api/settings',{method:'POST',headers:{'Content-Type':'application/json','X-Wendy-Settings':'1'},body:JSON.stringify({keys})})}
async function loadSettings(){try{showSettings(await json('/api/settings'))}catch(error){settingsStatus.textContent=error.message;settingsStatus.classList.add('error')}}
async function loadAccount(){
  const notice=$('#account-notice');
    try{const account=await json('/api/auth/me');notice.textContent=account.default_password?'Change the default password to protect reports.':`Signed in as ${account.username}. Sign in after a restart to unlock reports.`;notice.classList.toggle('warning',account.default_password)}
  catch(error){notice.textContent=error.message}
}
$('#password-form').addEventListener('submit',async event=>{
  event.preventDefault();const status=$('#password-status'),button=event.currentTarget.querySelector('button');
  const current=$('#current-password'),replacement=$('#new-password');button.disabled=true;status.textContent='Changing password…';
    try{await json('/api/auth/password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({current:current.value,password:replacement.value})});current.value='';replacement.value='';status.textContent='Password changed; other sessions signed out.';loadAccount()}
  catch(error){status.textContent=error.message}
  finally{button.disabled=false}
});
$('#logout-button').addEventListener('click',async()=>{try{await json('/api/auth/logout',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})}finally{location.replace('/login')}});
$('#settings-form').addEventListener('submit',async event=>{
  event.preventDefault();const updates={};
  for(const [name] of settingsKeys){const value=settingsRows.get(name).input.value.trim();if(value)updates[name]=value}
  if(!Object.keys(updates).length){settingsStatus.textContent='Enter a key to save.';return}
  const save=$('#settings-save');save.disabled=true;settingsStatus.textContent='Saving…';settingsStatus.classList.remove('error');
  try{const result=await saveSettings(updates);for(const [name] of settingsKeys)settingsRows.get(name).input.value='';showSettings(result);settingsStatus.textContent='Keys saved.';if(state.selected&&state.report)selectScan(state.selected,false)}
  catch(error){settingsStatus.textContent=error.message;settingsStatus.classList.add('error')}
  finally{save.disabled=false}
});
function setSettingsOpen(open){
  settingsPanel.hidden=!open;settingsToggle.setAttribute('aria-expanded',String(open));
  if(open){setSearchOpen(false);settingsStatus.textContent='';loadSettings();loadAccount();settingsRows.get('NVD_API_KEY').input.focus()}
}
settingsToggle.addEventListener('click',()=>setSettingsOpen(settingsPanel.hidden));
const themeToggle=$('#theme-toggle');
function updateThemeButton(){const dark=document.documentElement.dataset.theme==='dark';themeToggle.innerHTML=`<span aria-hidden="true">${dark?'☀':'☾'}</span> ${dark?'Light mode':'Dark mode'}`;themeToggle.setAttribute('aria-label',dark?'Enable light mode':'Enable dark mode');themeToggle.setAttribute('aria-pressed',String(dark))}
themeToggle.addEventListener('click',()=>{const dark=document.documentElement.dataset.theme!=='dark';document.documentElement.dataset.theme=dark?'dark':'light';try{localStorage.setItem('wendy-theme',dark?'dark':'light')}catch{}updateThemeButton()});
window.addEventListener('storage',event=>{if(event.key==='wendy-theme'){const choice=event.newValue||'dark';document.documentElement.dataset.theme=choice==='light'?'light':'dark';updateThemeButton()}});
updateThemeButton();
function setSearchOpen(open){
  searchPanel.hidden=!open;
  searchToggle.setAttribute('aria-expanded',String(open));
  searchToggle.setAttribute('aria-label',open?'Close search':'Open search');
  if(open){settingsPanel.hidden=true;settingsToggle.setAttribute('aria-expanded','false');searchInput.focus();if(reportMode)$('#search-status').textContent='Press Enter to search scans.'}
}
async function viewSearchResults(){
  clearTimeout(state.searchTimer);
  if(reportMode){location.assign('/'+(searchInput.value.trim()?'?q='+encodeURIComponent(searchInput.value.trim()):''));return}
  await refreshList();
  setSearchOpen(false);
  document.querySelector('.workspace').scrollIntoView({behavior:'smooth',block:'start'});
}
searchToggle.addEventListener('click',()=>setSearchOpen(searchPanel.hidden));
$('#view-search-results').addEventListener('click',viewSearchResults);
searchInput.addEventListener('input',()=>{
  clearTimeout(state.searchTimer);
  searchToggle.classList.toggle('has-query',Boolean(searchInput.value.trim()));
  if(reportMode){$('#search-status').textContent='Press Enter to search scans.';return}
  state.selectedScanIds.clear();updateSelectionBar();
  $('#search-status').textContent='Searching…';
  state.searchTimer=setTimeout(refreshList,200);
});
searchInput.addEventListener('keydown',event=>{if(event.key==='Enter'){event.preventDefault();viewSearchResults()}});
for(const pivot of document.querySelectorAll('[data-pivot]'))pivot.addEventListener('click',()=>{
  const current=searchInput.value.trim(),value=/^(domain|agent|dns|rdap|whois|ip|asn|geo|cert|favicon|fingerprint|serving|cdn|csp|technology|hosting|cookie|sha1|sha256|file|yara|header|component|dast|owasp|cve|epss|safebrowsing|tranco|shodan|ja3s|ja4s|qr|url|content|urlscan|traffic|zeek|suricata):/i.test(current)?current.slice(current.indexOf(':')+1).trim():current;
  searchInput.value=pivot.dataset.pivot+':'+value;searchInput.focus();searchInput.setSelectionRange(searchInput.value.length,searchInput.value.length);
  searchToggle.classList.add('has-query');
  clearTimeout(state.searchTimer);
  if(!reportMode){state.selectedScanIds.clear();updateSelectionBar();refreshList()}
});
document.addEventListener('click',event=>{if(!searchPanel.hidden&&!searchPanel.contains(event.target)&&!searchToggle.contains(event.target))setSearchOpen(false);if(!settingsPanel.hidden&&!settingsPanel.contains(event.target)&&!settingsToggle.contains(event.target))setSettingsOpen(false)});
document.addEventListener('keydown',event=>{
  if(event.key==='Escape'&&!settingsPanel.hidden){setSettingsOpen(false);settingsToggle.focus();return}
  if(event.key==='Escape'&&!searchPanel.hidden){setSearchOpen(false);searchToggle.focus();return}
  if(event.key==='/'&&!event.ctrlKey&&!event.metaKey&&!['INPUT','TEXTAREA'].includes(document.activeElement?.tagName)){event.preventDefault();setSearchOpen(true)}
});
if(reportMode){
  if(/^[0-9a-f-]{36}$/.test(reportParam)){
    selectScan(reportParam,false);
    setInterval(()=>{if(state.reportRetry||(state.report&&(state.report.status==='queued'||state.report.status==='running'||pendingEnrichment(state.tab,state.report)||safeBrowsingStatus(state.report)!==state.safeBrowsingStatus)))selectScan(state.selected,false)},4000);
  }else $('#report').textContent='Preparing report…';
}else{
  searchInput.value=new URLSearchParams(location.search).get('q')||'';
  searchToggle.classList.toggle('has-query',Boolean(searchInput.value.trim()));
  const hash=location.hash.match(/^#scan=([0-9a-f-]{36})$/);
  if(hash)location.replace(reportUrl(hash[1]));
  else{
    refreshList();
    setInterval(()=>{if(state.scans.length<=100)refreshList()},4000);
    window.addEventListener('hashchange',()=>{const match=location.hash.match(/^#scan=([0-9a-f-]{36})$/);if(match)location.replace(reportUrl(match[1]))});
  }
}
