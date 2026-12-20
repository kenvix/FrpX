'use strict';
const $=s=>document.querySelector(s),esc=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const icons={
 auto:'M3 4H21V17H3ZM8 21H16M12 17V21',light:'M12 2V4M12 20V22M2 12H4M20 12H22M5 5L6.5 6.5M17.5 17.5L19 19M5 19L6.5 17.5M17.5 6.5L19 5M17 12A5 5 0 1 1 7 12A5 5 0 1 1 17 12',dark:'M21 14A9 9 0 0 1 10 3A9 9 0 1 0 21 14Z',
 refresh:'M20 10A8 8 0 1 0 19 16M20 4V10H14',proxy:'M3 7H21L17 3M21 17H3L7 21',conn:'M2 12H7L10 4L14 20L17 12H22',traffic:'M5 20V11M12 20V4M19 20V8',clock:'M21 12A9 9 0 1 1 3 12A9 9 0 1 1 21 12M12 7V12L16 14'
};
const icon=k=>`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${icons[k]}"/></svg>`;
const tabs={overview:'运行概览',clients:'客户端',proxies:'代理服务',ports:'监听端口',audit:'审计日志'};
const palette=['var(--accent)','var(--blue)','var(--violet)','var(--amber)','var(--red)','#699db4','#879e55','#bb76af'];
const bytes=n=>{n=Math.max(0,Number(n)||0);let i=0;while(n>=1024&&i<5){n/=1024;i++}return Number(n.toFixed(n<10?2:1))+' '+['B','KiB','MiB','GiB','TiB','PiB'][i]};
const time=t=>t?new Date(t*1000).toLocaleString('zh-CN',{hour12:false}):'—';
const duration=n=>n>=86400?Math.floor(n/86400)+' 天 '+Math.floor(n%86400/3600)+' 小时':n>=3600?Math.floor(n/3600)+' 小时 '+Math.floor(n%3600/60)+' 分':Math.floor(n/60)+' 分 '+n%60+' 秒';
const media=matchMedia('(prefers-color-scheme: dark)');
let theme=localStorage.frpxTheme||'auto';
function applyTheme(){
 document.documentElement.toggleAttribute('data-dark',theme==='dark'||(theme==='auto'&&media.matches));
 $('#themes').innerHTML=['auto','light','dark'].map((k,i)=>`<button data-theme="${k}" title="${['跟随系统','浅色','深色'][i]}" aria-pressed="${k===theme}">${icon(k)}</button>`).join('')
}
$('#themes').onclick=e=>{const b=e.target.closest('button');if(b){theme=localStorage.frpxTheme=b.dataset.theme;applyTheme()}};
media.onchange=applyTheme;applyTheme();
$('#refresh').innerHTML=icon('refresh');
$('nav').innerHTML=Object.entries(tabs).map(([k,v])=>`<a href="#${k}">${v}</a>`).join('');
let tab,rows=[],filtered=[],columns=[],page=1,size=Number(localStorage.frpxSize)||20,sortKey='',dir=1,paused=false,busy=false,updated='',generation=0,clients=[],proxies=[],stats={},audit=[],ports=[],samples=[],current=null;
const dialog=$('dialog');
async function api(path,data){
 const r=await fetch(path,{cache:'no-store',...(data?{method:'POST',headers:{'Content-Type':'application/json','X-Frpx-Csrf':'1'},body:JSON.stringify(data)}:{})});
 if(r.status===401){location.replace('/'+location.hash);throw Error('登录已过期')}
 const j=await r.json();if(!r.ok)throw Error(j.error?.message||j.msg||j.message||'请求失败 ('+r.status+')');
 return j.data??j
}
async function list(kind,native=false){
 const prefix='/api/v2/'+kind+'?'+(kind==='clients'&&!native?'geo=1&':'')+(native?'all=1&page_size=200':'pageSize=200')+'&page=';
 let out=[];
 for(let p=1;p<=50;p++){
  const result=await api(prefix+p),part=result.items??result;
  if(!Array.isArray(part))throw Error('列表格式无效');
  out=out.concat(part);
  if(part.length<200||out.length>=result.total)return out
 }
 throw Error('记录超过 10,000 条，请使用分页 API 查询')
}
function sample(m){
 const t=Date.now(),last=samples.at(-1);
 if(last&&m.uptime_secs<last.uptime)samples=[];
 const dt=last?(t-last.t)/1000:0;
 if(dt&&dt<1&&samples.length)return;
 samples.push({t,uptime:m.uptime_secs,up:m.bytes_up,down:m.bytes_down,
  rx:dt?Math.max(0,(m.bytes_up-last.up)/dt):0,tx:dt?Math.max(0,(m.bytes_down-last.down)/dt):0,
  clients:m.clients_active,proxies:m.proxies_active,conns:m.conns_active,total:m.bytes_up+m.bytes_down});
 samples=samples.filter(x=>x.t>=t-600000).slice(-120)
}
function line(data,k,w,h,max){
 return data.map((v,i)=>[i?'L':'M',Math.round(i*w/Math.max(1,data.length-1)),Math.round(h-h*v[k]/max)].join(' ')).join(' ')
}
function cards(){
 const m=stats.metrics;
 $('#stats').innerHTML=[
 ['在线客户端',stats.counts.clients_online,'auto','clients','累计接入 '+m.clients_total+' 次'],
 ['在线代理',stats.counts.proxies,'proxy','proxies','已分配端口 '+stats.counts.reserved_ports],
 ['活跃连接',m.conns_active,'conn','conns','累计连接 '+m.conns_total+' 次'],
 ['累计流量',bytes(m.bytes_up+m.bytes_down),'traffic','total','运行 '+duration(m.uptime_secs)]
 ].map(([label,value,sym,key,detail],i)=>`<div class="metric" style="--tone:${palette[i]}"><label><i>${icon(sym)}</i>${label}</label><b>${value}</b><small>${detail}</small>${samples.length>1?`<svg class="mini" viewBox="0 0 100 44" preserveAspectRatio="none"><path fill="none" stroke="var(--tone)" stroke-width="2" d="${line(samples,key,100,40,Math.max(1,...samples.map(x=>x[key]))*1.1)}"/></svg>`:''}</div>`).join('')
}
function charts(){
 const graph=$('#graphs');if(tab==='clients')return geography(graph);if(tab!=='overview'){graph.innerHTML='';return}
 const latest=samples.at(-1),max=Math.max(1024,...samples.map(x=>Math.max(x.rx,x.tx)*1.12));
 const w=Math.max(260,Math.round($('main').getBoundingClientRect().width*(innerWidth>980?.62:1))-122),h=142;
 const data=samples.length>1?samples:[latest,latest];
 const lines=['rx','tx'].map((k,i)=>{
  const d=line(data,k,w,h,max);
  return `<defs><linearGradient id="a${i}" x2="0" y2="1"><stop stop-color="${palette[i]}" stop-opacity=".22"/><stop offset="1" stop-color="${palette[i]}" stop-opacity="0"/></linearGradient></defs><path d="${d} L${w} ${h} H0 Z" fill="url(#a${i})"/><path fill="none" d="${d}" stroke="${palette[i]}" stroke-width="2.2" stroke-linejoin="round"/>`
 }).join('');
 const axis=[0,1,2,3,4].map(i=>`<path d="M0 ${h*i/4}h${w}" stroke="var(--line)" stroke-dasharray="4 4"/><text x="-9" y="${h*i/4+4}" text-anchor="end">${bytes(max*(1-i/4))}/s</text>`).join('');
 const times=samples.length<2?'<text y="169">等待下一次采样</text>':samples.map((v,i)=>i%Math.ceil(samples.length/(w<360?3:5))?'':`<text x="${i*w/(samples.length-1)}" y="169" text-anchor="middle">${new Date(v.t).toTimeString().slice(0,8)}</text>`).join('');
 const groups=new Map();let total=0;
 for(const p of proxies)if(p.online){groups.set(p.type,(groups.get(p.type)||0)+1);total++}
 let pos=0;const segments=[],labels=[];
 [...groups].sort((a,b)=>b[1]-a[1]).forEach(([name,count],i)=>{
 const c=palette[i%palette.length],start=pos;pos+=100*count/total;
 segments.push(c+' '+start+'% '+pos+'%');
 labels.push(`<div class="row"><span><i class="dot" style="--tone:${c}"></i>${esc(name)}</span><b>${count}</b></div>`)
 });
 graph.innerHTML=`<article class="panel chart"><div class="row"><h2>实时流量</h2><div class="legend"><span><i class="dot" style="--tone:var(--accent)"></i>上行 ${bytes(latest.rx)}/s</span><span><i class="dot" style="--tone:var(--blue)"></i>下行 ${bytes(latest.tx)}/s</span></div></div><svg class="plot" viewBox="-73 -12 ${w+100} 190" role="img" aria-label="近十分钟采样流量">${axis}${lines}${times}</svg></article>
 <article class="panel chart"><div class="row"><h2>代理类型分布</h2><span class="hint">在线代理</span></div><div class="ringbox"><div class="ring" style="background:conic-gradient(${segments.join(',')||'var(--line) 0% 100%'})"><div><b>${total}</b><small>个代理</small></div></div><div class="types">${labels.join('')||'<small>暂无在线代理</small>'}</div></div></article>`
}
let zoom=1,panX=0,panY=0;
const landPath=land.map(r=>'M'+r.map(([x,y])=>[(x+180)*2,180-y*2].join(',')).join('L')+'Z').join('');
function geography(graph){
 const markers=clients.filter(c=>c.online&&c.coordinates?.length===2);
 const countries=new Map();
 for(const c of clients.filter(c=>c.online)){const name=c.region||'未知地区';countries.set(name,(countries.get(name)||0)+1)}
 const maxCount=Math.max(1,...countries.values());
 graph.innerHTML=`<article class="chart panel"><div class="row"><h2>客户端分布</h2><div class="tools"><button aria-label="缩小地图" data-zoom="0.8">−</button><button aria-label="重置地图" data-zoom="0">重置</button><button aria-label="放大地图" data-zoom="1.25">+</button></div></div><svg id="map" viewBox="0 0 720 360" role="img" aria-label="在线客户端所在地区"><g><path d="${landPath}" fill="var(--line)" stroke="var(--panel)" stroke-width=".5"/>${markers.map(c=>`<circle cx="${(180+c.coordinates[0])*2}" cy="${180-c.coordinates[1]*2}" r="5" fill="var(--accent)" stroke="var(--panel)" stroke-width="1.3"><title>${esc(c.hostname||c.user)} · ${esc(c.region)}</title></circle>`).join('')}</g></svg><small>已定位 ${markers.length} 个在线客户端</small></article><article class="chart panel"><h2>地区排行</h2><div class="regions">${[...countries].sort((a,b)=>b[1]-a[1]).map(([region,count])=>`<div class="row"><span>${esc(region)}</span><b>${count}</b></div><progress value="${count}" max="${maxCount}"></progress>`).join('')||'暂无在线客户端'}</div></article>`;
 const map=$('#map'),group=map.querySelector('g');
 function draw(){
 panX=Math.min(0,Math.max(panX,720*(1-zoom)));panY=Math.min(0,Math.max(panY,360*(1-zoom)));
 group.setAttribute('transform',`translate(${panX},${panY}) scale(${zoom})`);
 map.querySelectorAll('circle').forEach(c=>c.setAttribute('r',5/Math.sqrt(zoom)))
 }
 function scale(f,x=360,y=180){
 const z=f?Math.min(16,Math.max(1,zoom*f)):1;
 panX=x-(x-panX)*z/zoom;panY=y-(y-panY)*z/zoom;zoom=z;draw()
 }
 function pos(e){return new DOMPoint(e.clientX,e.clientY).matrixTransform(map.getScreenCTM().inverse())}
 map.onwheel=e=>{e.preventDefault();const p=pos(e);scale(e.deltaY<0?1.25:.8,p.x,p.y)};
 let start;
 map.onpointerdown=e=>{start=pos(e);map.setPointerCapture(e.pointerId)};
 map.onpointermove=e=>{if(!map.hasPointerCapture(e.pointerId))return;const p=pos(e);panX+=p.x-start.x;panY+=p.y-start.y;start=p;draw()};
 graph.querySelectorAll('[data-zoom]').forEach(b=>b.onclick=()=>scale(Number(b.dataset.zoom)));
 draw()
}
const schema={
 clients:[['user','用户'],['hostname','主机名'],['clientIP','客户端 IP'],['region','地区'],['version','版本'],['wireProtocol','协议'],['count','代理数'],['lastConnectedAt','最近连接',time],['state','状态']],
 proxies:[['name','代理名称'],['user','用户'],['type','类型'],['target','域名 / 端口'],['curConns','连接数'],['todayTrafficIn','今日入站',bytes],['todayTrafficOut','今日出站',bytes],['state','状态']],
 audit:[['ts','时间',time],['kind','事件'],['user','用户'],['ip','来源 IP'],['target','对象'],['state','结果']],
 ports:[['port','监听端口'],['protocol','协议'],['users','用户'],['count','后端数'],['load','连接数']]
};
function setRows(){
 const kind=tab==='overview'?'proxies':tab;
 rows=({clients,proxies,audit,ports})[kind];
 columns=schema[kind];
 $('.toolbar h2').textContent=tab==='overview'?'代理流量排行':tabs[tab]+'明细';
 const f=$('#filter'),old=f.value;
 const values=[...new Set(rows.map(x=>x.type||x.protocol||x.state).filter(Boolean))];
 f.innerHTML='<option value="">全部'+(['proxies','ports'].includes(kind)?'类型':'状态')+'</option>'+values.map(x=>`<option>${esc(x)}</option>`).join('');
 if(values.includes(old))f.value=old;
 render()
}
function render(){
 const needle=$('#search').value.trim().toLowerCase(),filter=$('#filter').value;
 filtered=rows.filter(r=>(!filter||(r.type||r.protocol||r.state)===filter)&&(!needle||columns.some(([k])=>String(r[k]??'').toLowerCase().includes(needle))));
 if(sortKey)filtered.sort((a,b)=>dir*(typeof a[sortKey]==='number'?a[sortKey]-b[sortKey]:String(a[sortKey]??'').localeCompare(String(b[sortKey]??''),'zh-CN',{numeric:true})));
 const pages=Math.max(1,Math.ceil(filtered.length/size));page=Math.max(1,Math.min(pages,page));
 $('thead').innerHTML='<tr>'+columns.map(([key,title])=>`<th aria-sort="${sortKey!==key?'none':dir===1?'ascending':'descending'}"><button data-key="${key}">${title} <span>${sortKey===key?(dir===1?'↑':'↓'):'↕'}</span></button></th>`).join('')+'<th>操作</th></tr>';
 const start=(page-1)*size;
 const empty=tab==='audit'&&!stats.audit?.enabled?'未启用审计日志':needle||filter?'没有匹配的记录':'暂无记录';
 $('tbody').innerHTML=filtered.slice(start,start+size).map((r,i)=>'<tr>'+columns.map(([k,,fmt])=>{
 const v=esc(fmt?fmt(r[k]):r[k]??'')||'—';
 return k==='state'?`<td><span class="badge ${r.online?'':'off'}">${v}</span></td>`:`<td title="${v}">${v}</td>`
 }).join('')+`<td><button data-index="${start+i}">${r.runID&&r.online&&(!r.type||r.managed)?'管理':'详情'}</button></td></tr>`).join('')||`<tr><td colspan="${columns.length+1}" class="empty">${empty}</td></tr>`;
 $('#count').textContent='共 '+filtered.length+' 条';$('#pages').textContent=pages;$('#page').max=pages;$('#page').value=page;$('#prev').disabled=page<=1;$('#next').disabled=page>=pages;$('#export').disabled=!filtered.length
}
function stamp(){
 $('#stamp').textContent=(updated?'更新于 '+updated+' · ':'')+(paused?'已暂停刷新':'每 10 秒刷新');
 $('#stamp').classList.toggle('paused',paused);$('#auto').textContent=paused?'继续刷新':'暂停刷新'
}
async function refresh(){
 if(busy||dialog.open)return;
 busy=true;const g=generation;
 $('#refresh').disabled=true;
 try{
 const [s,cc,active,pp,aa,port]=await Promise.all([api('/api/v2/status'),list('clients'),list('clients',true),list('proxies'),tab==='audit'?list('audit',true):[],tab==='ports'?list('ports',true):[]]);
 if(g!==generation||dialog.open)return;
 stats=s;
 const map=new Map(active.map(c=>[c.run_id,c])),proxyOwner=new Map();
 clients=cc.map(c=>{
 const a=map.get(c.runID);
 if(a&&c.online)for(const name of a.proxy_names)proxyOwner.set(name,a);
 return {...c,state:c.online?'在线':'离线',count:a?.proxies||0,managed:a?.managed,proxyNames:a?.proxy_names,backlog:a?.backlog,idle:a?.idle_work_conns}
 });
 proxies=pp.map(p=>{
 const t=p.spec.type,details=p.spec[t]||{},a=proxyOwner.get(p.name),online=p.status.phase==='online';
 return {name:p.name,user:p.user,type:t.toUpperCase(),target:details.customDomains?.join(', ')||details.remotePort||details.subdomain||'—',...p.status,traffic:p.status.todayTrafficIn+p.status.todayTrafficOut,online,state:online?'在线':'离线',runID:a?.run_id,managed:a?.managed}
 });
 audit=aa.map(a=>({...a,online:a.ok,state:a.ok?'成功':'失败'}));
 ports=port.map(p=>({...p,users:p.backends.map(b=>b.user).join(', '),count:p.backends.length,load:p.backends.reduce((n,b)=>n+b.load,0)}));
 updated=new Date().toLocaleTimeString('zh-CN',{hour12:false});
 $('#error').hidden=true;stamp();sample(s.metrics);cards();charts();setRows()
 }catch(e){$('#error').hidden=false;$('#error').textContent='刷新失败 · '+e.message}
 finally{busy=false;$('#refresh').disabled=false;if(g!==generation)refresh()}
}
function navigate(){
 generation++;tab=Object.hasOwn(tabs,location.hash.slice(1))?location.hash.slice(1):'overview';
 if(dialog.open)dialog.close();
 $('h1').textContent=tabs[tab];document.title=tabs[tab]+' · FrpX';
 document.querySelectorAll('nav a').forEach(a=>a.classList.toggle('active',a.hash==='#'+tab));
 $('#search').value='';$('#filter').value='';page=1;sortKey=tab==='overview'?'traffic':'';dir=tab==='overview'?-1:1;
 chartsIfReady();setRows();refresh()
}
function chartsIfReady(){if(samples.length)charts()}
function show(title,body){
 $('#title').textContent=title;$('#details').innerHTML=body;$('#result').textContent='';
 if(!dialog.open)dialog.showModal()
}
function manage(r){
 current=r;
 let details=columns.map(([k,label,fmt])=>[label,fmt?fmt(r[k]):r[k]]);
 if(r.runID)details.push(['运行 ID',r.runID]);
 if(r.proxyNames)details.push(['工作连接',r.idle],['等待连接',r.backlog],['代理列表',r.proxyNames.join('、')]);
 if(r.backends)details.push(['运行 ID',r.backends.map(b=>b.run_id).join('、')]);
 if(r.kind)details.push(['客户端',r.client],['事件说明',r.detail||r.message||r.msg]);
 if(r.type)details.push(['启动时间',time(r.lastStartAt)]);
 let actions='';
 if(r.runID&&r.online){
 if(!r.type)actions='<button data-action="kick" class="danger">断开客户端</button>';
 if(r.managed)actions+=r.type?'<button data-action="remove" class="danger">删除代理</button>':'<button data-action="add" class="primary">新增代理</button>'
 }
 show(r.type?'代理详情':tab==='clients'?'客户端详情':tabs[tab]+'详情','<dl>'+details.map(([l,v])=>`<dt>${l}</dt><dd>${esc(v)||'—'}</dd>`).join('')+'</dl><div class="tools">'+actions+'</div>')
}
$('#details').onclick=async e=>{
 const a=e.target.closest('button')?.dataset.action;if(!a)return;
 const r=current;
 if(a==='back')return manage(r);
 if(a==='add')return show('新增代理',`<form id="add"><label>代理名称<input name="name" required maxlength="128"></label><label>协议<select name="type"><option value="tcp">TCP</option><option value="udp">UDP</option></select></label><label>客户端本地地址<input name="local_addr" required placeholder="127.0.0.1:8080"></label><label>服务器端口<input name="remote_port" type="number" required min="1" max="65535"></label><div class="tools"><button type="button" data-action="back">返回</button><button class="primary">创建代理</button></div></form>`);
 if(a==='kick'||a==='remove')return show(a==='kick'?'断开客户端':'删除代理',`<p>确认${a==='kick'?'断开 '+esc(r.hostname||r.user||r.runID)+' 的连接？该客户端的代理将停止转发，客户端可能自动重连。':'删除代理 '+esc(r.name)+'？'}</p><div class="tools"><button data-action="back">取消</button><button class="danger" data-action="confirm-${a}">确认操作</button></div>`);
 if(a==='confirm-kick')await mutate('clients/kick',{run_id:r.runID,reason:'管理员断开连接'});
 if(a==='confirm-remove')await mutate('proxies/remove',{run_id:r.runID,name:r.name})
};
dialog.onsubmit=e=>{e.preventDefault();const proxy=Object.fromEntries(new FormData(e.target));proxy.remote_port=Number(proxy.remote_port);mutate('proxies/add',{run_id:current.runID,proxy})};
async function mutate(action,body){
 const buttons=dialog.querySelectorAll('button');buttons.forEach(b=>b.disabled=true);
 try{await api('/api/v2/'+action,body);dialog.close();refresh()}
 catch(e){$('#result').textContent=e.message}
 finally{buttons.forEach(b=>b.disabled=false)}
}
$('#close').onclick=()=>dialog.close();
dialog.onclick=e=>{const b=dialog.getBoundingClientRect();if(e.target===dialog&&(e.clientX<b.left||e.clientX>b.right||e.clientY<b.top||e.clientY>b.bottom))dialog.close()};
$('tbody').onclick=e=>{const b=e.target.closest('button');if(b)manage(filtered[Number(b.dataset.index)])};
$('thead').onclick=e=>{const k=e.target.closest('button')?.dataset.key;if(k){dir=k===sortKey?-dir:1;sortKey=k;page=1;render()}};
$('#search').oninput=$('#filter').onchange=()=>{page=1;render()};
$('#size').innerHTML=[10,20,50,100,200].map(n=>`<option value="${n}">每页 ${n} 条</option>`).join('');
$('#size').value=size;
$('#size').onchange=e=>{size=Number(e.target.value);localStorage.frpxSize=size;page=1;render()};
$('#page').onchange=e=>{page=Math.trunc(Number(e.target.value))||1;render()};
$('#page').onkeydown=e=>{if(e.key==='Enter')e.target.blur()};
$('#prev').onclick=()=>{page--;render()};$('#next').onclick=()=>{page++;render()};
$('#export').onclick=()=>{
 const quote=x=>{let v=String(x??'');if(/^[\s]*[=+@\x2d]/.test(v))v="'"+v;return '"'+v.replaceAll('"','""')+'"'};
 const csv=[columns.map(c=>c[1]),...filtered.map(r=>columns.map(([k,,fmt])=>fmt?fmt(r[k]):r[k]))].map(row=>row.map(quote).join(',')).join('\r\n');
 const a=document.createElement('a');a.href=URL.createObjectURL(new Blob(['\uFEFF',csv],{type:'text/csv;charset=utf-8'}));a.download='FrpX-'+tab+'.csv';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)
};
$('#signout').onclick=async()=>{try{await api('/api/session/logout',{});location.replace('/')}catch(e){$('#error').hidden=false;$('#error').textContent=e.message}};
$('#auto').onclick=()=>{paused=!paused;stamp();if(!paused)refresh()};$('#refresh').onclick=refresh;
window.onhashchange=navigate;window.onresize=chartsIfReady;
setInterval(()=>{if(!paused&&!document.hidden&&!$('#page').matches(':focus')&&!$('#map:active'))refresh()},10000);
api('/api/v2/version').then(v=>$('#version').textContent='FrpX '+v.server+' · frp '+v.frp_wire_version).catch(()=>{});
navigate();
