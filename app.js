'use strict';
(()=>{
const cfg=window.PORTFOLIO_CONFIG||{};
const $=s=>document.querySelector(s), $$=s=>[...document.querySelectorAll(s)];
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const xattr=esc;
const state={db:null,user:null,projects:[],teams:[],employees:[],absences:[],allocations:[],comments:[],attachments:[],view:'overview',modal:null,loading:false,channel:null,ganttCollapsed:new Set(),loadExpanded:new Set(),ganttCollapseAll:false,loadChartMode:'pie'};
const request=async promise=>{const {data,error}=await promise;if(error)throw error;return data};
const fmtDate=s=>s?new Intl.DateTimeFormat('de-CH',{day:'2-digit',month:'2-digit',year:'numeric'}).format(new Date(s+'T12:00:00')):'–';
const dateIso=d=>`${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`;
const isOverdue=(p,today=dateIso(new Date()))=>p.status!=='Abgeschlossen' && /^\d{4}-\d{2}-\d{2}$/.test(p.end_date||'') && p.end_date<today;
const monthIso=d=>`${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}`;
const monthStart=s=>new Date(Number(s.slice(0,4)),Number(s.slice(5,7))-1,1);
const addMonths=(d,n)=>new Date(d.getFullYear(),d.getMonth()+n,1);
const monthLabel=d=>new Intl.DateTimeFormat('de-CH',{month:'short',year:'2-digit'}).format(d);
const formatLoadPercent=value=>Number.isFinite(value)?`${value.toFixed(0)}%`:'>100%';
const getMonths=(from,count)=>Array.from({length:Number(count)},(_,i)=>addMonths(monthStart(from),i));
const overlap=(start,end,d)=>{if(!start||!end)return false;const a=new Date(start+'T12:00:00'),b=new Date(end+'T12:00:00'),x=new Date(d.getFullYear(),d.getMonth(),1,12),y=new Date(d.getFullYear(),d.getMonth()+1,0,12);return a<=y&&b>=x};
// Arbeitstage (Mo-Fr); Wochenenden werden nicht als Kapazitätstage gerechnet.
const workdays=(from,to)=>{if(!from||!to||from>to)return 0;let n=0;const a=new Date(from+'T12:00:00'),b=new Date(to+'T12:00:00');for(let d=new Date(a);d<=b;d.setDate(d.getDate()+1)){const w=d.getDay();if(w!==0&&w!==6)n++}return n};
// Durchschnittliche Tagesbelastung während des gesamten Einsatzzeitraums.
// Stunden/Personentage sind Gesamtaufwand über den Zeitraum; FTE ist der
// tägliche Anteil während der Einsatzdauer.
const allocationFte=a=>{
 const spanDays=workdays(a.start_date,a.end_date);
 if(a.hours_total!==null&&a.hours_total!==undefined)return spanDays?Number(a.hours_total)/(spanDays*8):0;
 return Number(a.fte)||0;
};
// Monatsdurchschnitt in FTE. Die Gesamtstunden werden proportional auf die
// Arbeitstage des Einsatzzeitraums verteilt und danach auf die Arbeitstage
// des betrachteten Monats normiert. Diese Funktion wird von Zeitachse,
// Balkenanzeige und Kreisdiagramm gemeinsam verwendet.
const monthlyAllocationFte=(a,d)=>{
 if(!a?.start_date||!a?.end_date||a.start_date>a.end_date)return 0;
 const monthA=dateIso(new Date(d.getFullYear(),d.getMonth(),1));
 const monthB=dateIso(new Date(d.getFullYear(),d.getMonth()+1,0));
 const overlapA=a.start_date>monthA?a.start_date:monthA;
 const overlapB=a.end_date<monthB?a.end_date:monthB;
 const overlapDays=workdays(overlapA,overlapB);
 const monthDays=workdays(monthA,monthB);
 const spanDays=workdays(a.start_date,a.end_date);
 if(!overlapDays||!monthDays||!spanDays)return 0;
 if(a.hours_total!==null&&a.hours_total!==undefined){
  const totalHours=Number(a.hours_total)||0;
  const hoursInMonth=totalHours*(overlapDays/spanDays);
  return hoursInMonth/(monthDays*8);
 }
 return (Number(a.fte)||0)*(overlapDays/monthDays);
};
const allocationSummary=a=>a.hours_total!==null&&a.hours_total!==undefined?((a.effort_unit==='days')?`${(Number(a.hours_total)/8).toLocaleString('de-CH')} Personentage (${Number(a.hours_total).toLocaleString('de-CH')} h) · Ø ${allocationFte(a).toFixed(2)} FTE`:`${Number(a.hours_total).toLocaleString('de-CH')} h · Ø ${allocationFte(a).toFixed(2)} FTE`):`${Number(a.fte).toFixed(2)} FTE`;
const allocationShort=a=>a.hours_total!==null&&a.hours_total!==undefined?(a.effort_unit==='days'?`${(Number(a.hours_total)/8).toLocaleString('de-CH',{maximumFractionDigits:2})} T`:`${Number(a.hours_total).toLocaleString('de-CH',{maximumFractionDigits:2})} h`):`${Number(a.fte).toLocaleString('de-CH',{maximumFractionDigits:2})} FTE`;

const active=p=>p.status!=='Abgeschlossen' && (!p.parent_id || project(p.parent_id)?.status!=='Abgeschlossen');
const project=id=>state.projects.find(x=>x.id===id), team=id=>state.teams.find(x=>x.id===id), employee=id=>state.employees.find(x=>x.id===id);
const normalizeDepartment=value=>String(value??'').trim();
function departmentKey(value){return normalizeDepartment(value).toLocaleLowerCase('de-CH');}
function departmentNames(){const seen=new Map();for(const value of [...state.projects.map(p=>p.department),...state.teams.map(t=>t.department)]){const name=normalizeDepartment(value),key=departmentKey(name);if(name&&!seen.has(key))seen.set(key,name)}return [...seen.values()].sort((a,b)=>a.localeCompare(b,'de-CH'));}
function projectDepartment(p,visited=new Set()){if(!p)return '';const own=normalizeDepartment(p.department);if(own)return own;if(!p.parent_id||visited.has(p.id))return '';const next=new Set(visited);next.add(p.id);return projectDepartment(project(p.parent_id),next);}
function departmentValue(record){return record&&(record.kind==='Projekt'||record.kind==='Aufgabe')?projectDepartment(record):normalizeDepartment(record?.department);}
function departmentMatches(record,selected){return selected==='all'||departmentKey(departmentValue(record))===departmentKey(selected);}
function refreshDepartmentControls(){
 const names=departmentNames();
 for(const id of ['load-department-filter','gantt-department-filter','project-department-filter']){
  const el=$('#'+id);if(!el)continue;const keep=el.value||'all';
  el.innerHTML='<option value="all">Alle Abteilungen</option>'+names.map(name=>`<option value="${xattr(name)}">${esc(name)}</option>`).join('');
  el.value=keep==='all'||names.includes(keep)?keep:'all';
 }
 const list=$('#department-options');if(list)list.innerHTML=names.map(name=>`<option value="${xattr(name)}"></option>`).join('');
}
function teamHasDepartmentWork(t,department,kind='all'){
 if(department==='all')return false;
 return state.allocations.some(a=>a.team_id===t.id&&(()=>{const p=project(a.project_id);return p&&departmentMatches(p,department)&&(kind==='all'||(kind==='projects'?p.kind==='Projekt':p.kind==='Aufgabe'))})());
}

const employeeTeam=e=>team(e?.team_id);
function absenceWorkdays(employeeId,d){
 const monthA=dateIso(new Date(d.getFullYear(),d.getMonth(),1)),monthB=dateIso(new Date(d.getFullYear(),d.getMonth()+1,0)),days=new Set();
 for(const a of state.absences.filter(x=>x.employee_id===employeeId&&x.start_date<=monthB&&x.end_date>=monthA)){
  const from=a.start_date>monthA?a.start_date:monthA,to=a.end_date<monthB?a.end_date:monthB;
  for(let cur=new Date(from+'T12:00:00');cur<=new Date(to+'T12:00:00');cur.setDate(cur.getDate()+1)){const w=cur.getDay();if(w!==0&&w!==6)days.add(dateIso(cur))}
 }
 return days.size;
}
function employeeMonthCapacity(e,d){
 const monthStartIso=dateIso(new Date(d.getFullYear(),d.getMonth(),1)),monthEndIso=dateIso(new Date(d.getFullYear(),d.getMonth()+1,0));
 const days=workdays(monthStartIso,monthEndIso);if(!days||e.active===false)return 0;
 const pct=Math.max(0,Math.min(100,Number(e.employment_percent)||0))/100;
 return pct*Math.max(0,days-absenceWorkdays(e.id,d))/days;
}
function employeeShare(e){
 const operations=Math.max(0,Math.min(100,Number(e?.operations_percent??0)));
 const projects=Math.max(0,Math.min(100,Number(e?.projects_percent??(100-operations))));
 const total=operations+projects;
 return total>0?{operations:operations/total,projects:projects/total}:{operations:0,projects:1};
}
function teamCapacityData(t,d){
 const allMembers=state.employees.filter(e=>e.team_id===t.id),members=allMembers.filter(e=>e.active!==false);
 if(!allMembers.length){
  const capacity=Number(t.capacity_fte)||0,ops=Math.max(0,Math.min(capacity,Number(t.operations_fte)||0));
  return {capacity,nominal:capacity,absenceRatio:1,ops,projectCapacity:Math.max(0,capacity-ops),members:0};
 }
 const nominal=members.reduce((sum,e)=>sum+Math.max(0,Math.min(100,Number(e.employment_percent)||0))/100,0);
 let capacity=0,ops=0,projectCapacity=0;
 for(const e of members){
  const gross=employeeMonthCapacity(e,d),share=employeeShare(e);
  capacity+=gross;
  ops+=gross*share.operations;
  projectCapacity+=gross*share.projects;
 }
 // Betrieb und Projekte sind pro Person definierte Anteile der individuellen
 // Verfügbarkeit. Abwesenheiten reduzieren beide Anteile anteilig.
 const absenceRatio=nominal>0?Math.max(0,Math.min(1,capacity/nominal)):0;
 // Vermeidet Rundungsdifferenzen zwischen den beiden Anteilen und der Gesamtkapazität.
 projectCapacity=Math.max(0,capacity-ops);
 return {capacity,nominal,absenceRatio,ops,projectCapacity,members:members.length};
}
function employeeLoad(e,d){
 const gross=employeeMonthCapacity(e,d),share=employeeShare(e);
 const operationsShare=gross*share.operations,available=gross*share.projects;
 const assigned=state.allocations.filter(a=>a.employee_id===e.id&&overlap(a.start_date,a.end_date,d)&&active(project(a.project_id)||{status:'Abgeschlossen'})).reduce((sum,a)=>sum+monthlyAllocationFte(a,d),0);
 return {gross,operationsShare,available,assigned,free:Math.max(0,available-assigned),pct:available>0?assigned/available*100:assigned>0?Infinity:0};
}
function employeeShareDefaults(e={},teamId=null){
 if(e.operations_percent!==undefined&&e.operations_percent!==null&&e.projects_percent!==undefined&&e.projects_percent!==null){
  return {operations:Number(e.operations_percent),projects:Number(e.projects_percent)};
 }
 const t=team(teamId||e.team_id);
 if(!t)return {operations:0,projects:100};
 const peers=state.employees.filter(x=>x.team_id===t.id&&x.active!==false&&x.id!==e.id);
 const weighted=peers.reduce((sum,x)=>sum+Math.max(0,Number(x.employment_percent)||0),0);
 const peerOps=weighted>0?peers.reduce((sum,x)=>sum+Math.max(0,Number(x.employment_percent)||0)*employeeShare(x).operations*100,0)/weighted:null;
 const fallbackCapacity=Math.max(0,Number(t.capacity_fte)||0);
 const fallbackOps=fallbackCapacity>0?Math.max(0,Math.min(100,(Number(t.operations_fte)||0)/fallbackCapacity*100)):0;
 const operations=peerOps===null?fallbackOps:peerOps;
 return {operations:Number(operations.toFixed(2)),projects:Number((100-operations).toFixed(2))};
}
function allocationBelongsToTeam(a,teamId){return a.team_id===teamId}
function allocationResourceLabel(a){const t=team(a.team_id);if(a.employee_id){const e=employee(a.employee_id);if(!e)return 'Mitarbeiter gelöscht';const share=employeeShare(e);return `${e.name} (${Number(e.employment_percent).toLocaleString('de-CH')} % · Betrieb ${(share.operations*100).toFixed(0)} % / Projekte ${(share.projects*100).toFixed(0)} %) · ${t?.name||'Team nicht gefunden'}`}return t?.name||'Team gelöscht'}
// Hauptprojekt-Fortschritt: kalenderzeitgewichteter Mittelwert der Fortschritte
// seiner datierten Unterprojekte über die gesamte Laufzeit des Hauptprojekts.
// Tage ohne aktives Unterprojekt zählen mit 0%; bei Überlappungen wird der
// Tagesmittelwert der aktiven Unterprojekte verwendet.
function effectiveProgress(p,visited=new Set()){
 if(!p)return 0;
 const own=Math.max(0,Math.min(100,Number(p.progress)||0));
 if(p.status==='Abgeschlossen')return 100;
 if(p.kind!=='Projekt'||p.parent_id||!p.start_date||!p.end_date||p.start_date>p.end_date||visited.has(p.id))return own;
 const children=state.projects.filter(ch=>ch.parent_id===p.id&&ch.kind==='Projekt'&&ch.start_date&&ch.end_date&&ch.start_date<=ch.end_date);
 if(!children.length)return own;
 const nextVisited=new Set(visited);nextVisited.add(p.id);
 const start=new Date(p.start_date+'T00:00:00Z'),end=new Date(p.end_date+'T00:00:00Z');
 const totalDays=Math.floor((end-start)/86400000)+1;if(totalDays<=0)return own;
 const dayValues=new Map();
 for(const child of children){
   const childStart=new Date(child.start_date+'T00:00:00Z'),childEnd=new Date(child.end_date+'T00:00:00Z');
   const from=Math.max(0,Math.floor((childStart-start)/86400000));
   const to=Math.min(totalDays-1,Math.floor((childEnd-start)/86400000));
   if(to<from)continue;
   const value=effectiveProgress(child,nextVisited);
   for(let day=from;day<=to;day++){
     const current=dayValues.get(day)||{sum:0,count:0};
     current.sum+=value;current.count+=1;dayValues.set(day,current);
   }
 }
 let weighted=0;for(const v of dayValues.values())weighted+=v.sum/v.count;
 return Math.round((weighted/totalDays)*10)/10;
}
const hasDatedSubprojects=p=>!!p&&p.kind==='Projekt'&&!p.parent_id&&!!p.start_date&&!!p.end_date&&state.projects.some(ch=>ch.parent_id===p.id&&ch.kind==='Projekt'&&ch.start_date&&ch.end_date);
const message=(m,error=false)=>{const el=$('#message');el.textContent=m;el.classList.toggle('error',error);el.classList.remove('hidden');clearTimeout(message.timer);message.timer=setTimeout(()=>el.classList.add('hidden'),6500)};
const fail=e=>{console.error(e);const detail=authError(e);if(!state.user){show('#login');feedback('#login-feedback','Anmeldung bzw. Sitzungsprüfung fehlgeschlagen: '+detail,true);const c=$('#connection');if(c)c.textContent='Verbindungsfehler: '+detail}else{message(detail,true)}};
const show=id=>$(id).classList.remove('hidden'),hide=id=>$(id).classList.add('hidden');
const configured=()=>/^https:\/\/[a-z0-9-]+\.supabase\.co\/?$/.test(cfg.SUPABASE_URL||'')&&!!cfg.SUPABASE_PUBLISHABLE_KEY&&!cfg.SUPABASE_PUBLISHABLE_KEY.includes('HIER_');
const labels={overview:['Übersicht','Zentrale Planung von Projekten, Aufgaben und Teamkapazitäten.'],projects:['Projekte/Aufgaben','Alle Vorhaben mit Fortschritt, Verantwortlichkeiten und Prioritäten.'],teams:['Teams','Mitarbeitende, Beschäftigungsgrade, Abwesenheiten und Betriebskapazität verwalten.'],allocations:['Zuteilungen','Team- oder Einzelressourcen je Vorhaben und Zeitraum planen.'],gantt:['Gantt-Planung','Projekt- und Aufgabenlaufzeiten auf einer gemeinsamen Zeitachse.']};
function setView(view){state.view=view;$$('.nav').forEach(n=>n.classList.toggle('active',n.dataset.view===view));$$('.view').forEach(v=>v.classList.toggle('hidden',v.id!==`view-${view}`));$('#page-title').textContent=labels[view][0];$('#page-title').classList.toggle('hidden',view==='overview');$('#page-desc').textContent=labels[view][1];$('#page-desc').classList.toggle('hidden',['overview','projects','gantt'].includes(view));$('#eyebrow').classList.add('hidden');$('#new-project').classList.toggle('hidden',!['overview','projects'].includes(view));render()}
const orderByDate=(a,b)=>(a.start_date||'').localeCompare(b.start_date||'');
const numberComparator=(a,b)=>String(a.number||'').localeCompare(String(b.number||''),'de-CH',{numeric:true,sensitivity:'base'});
const selectedStatuses=(container='#project-status-options')=>$$(container+' input[type=checkbox]:checked').map(i=>i.value);
const selectedPriorities=(container='#project-priority-options')=>$$(container+' input[type=checkbox]:checked').map(i=>i.value);
function projectOrder(items=state.projects){const ids=new Set(items.map(p=>p.id));const order=items.slice().sort(numberComparator);const result=[];for(const root of order.filter(p=>!p.parent_id||!ids.has(p.parent_id))){result.push(root,...order.filter(p=>p.parent_id===root.id));}return result}
const pathLabel=p=>{const parent=p?.parent_id?project(p.parent_id):null;return parent?`${parent.number} / ${p.number} · ${p.name}`:`${p?.number||''} · ${p?.name||''}`};
async function load(){if(!state.user)return;const tables=['projects','teams','employees','employee_absences','allocations','comments','attachments'];const results=await Promise.all(tables.map(t=>request(state.db.from(t).select('*'))));tables.forEach((t,i)=>state[t==='employee_absences'?'absences':t]=results[i]);render()}
function subscribe(){if(state.channel)state.db.removeChannel(state.channel);let ch=state.db.channel('portfolio-changes');for(const t of ['projects','teams','employees','employee_absences','allocations','comments','attachments'])ch=ch.on('postgres_changes',{event:'*',schema:'public',table:t},()=>{load().catch(fail)});state.channel=ch.subscribe()}
function render(){if(!state.user)return;refreshDepartmentControls();renderKPIs();renderLoads();renderProjects();renderTeams();renderAllocations();renderGantt()}
function renderKPIs(){
 const statusItems=['Geplant','In Arbeit','Pausiert','Abgeschlossen'];
 const priorityItems=[['hoch','Hoch'],['normal','Normal'],['niedrig','Niedrig']];
 const card=(kind,title)=>{
  const selectedDepartment=$('#load-department-filter')?.value||'all';
  const rows=state.projects.filter(p=>p.kind===kind&&departmentMatches(p,selectedDepartment));
  const statusHtml=statusItems.map(status=>`<button type="button" class="kpi-chip kpi-chip-button status-${status.toLowerCase().replaceAll(' ','-')}" data-kpi-filter data-kpi-kind="${kind}" data-kpi-filter-type="status" data-kpi-filter-value="${esc(status)}" title="${esc(title)} mit Status ${esc(status)} anzeigen" aria-label="${esc(title)} mit Status ${esc(status)} anzeigen"><span>${esc(status)}</span><strong>${rows.filter(p=>p.status===status).length}</strong></button>`).join('');
  const priorityHtml=priorityItems.map(([value,label])=>`<button type="button" class="kpi-chip kpi-chip-button priority-${value}" data-kpi-filter data-kpi-kind="${kind}" data-kpi-filter-type="priority" data-kpi-filter-value="${value}" title="${esc(title)} mit Priorität ${label} anzeigen" aria-label="${esc(title)} mit Priorität ${label} anzeigen"><span>${label}</span><strong>${rows.filter(p=>p.priority===value&&p.status!=='Abgeschlossen').length}</strong></button>`).join('');
  return `<article class="stat portfolio-stat"><div class="portfolio-stat-head"><h2>${title}</h2><strong class="portfolio-total">${rows.length}</strong></div><div class="portfolio-stat-groups"><section><h3>Status</h3><div class="kpi-chip-list">${statusHtml}</div></section><section><h3>Priorität</h3><div class="kpi-chip-list">${priorityHtml}</div></section></div></article>`;
 };
 $('#kpis').innerHTML=card('Projekt','Projekte')+card('Aufgabe','Aufgaben');
}
function applyKpiFilter(button){
 const kind=button.dataset.kpiKind,filterType=button.dataset.kpiFilterType,value=button.dataset.kpiFilterValue;
 if(!['Projekt','Aufgabe'].includes(kind)||!['status','priority'].includes(filterType)||!value)return;
 $('#project-search').value='';
 $('#project-kind-filter').value=kind;
 const deptFilter=$('#project-department-filter');if(deptFilter)deptFilter.value=$('#load-department-filter')?.value||'all';
 const statusInputs=$$('#project-status-options input[type="checkbox"]');
 const priorityInputs=$$('#project-priority-options input[type="checkbox"]');
 if(filterType==='status'){
  statusInputs.forEach(input=>input.checked=input.value===value);
  priorityInputs.forEach(input=>input.checked=true);
 }else{
  // Prioritaets-KPIs und Trefferliste behandeln abgeschlossene Vorhaben
  // einheitlich: alle offenen Status werden eingeschlossen, Abgeschlossen bleibt aus.
  statusInputs.forEach(input=>input.checked=input.value!=='Abgeschlossen');
  priorityInputs.forEach(input=>input.checked=input.value===value);
 }
 setView('projects');
}
function renderOverviewProjects(){const items=projectOrder(state.projects.filter(active)).slice(0,7);$('#overview-projects').innerHTML=items.length?items.map(p=>`<div class="item-row" style="padding-left:${p.parent_id?'25px':'0'}"><button class="linkbutton" data-edit-project="${p.id}">${p.parent_id?'↳ ':''}${esc(p.number)} · ${esc(p.name)}</button><div class="tiny">${esc(p.kind)} · ${esc(p.status)} · ${effectiveProgress(p)}% · ${fmtDate(p.end_date)}</div></div>`).join(''):'<div class="empty">Noch keine aktiven Projekte/Aufgaben erfasst.</div>'}
function teamLoad(t,d,kind='all',department='all'){const capacity=teamCapacityData(t,d),ops=capacity.ops,projectCapacity=capacity.projectCapacity;const assigned=state.allocations.filter(a=>{const p=project(a.project_id);return allocationBelongsToTeam(a,t.id)&&overlap(a.start_date,a.end_date,d)&&active(p||{status:'Abgeschlossen'})&&departmentMatches(p,department)&&(kind==='all'||(kind==='projects'?p?.kind==='Projekt':p?.kind==='Aufgabe'))}).reduce((sum,a)=>sum+monthlyAllocationFte(a,d),0);const cap=capacity.capacity;const total=ops+assigned;const projectPct=projectCapacity>0?assigned/projectCapacity*100:assigned>0?Infinity:0;return {ops,assigned,cap,total,projectCapacity,projectPct,projectOver:assigned>projectCapacity+0.0001,pct:cap>0?(total/cap)*100:total>0?Infinity:0,memberCount:capacity.members,nominalCapacity:capacity.nominal}}
function renderLoads(){
 const from=$('#load-from').value||monthIso(new Date()),months=getMonths(from,$('#load-count').value||12);
 const kindFilter=$('#load-type')?.value||'all',teamSelect=$('#load-team-filter'),selectedTeam=teamSelect?.value||'all',department=$('#load-department-filter')?.value||'all';
 if(teamSelect){const keep=teamSelect.value||'all';teamSelect.innerHTML='<option value="all">Alle Teams</option>'+state.teams.slice().sort((a,b)=>a.name.localeCompare(b.name)).map(t=>`<option value="${xattr(t.id)}">${esc(t.name)}</option>`).join('');teamSelect.value=state.teams.some(t=>t.id===keep)?keep:'all';}
 const activeTeam=teamSelect?.value||selectedTeam;
 const begin=months[0],finish=addMonths(begin,months.length),duration=finish.getTime()-begin.getTime();
 const header=`<div class="load-label load-header">Team / Vorhaben</div><div class="load-track load-month-header">${months.map(d=>`<span>${esc(monthLabel(d))}</span>`).join('')}</div>`;
 const range=(a,b)=>{if(!a||!b)return null;const st=new Date(a+'T12:00:00').getTime(),ed=new Date(b+'T12:00:00').getTime()+86400000;const left=Math.max(0,(st-begin.getTime())/duration*100),right=Math.min(100,(ed-begin.getTime())/duration*100);return right>left?{left,width:right-left}:null};
 const sorted=state.teams.slice().sort((a,b)=>a.name.localeCompare(b.name)).filter(t=>(activeTeam==='all'||t.id===activeTeam)&&(department==='all'||departmentMatches(t,department)||teamHasDepartmentWork(t,department,kindFilter)));
 const rows=sorted.map(t=>{
   const teamAll=state.allocations.filter(a=>allocationBelongsToTeam(a,t.id));
   const relevant=teamAll.filter(a=>{const p=project(a.project_id);return !!p&&departmentMatches(p,department)&&(kindFilter==='all'||(kindFilter==='projects'?p.kind==='Projekt':p.kind==='Aufgabe'));});
   const expanded=state.loadExpanded.has(t.id),currentCapacity=teamCapacityData(t,monthStart(monthIso(new Date())));
   const loads=months.map(d=>teamLoad(t,d,kindFilter,department));
   const track=loads.map((l,i)=>{
     const cap=l.cap||1;
     const op=Math.min(100,Math.max(0,l.ops/cap*100));
     const allocated=Math.min(Math.max(0,100-op),Math.max(0,Math.min(l.assigned,l.projectCapacity)/cap*100));
     const over=l.pct>100||l.projectOver;
     return `<div class="load-month" title="${esc(t.name)} · ${esc(monthLabel(months[i]))}: Betrieb ${l.ops.toFixed(2)} FTE, Projekte ${l.assigned.toFixed(2)} / ${l.projectCapacity.toFixed(2)} FTE (${formatLoadPercent(l.projectPct)} Projektkapazität), Gesamt ${l.total.toFixed(2)} / ${l.cap.toFixed(2)} FTE (${formatLoadPercent(l.pct)} Gesamtkapazität)"><div class="load-month-fill"><span class="load-ops" style="width:${op}%"></span><span class="load-allocated" style="width:${allocated}%"></span><span class="load-month-value" title="${l.total.toFixed(2)} FTE insgesamt">${l.total.toLocaleString('de-CH',{maximumFractionDigits:2})} FTE</span></div>${over?'<i class="load-over" title="Betriebs- oder Projektkapazität überplant"></i>':''}<span class="load-pct ${over?'over-text':''}">${formatLoadPercent(l.pct)}</span></div>`;
   }).join('');
   let html=`<div class="load-label load-team"><button type="button" class="load-fold" data-load-fold="${xattr(t.id)}" aria-expanded="${expanded}" aria-label="${expanded?'Team zuklappen':'Team aufklappen'}">${expanded?'▾':'▸'}</button><span><strong>${esc(t.name)}</strong><small>${t.department?`Abteilung ${esc(t.department)} · `:''}${currentCapacity.nominal.toFixed(2)} FTE vertraglich · Betrieb ${currentCapacity.ops.toFixed(2)} FTE · Projekte ${currentCapacity.projectCapacity.toFixed(2)} FTE · ${relevant.length} Einsätze</small></span></div><div class="load-track load-main-track">${track}</div>`;
   if(expanded){
     const allocatedProjects=new Set(relevant.map(a=>a.project_id));
     // Parent rows are retained as hierarchy context, even when only tasks are selected.
     for(const p of state.projects){if(allocatedProjects.has(p.id)&&p.parent_id)allocatedProjects.add(p.parent_id)}
     const prows=projectOrder(state.projects.filter(p=>allocatedProjects.has(p.id)));
     if(!prows.length){html+=`<div class="load-label load-detail">Keine ${kindFilter==='projects'?'Projekte':kindFilter==='tasks'?'Aufgaben':'Projekt-/Aufgabenzuteilungen'} für dieses Team erfasst</div><div class="load-track load-detail-track"></div>`}
     for(const p of prows){
       const assignments=relevant.filter(a=>a.project_id===p.id).sort(orderByDate);
       const hasDirect=assignments.length>0,contextOnly=!hasDirect;
       const label=p.parent_id?`↳ ${esc(p.number)} · ${esc(p.name)}`:`${esc(p.number)} · ${esc(p.name)}`;
       const tooltip=assignments.map(a=>`${fmtDate(a.start_date)}–${fmtDate(a.end_date)}: ${allocationSummary(a)}`).join(' | ');
       const bars=assignments.map((a,i)=>{const r=range(a.start_date,a.end_date);if(!r)return '';const short=allocationShort(a),showText=r.width>=Math.min(18,Math.max(5,short.length*1.1));return `<div class="load-assignment ${active(p)?'':'load-assignment-done'}" style="left:${r.left}%;width:${r.width}%;top:${5+(i%3)*8}px" title="${esc(p.number)} · ${esc(p.name)} · ${esc(allocationResourceLabel(a))} · ${fmtDate(a.start_date)}–${fmtDate(a.end_date)} · ${esc(allocationSummary(a))}" aria-label="${esc(short)}">${showText?`<span class="load-assignment-label">${esc(short)}</span>`:''}</div>`}).join('');
       html+=`<div class="load-label load-detail ${p.parent_id?'load-sub':''} ${contextOnly?'load-context-only':''}"><span class="load-detail-kind">${p.kind==='Aufgabe'?'Aufgabe':p.parent_id?'Unterprojekt':'Projekt'}</span><button type="button" class="load-project-link" data-edit-project="${p.id}" title="${esc(tooltip||'Übergeordnetes Vorhaben öffnen')}">${label}</button>${hasDirect?`<small>${assignments.length} ${assignments.length===1?'Einsatz':'Einsätze'}</small>`:''}</div><div class="load-track load-detail-track ${contextOnly?'load-context-track':''}">${bars}</div>`;
     }
   }
   return html;
 }).join('');
 $('#load-timeline').innerHTML=`<div class="load-continuous" style="--months:${months.length}">${header}${rows||'<div class="load-no-teams">Noch keine Teams erfasst.</div>'}</div>`;
 const now=monthStart(monthIso(new Date()));
 renderCurrentLoad();
}
function teamLoadPeriod(t,from,to,kind='all',department='all'){
 const first=monthStart(from),last=monthStart(to);let weightedAssigned=0,weightedOps=0,weightedCapacity=0,weightedProjectCapacity=0,totalWorkdays=0;
 for(let d=new Date(first);d<=last;d=addMonths(d,1)){
  const month=new Date(d),days=workdays(dateIso(new Date(month.getFullYear(),month.getMonth(),1)),dateIso(new Date(month.getFullYear(),month.getMonth()+1,0)));
  if(!days)continue;const current=teamLoad(t,month,kind,department);weightedAssigned+=current.assigned*days;weightedOps+=current.ops*days;weightedCapacity+=current.cap*days;weightedProjectCapacity+=current.projectCapacity*days;totalWorkdays+=days;
 }
 const assigned=totalWorkdays?weightedAssigned/totalWorkdays:0,ops=totalWorkdays?weightedOps/totalWorkdays:0,cap=totalWorkdays?weightedCapacity/totalWorkdays:0,projectCapacity=totalWorkdays?weightedProjectCapacity/totalWorkdays:0,total=ops+assigned;
 const projectPct=projectCapacity>0?assigned/projectCapacity*100:assigned>0?Infinity:0;
 return {ops,assigned,cap,projectCapacity,projectPct,projectOver:assigned>projectCapacity+0.0001,total,pct:cap>0?(total/cap)*100:total>0?Infinity:0};
}
function renderCurrentLoad(){
 let from=$('#current-load-from')?.value||monthIso(new Date());
 let to=$('#current-load-to')?.value||from;
 if(from>to)[from,to]=[to,from];
 const first=monthStart(from),last=monthStart(to);
 const isSingle=from===to;
 const periodLabel=$('#current-load-period');
 if(periodLabel)periodLabel.textContent=isSingle
  ? `Berechnet für ${monthLabel(first)}`
  : `Durchschnittliche Auslastung ${monthLabel(first)} bis ${monthLabel(last)} · nach Arbeitstagen gewichtet`;
 const isPie=state.loadChartMode==='pie';
 const kindFilter=$('#load-type')?.value||'all',selectedTeam=$('#load-team-filter')?.value||'all',department=$('#load-department-filter')?.value||'all';
 const visibleTeams=state.teams.slice().sort((a,b)=>a.name.localeCompare(b.name)).filter(t=>(selectedTeam==='all'||t.id===selectedTeam)&&(department==='all'||departmentMatches(t,department)||teamHasDepartmentWork(t,department,kindFilter)));
 const items=visibleTeams.map(t=>{
  const l=teamLoadPeriod(t,from,to,kindFilter,department),cap=l.cap>0?l.cap:1;
  const opPct=Math.max(0,Math.min(100,l.ops/cap*100));
  const allocPct=Math.max(0,Math.min(100-opPct,l.assigned/cap*100));
  const usedEnd=Math.min(100,opPct+allocPct);
  const ring=`conic-gradient(var(--cyan) 0 ${opPct}%, var(--lime) ${opPct}% ${usedEnd}%, #eaf0f1 ${usedEnd}% 100%)`;
  const over=!Number.isFinite(l.pct)||l.pct>100||l.projectOver;
  const pctLabel=formatLoadPercent(l.pct);
  const overloadText=l.cap<=0&&l.total>0?`Bedarf ${l.total.toFixed(2)} FTE bei 0.00 FTE Kapazität`:l.projectOver?`Projektanteil überplant: ${formatLoadPercent(l.projectPct)} (${l.assigned.toFixed(2)} von ${l.projectCapacity.toFixed(2)} FTE)`: `Gesamtauslastung über 100 %: ${formatLoadPercent(l.pct)}`;
  const visual=isPie
   ? `<div class="current-load-pie-wrap"><div class="current-load-donut ${over?'overloaded':''}" style="--donut:${ring}"><span>${pctLabel.replace('%','')}<small>${pctLabel.includes('>')?'':'%'}</small></span></div><div class="current-load-pie-legend"><span><i class="dot operating"></i>Betrieb ${l.ops.toFixed(2)} FTE</span><span><i class="dot allocated"></i>Projekte ${l.assigned.toFixed(2)} / ${l.projectCapacity.toFixed(2)} FTE (${formatLoadPercent(l.projectPct)})</span><span><i class="dot free"></i>Projektkapazität frei ${Math.max(0,l.projectCapacity-l.assigned).toFixed(2)} FTE</span>${over?`<strong class="over-text">${overloadText}</strong>`:''}</div></div>`
   : `<div class="current-load-bar"><div class="progress-track"><span class="current-load-ops" style="width:${opPct}%"></span><span class="current-load-allocated" style="left:${opPct}%;width:${allocPct}%"></span><span class="current-load-over" style="display:${over?'block':'none'}"></span></div><strong class="current-load-percent ${over?'over-text':''}">${pctLabel}</strong></div><div class="tiny">Gesamt ${l.total.toFixed(2)} von ${l.cap.toFixed(2)} FTE · Projekte ${l.assigned.toFixed(2)} von ${l.projectCapacity.toFixed(2)} FTE</div>`;
  return `<article class="current-load-card"><div class="current-load-card-head"><strong>${esc(t.name)}${t.department?` · ${esc(t.department)}`:''}</strong>${isPie?'':`<span class="${over?'over-text':''}">${pctLabel}</span>`}</div>${visual}${isPie?`<div class="tiny current-load-pie-foot">${l.total.toFixed(2)} von ${l.cap.toFixed(2)} FTE insgesamt</div>`:''}</article>`;
 }).join('');
 $('#current-load').classList.toggle('pie-mode',isPie);
 $('#current-load').innerHTML=items||'<div class="empty">Teams erfassen, um die Kapazität zu sehen.</div>';
 const bars=$('#load-view-bars'),pie=$('#load-view-pie');
 if(bars&&pie){bars.classList.toggle('active',!isPie);pie.classList.toggle('active',isPie);bars.setAttribute('aria-pressed',String(!isPie));pie.setAttribute('aria-pressed',String(isPie));}
}
function syncCurrentLoadPeriod(changedId){
 const fromEl=$('#current-load-from'),toEl=$('#current-load-to');
 if(!fromEl||!toEl)return;
 if(fromEl.value&&toEl.value&&fromEl.value>toEl.value){
  if(changedId==='current-load-from')toEl.value=fromEl.value;
  else fromEl.value=toEl.value;
 }
 if(fromEl.value)toEl.min=fromEl.value;
 if(toEl.value)fromEl.max=toEl.value;
 renderCurrentLoad();
}
async function updateInlineProjectField(select){
 const id=select.dataset.projectId,field=select.dataset.inlineProjectField,value=select.value;
 const allowed=field==='status'?['Geplant','In Arbeit','Pausiert','Abgeschlossen']:field==='priority'?['niedrig','normal','hoch']:[];
 if(!id||!allowed.includes(value)){message('Ungültige Status- oder Prioritätsauswahl.',true);renderProjects();return}
 const p=project(id);if(!p)return;
 const previous=select.dataset.previousValue||p[field]||'';
 const update={ [field]:value };
 // Keep the existing completion convention consistent with edits in the detail form.
 if(field==='status'&&value==='Abgeschlossen')update.progress=100;
 select.disabled=true;select.classList.add('inline-saving');
 try{
  const saved=await request(state.db.from('projects').update(update).eq('id',id).select('id'));
  if(!saved?.length)throw new Error('Keine Änderung gespeichert. Bitte Supabase-RLS und UPDATE-Berechtigung prüfen.');
  p[field]=value;if(update.progress!==undefined)p.progress=update.progress;
  await load();message(field==='status'?'Status zentral gespeichert.':'Priorität zentral gespeichert.');
 }catch(error){console.error('Direkte Projektänderung fehlgeschlagen',error);message('Änderung konnte nicht gespeichert werden: '+(error?.message||String(error)),true);renderProjects()}
 finally{select.disabled=false;select.classList.remove('inline-saving')}
}
function renderProjects(){
 const q=($('#project-search').value||'').toLowerCase(),kind=$('#project-kind-filter').value,statuses=selectedStatuses(),priorities=selectedPriorities(),department=$('#project-department-filter')?.value||'all';
 const matches=state.projects.filter(p=>(!kind||p.kind===kind)&&departmentMatches(p,department)&&statuses.includes(p.status)&&priorities.includes(p.priority)&&[p.number,p.name,p.client,p.leader_cis,p.department].some(v=>String(v||'').toLowerCase().includes(q)));
 const ids=new Set(matches.map(p=>p.id));for(const p of matches)if(p.parent_id){const parent=project(p.parent_id);if(parent&&statuses.includes(parent.status)&&priorities.includes(parent.priority)&&departmentMatches(parent,department))ids.add(parent.id)}
 const rows=projectOrder(state.projects.filter(p=>ids.has(p.id)));
 const statusesList=['Geplant','In Arbeit','Pausiert','Abgeschlossen'],prioritiesList=['niedrig','normal','hoch'];
 const statusClass={Geplant:'status-geplant','In Arbeit':'status-in-arbeit',Pausiert:'status-pausiert',Abgeschlossen:'status-abgeschlossen'};
 const priorityClass={niedrig:'priority-niedrig',normal:'priority-normal',hoch:'priority-hoch'};
 const options=(items,current)=>items.map(v=>`<option value="${esc(v)}" ${v===current?'selected':''}>${esc(v)}</option>`).join('');
 $('#project-rows').innerHTML=rows.map(p=>`<tr>
  <td><button type="button" class="project-number-link ${isOverdue(p)?'overdue-project':''}" data-edit-project="${p.id}" style="margin-left:${p.parent_id?'19px':'0'}" title="${esc(p.number)} öffnen">${p.parent_id?'↳ ':''}${esc(p.number)}</button></td>
  <td class="project-name-cell"><strong class="${isOverdue(p)?'overdue-project':''}">${esc(p.name)}</strong>${p.parent_id?`<div class="tiny project-parent-note">Unterprojekt von ${esc(project(p.parent_id)?.number||'')}</div>`:''}</td>
  <td>${esc(p.kind)}</td><td>${esc(departmentValue(p)||'–')}</td><td>${esc(p.leader_cis||'–')}</td>
  <td><select class="project-inline-select status-select ${statusClass[p.status]||''}" data-project-id="${p.id}" data-inline-project-field="status" data-previous-value="${esc(p.status)}" aria-label="Status für ${esc(p.number)} ändern" title="Status direkt ändern">${options(statusesList,p.status)}</select></td>
  <td><select class="project-inline-select priority-select ${priorityClass[p.priority]||''}" data-project-id="${p.id}" data-inline-project-field="priority" data-previous-value="${esc(p.priority)}" aria-label="Priorität für ${esc(p.number)} ändern" title="Priorität direkt ändern">${options(prioritiesList,p.priority)}</select></td>
  <td>${effectiveProgress(p)}%<div class="progress-track"><div class="progress-fill" style="width:${effectiveProgress(p)}%"></div></div></td>
  <td>${p.start_date&&p.end_date?`<span class="date-range">${fmtDate(p.start_date)} – ${fmtDate(p.end_date)}</span>`:'<span class="pill">Termin offen</span>'}</td>
  <td class="project-row-actions">${!p.parent_id&&p.kind==='Projekt'?`<button class="icon-button" data-new-subproject="${p.id}" title="Unterprojekt hinzufügen">+ Unterprojekt</button>`:''}<button type="button" class="danger icon-button project-delete-button" data-delete-project="${p.id}" title="${p.parent_id?'Unterprojekt':'Projekt/Aufgabe'} löschen">Löschen</button></td>
 </tr>`).join('')||'<tr><td colspan="10" class="empty">Keine Projekte/Aufgaben gefunden.</td></tr>'
}

function exportProjectsXlsx(){
 const q=($('#project-search').value||'').toLowerCase(),kind=$('#project-kind-filter').value,department=$('#project-department-filter')?.value||'all';
 const statuses=selectedStatuses(),priorities=selectedPriorities();
 const matches=state.projects.filter(p=>(!kind||p.kind===kind)&&departmentMatches(p,department)&&statuses.includes(p.status)&&priorities.includes(p.priority)&&[p.number,p.name,p.client,p.leader_cis,p.department].some(v=>String(v||'').toLowerCase().includes(q)));
 const ids=new Set(matches.map(p=>p.id));
 for(const p of matches){if(p.parent_id){const parent=project(p.parent_id);if(parent&&statuses.includes(parent.status)&&priorities.includes(parent.priority)&&departmentMatches(parent,department))ids.add(parent.id)}}
 const rows=projectOrder(state.projects.filter(p=>ids.has(p.id)));
 const data=[['Nr.','Projekt/Aufgabe','Art','Abteilung','Projektleiter CIS','Status','Priorität','Fortschritt (%)','Zeitraum','Start','Ende']];
 for(const p of rows){
  const progress=effectiveProgress(p);
  const range=p.start_date&&p.end_date?`${fmtDate(p.start_date)} – ${fmtDate(p.end_date)}`:'Termin offen';
  data.push([p.number||'',p.name||'',p.kind||'',departmentValue(p)||'',p.leader_cis||'',p.status||'',p.priority||'',progress,range,p.start_date||'',p.end_date||'']);
 }
 const filterRows=[['Exportfilter','Auswahl'],['Suche',$('#project-search').value||'Alle'],['Art',$('#project-kind-filter').selectedOptions[0]?.textContent||'Alle'],['Status',statuses.join(', ')||'Keine'],['Priorität',priorities.join(', ')||'Keine'],['Abteilung',department==='all'?'Alle Abteilungen':department],['Exportdatum',new Date().toLocaleString('de-CH')],['Datensätze',rows.length]];
 const blob=createXlsx([
  {name:'Projekte-Aufgaben',rows:data,widths:[16,42,15,22,22,18,15,16,25,14,14]},
  {name:'Exportfilter',rows:filterRows,widths:[22,52]}
 ]);
 const stamp=new Date().toISOString().slice(0,10),url=URL.createObjectURL(blob),link=document.createElement('a');
 link.href=url;link.download=`Projekte_Aufgaben_${stamp}.xlsx`;document.body.appendChild(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),2000);
 message(`Excel-Export erstellt: ${rows.length} Projekte/Aufgaben.`);
}

function renderTeams(){
 const now=monthStart(monthIso(new Date()));
 $('#team-cards').innerHTML=state.teams.slice().sort((a,b)=>a.name.localeCompare(b.name)).map(t=>{
  const members=state.employees.filter(e=>e.team_id===t.id).sort((a,b)=>a.name.localeCompare(b.name)),cap=teamCapacityData(t,now);
  const people=members.map(e=>{const abs=state.absences.filter(x=>x.employee_id===e.id).length,l=employeeLoad(e,now),share=employeeShare(e);return `<div class="employee-row"><span><strong>${esc(e.name)}</strong><small>${Number(e.employment_percent).toLocaleString('de-CH')} % Beschäftigungsgrad · Betrieb ${(share.operations*100).toFixed(0)} % (${l.operationsShare.toFixed(2)} FTE) · Projekte ${(share.projects*100).toFixed(0)} % (${l.available.toFixed(2)} FTE verfügbar) · Einzelzuweisung ${l.assigned.toFixed(2)} FTE${Number.isFinite(l.pct)?` · ${l.pct.toFixed(0)} % der Projektkapazität`:' · Überlast'} · ${abs} Abwesenheit(en)${e.active===false?' · inaktiv':''}</small></span><span class="employee-actions"><button class="secondary" data-edit-employee="${e.id}">Bearbeiten</button><button class="secondary" data-add-absence="${e.id}">+ Abwesenheit</button></span></div>`}).join('');
  return `<div class="team-card"><h3>${esc(t.name)}</h3>${t.department?`<p class="tiny team-department">Abteilung: ${esc(t.department)}</p>`:''}<div class="facts"><span>Vertragliche Teamkapazität</span><strong>${cap.nominal.toFixed(2)} FTE</strong></div><div class="facts"><span>Betriebskapazität nach Abwesenheiten</span><strong>${cap.ops.toFixed(2)} FTE</strong></div><div class="facts"><span>Projektkapazität nach Abwesenheiten</span><strong>${cap.projectCapacity.toFixed(2)} FTE</strong></div><div class="facts"><span>Gesamt verfügbar nach Abwesenheiten</span><strong>${cap.capacity.toFixed(2)} FTE</strong></div><p class="subtle">${esc(t.description||'')}</p><div class="team-card-actions"><button class="secondary" data-edit-team="${t.id}">Team bearbeiten</button><button class="primary" data-add-employee="${t.id}">+ Mitarbeitende</button><button class="danger" data-delete-team="${t.id}">Team löschen</button></div><h4>Mitarbeitende (${members.length})</h4>${people||'<p class="subtle">Noch keine Mitarbeitenden erfasst. Bis dahin gilt die manuelle Fallback-Kapazität mit Betrieb und Projektanteil auf Teamebene.</p>'}${members.length?'<p class="tiny">Die Anteile Betrieb und Projekte werden pro Person festgelegt. Teamzuteilungen werden weiterhin auf Teamebene berechnet; Einzelzuweisungen werden der Person und ihrem Team zugerechnet.</p>':''}</div>`;
 }).join('')||'<div class="empty">Noch keine Teams erfasst.</div>';
}
function allocationProjectLink(p){
 if(!p)return '<span class="allocation-project-missing">Vorhaben nicht gefunden</span>';
 const parent=p.parent_id?project(p.parent_id):null;
 if(parent)return `<div class="allocation-project-path"><button type="button" class="allocation-project-link allocation-parent-link" data-edit-project="${parent.id}" title="Hauptprojekt ${esc(parent.number)} öffnen">${esc(parent.number)}</button><span class="allocation-project-separator">/</span><button type="button" class="allocation-project-link" data-edit-project="${p.id}" title="${esc(p.number)} öffnen">${esc(p.number)} · ${esc(p.name)}</button></div>`;
 return `<button type="button" class="allocation-project-link" data-edit-project="${p.id}" title="${esc(p.number)} öffnen">${esc(p.number)} · ${esc(p.name)}</button>`;
}
function renderAllocations(){$('#allocation-rows').innerHTML=state.allocations.slice().sort(orderByDate).map(a=>{const p=project(a.project_id);return `<tr><td>${allocationProjectLink(p)}</td><td>${esc(departmentValue(p)||'–')}</td><td>${esc(allocationResourceLabel(a))}</td><td>${fmtDate(a.start_date)}</td><td>${fmtDate(a.end_date)}</td><td>${esc(allocationSummary(a))}</td><td><span class="pill ${p&&!active(p)?'done':''}">${p&&!active(p)?'Historisch / inaktiv':'Aktiv'}</span></td><td class="actions"><button type="button" class="icon-button" data-edit-allocation="${a.id}">Bearbeiten</button><button type="button" class="secondary" data-duplicate-allocation="${a.id}">Weiteren Einsatz</button><button type="button" class="danger" data-delete-allocation="${a.id}">Löschen</button></td></tr>`}).join('')||'<tr><td colspan="8" class="empty">Noch keine Zuteilungen erfasst.</td></tr>'}
const GANTT_EXPORT_FIELDS=[
 ['number','Nummer'],['name','Projekt-/Aufgabenname'],['kind','Kennzeichnung'],['department','Abteilung'],['parent_id','Hauptprojekt'],
 ['description','Beschreibung'],['client','Auftraggeber'],['leader_cis','Projektleiter CIS'],
 ['start_date','Start'],['end_date','Ende'],['status','Status'],['priority','Priorität'],
 ['progress','Fortschritt (%)'],['key_project','Schlüsselprojekt'],['it_board','Thema aus IT Board'],['has_budget','Budget vorhanden']
];
function renderGanttExportOptions(){
 const parents=projectOrder(state.projects.filter(p=>p.kind==='Projekt')).filter(p=>!p.parent_id);
 const fieldHtml=GANTT_EXPORT_FIELDS.map(([key,label])=>`<label class="export-field-option"><input type="checkbox" name="export-field" value="${key}" checked><span>${esc(label)}</span></label>`).join('');
 const statusHtml=['Geplant','In Arbeit','Pausiert','Abgeschlossen'].map(v=>`<label><input type="checkbox" name="export-status" value="${v}" checked> ${esc(v)}</label>`).join('');
 const priorityHtml=['hoch','normal','niedrig'].map(v=>`<label><input type="checkbox" name="export-priority" value="${v}" checked> ${esc(v[0].toUpperCase()+v.slice(1))}</label>`).join('');
 const boolOptions=(name,label)=>`<label>${label}<select name="${name}"><option value="all">Alle</option><option value="yes">Ja</option><option value="no">Nein</option></select></label>`;
 const selectedDepartment=$('#gantt-department-filter')?.value||'all';
 $('#gantt-export-options').innerHTML=`
 <div class="export-dialog-intro">Wähle aus, welche Vorhaben und Datenfelder in die Excel-Datei übernommen werden. Bei Auswahlfeldern kannst du die gewünschten Werte einschränken. Es werden nur markierte Felder exportiert.</div>
 <div class="export-config-grid">
  <section class="export-config-section"><h3>1. Vorhaben auswählen</h3>
   <label>Umfang<select id="gantt-export-scope"><option value="all">Projekte und Aufgaben</option><option value="projects">Nur Projekte (inkl. Unterprojekte)</option><option value="tasks">Nur Aufgaben</option></select></label>
   <label>Abteilung<select id="gantt-export-department"><option value="all" ${selectedDepartment==='all'?'selected':''}>Alle Abteilungen</option>${departmentNames().map(name=>`<option value="${xattr(name)}" ${departmentKey(name)===departmentKey(selectedDepartment)?'selected':''}>${esc(name)}</option>`).join('')}</select></label>
   <label>Hauptprojekt<select id="gantt-export-parent"><option value="all">Alle Hauptprojekte</option><option value="none">Ohne Hauptprojekt</option>${parents.map(p=>`<option value="${esc(p.id)}">${esc(p.number)} · ${esc(p.name)}</option>`).join('')}</select></label>
   <div class="export-filter-group"><strong>Status</strong><div class="export-value-options">${statusHtml}</div></div>
   <div class="export-filter-group"><strong>Priorität</strong><div class="export-value-options">${priorityHtml}</div></div>
   <div class="export-bool-filters">${boolOptions('export-key-project','Schlüsselprojekt')}${boolOptions('export-it-board','Thema aus IT Board')}${boolOptions('export-budget','Budget vorhanden')}</div>
  </section>
  <section class="export-config-section"><div class="export-fields-head"><h3>2. Exportfelder auswählen</h3><div><button type="button" class="linkbutton" id="gantt-export-select-all">Alle</button><button type="button" class="linkbutton" id="gantt-export-select-none">Keine</button></div></div><div class="export-field-grid">${fieldHtml}</div></section>
 </div>`;
 $('#gantt-export-select-all').onclick=()=>$$('#gantt-export-options input[name="export-field"]').forEach(x=>x.checked=true);
 $('#gantt-export-select-none').onclick=()=>$$('#gantt-export-options input[name="export-field"]').forEach(x=>x.checked=false);
}
function openGanttExport(){renderGanttExportOptions();$('#gantt-export-dialog').showModal()}
function runGanttExcelExport(){
 const fields=$$('#gantt-export-options input[name="export-field"]:checked').map(el=>el.value);
 if(!fields.length){message('Bitte mindestens ein Exportfeld auswählen.',true);return}
 const scope=$('#gantt-export-scope').value,parentFilter=$('#gantt-export-parent').value,department=$('#gantt-export-department')?.value||'all';
 const statuses=$$('#gantt-export-options input[name="export-status"]:checked').map(el=>el.value);
 const priorities=$$('#gantt-export-options input[name="export-priority"]:checked').map(el=>el.value);
 if(!statuses.length){message('Bitte mindestens einen Status auswählen.',true);return}
 if(!priorities.length){message('Bitte mindestens eine Priorität auswählen.',true);return}
 const booleanMatch=(value,filter)=>filter==='all'||(filter==='yes'?value===true:value===false);
 const parentIdFor=p=>p.parent_id||null;
 let records=projectOrder(state.projects).filter(p=>{
  if(scope==='projects'&&p.kind!=='Projekt')return false;
  if(scope==='tasks'&&p.kind!=='Aufgabe')return false;
  if(!departmentMatches(p,department))return false;
  if(!statuses.includes(p.status)||!priorities.includes(p.priority))return false;
  if(parentFilter==='none'&&parentIdFor(p)!==null)return false;
  if(parentFilter!=='all'&&parentFilter!=='none'&&parentIdFor(p)!==parentFilter)return false;
  if(!booleanMatch(!!p.key_project,$('#gantt-export-options [name="export-key-project"]').value))return false;
  if(!booleanMatch(!!p.it_board,$('#gantt-export-options [name="export-it-board"]').value))return false;
  if(!booleanMatch(!!p.has_budget,$('#gantt-export-options [name="export-budget"]').value))return false;
  return true;
 });
 const parentMap=new Map(state.projects.map(p=>[p.id,p]));
 const labelMap={number:'Nummer',name:'Projekt-/Aufgabenname',kind:'Kennzeichnung',department:'Abteilung',parent_id:'Hauptprojekt',description:'Beschreibung',client:'Auftraggeber',leader_cis:'Projektleiter CIS',start_date:'Start',end_date:'Ende',status:'Status',priority:'Priorität',progress:'Fortschritt (%)',key_project:'Schlüsselprojekt',it_board:'Thema aus IT Board',has_budget:'Budget vorhanden'};
 const headers=fields.map(k=>labelMap[k]);
 const data=[headers];
 for(const p of records){
  const row=fields.map(k=>{
   if(k==='parent_id'){const parent=parentMap.get(p.parent_id);return parent?`${parent.number||''} · ${parent.name||''}`:'—'}
   if(k==='department')return departmentValue(p)||'';
   if(k==='start_date'||k==='end_date')return p[k]?fmtDate(p[k]):'Termin offen';
   if(k==='progress')return effectiveProgress(p);
   if(['key_project','it_board','has_budget'].includes(k))return p[k]?'Ja':'Nein';
   return p[k]??'';
  });data.push(row);
 }
 const parameterRows=[['Exportparameter','Auswahl'],['Vorhaben',''+$('#gantt-export-scope').selectedOptions[0].textContent],['Hauptprojekt',$('#gantt-export-parent').selectedOptions[0].textContent],['Status',statuses.join(', ')],['Priorität',priorities.join(', ')],['Abteilung',department==='all'?'Alle Abteilungen':department],['Schlüsselprojekt',$('#gantt-export-options [name="export-key-project"]').selectedOptions[0].textContent],['Thema aus IT Board',$('#gantt-export-options [name="export-it-board"]').selectedOptions[0].textContent],['Budget vorhanden',$('#gantt-export-options [name="export-budget"]').selectedOptions[0].textContent],['Exportfelder',fields.map(k=>labelMap[k]).join(', ')],['Exportdatum',new Date().toLocaleString('de-CH')],['Datensätze',records.length]];
 const widths=fields.map(k=>({number:16,name:38,kind:15,department:24,parent_id:32,description:55,client:24,leader_cis:24,start_date:14,end_date:14,status:18,priority:15,progress:18,key_project:18,it_board:20,has_budget:18}[k]||18));
 const blob=createXlsx([{name:'Gantt-Export',rows:data,widths},{name:'Exportparameter',rows:parameterRows,widths:[25,80]}]);
 const stamp=new Date().toISOString().slice(0,10),url=URL.createObjectURL(blob),link=document.createElement('a');
 link.href=url;link.download=`Gantt_Export_${scope}_${stamp}.xlsx`;document.body.appendChild(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),2500);
 $('#gantt-export-dialog').close();message(`Excel-Export erstellt: ${records.length} Datensätze mit ${fields.length} ausgewählten Feldern.`);
}

function ganttExportSelection(){
 const mode=$('#gantt-type').value,needle=($('#gantt-search').value||'').trim().toLowerCase(),showTeams=$('#gantt-teams').checked,hideUndated=$('#gantt-hide-undated').checked,statuses=selectedStatuses('#gantt-status-options'),priorities=selectedPriorities('#gantt-priority-options'),department=$('#gantt-department-filter')?.value||'all';
 const all=projectOrder(),roots=all.filter(p=>p.kind==='Projekt'&&!p.parent_id),tasks=all.filter(p=>p.kind==='Aufgabe'&&!p.parent_id);
 let selected=(mode==='tasks'?tasks:mode==='parents'?roots:mode==='subs'?all.filter(p=>p.parent_id):mode==='projects'?all.filter(p=>p.kind==='Projekt'):all).filter(p=>statuses.includes(p.status)&&priorities.includes(p.priority)&&departmentMatches(p,department));
 if(needle){const matching=selected.filter(p=>[p.number,p.name,p.client,p.leader_cis,p.department].some(v=>String(v||'').toLowerCase().includes(needle)));const ids=new Set(matching.map(p=>p.id));for(const p of matching)if(p.parent_id&&mode!=='subs'){const parent=project(p.parent_id);if(parent&&statuses.includes(parent.status)&&priorities.includes(parent.priority)&&departmentMatches(parent,department))ids.add(parent.id)}selected=all.filter(p=>ids.has(p.id)&&statuses.includes(p.status)&&priorities.includes(p.priority)&&departmentMatches(p,department))}
 const selectedIds=new Set(selected.map(p=>p.id)),rows=[];
 for(const p of all){if(!selectedIds.has(p.id))continue;if(hideUndated&&(!p.start_date||!p.end_date))continue;if(p.parent_id&&state.ganttCollapsed.has(p.parent_id)&&!needle)continue;rows.push(p)}
 return {all,rows,selectedIds,showTeams};
}
function xmlEscape(v){return String(v??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&apos;')}
function excelColumn(n){let s='';while(n>0){const r=(n-1)%26;s=String.fromCharCode(65+r)+s;n=Math.floor((n-1)/26)}return s}
function makeSheetXml(rows,widths=[]){
 const maxCols=Math.max(1,...rows.map(r=>r.length)),maxRows=Math.max(1,rows.length),lastRef=excelColumn(maxCols)+maxRows;
 const cols=widths.length?`<cols>${widths.map((w,i)=>`<col min="${i+1}" max="${i+1}" width="${Number(w)||16}" customWidth="1"/>`).join('')}</cols>`:'';
 const data=rows.map((row,ri)=>`<row r="${ri+1}">${row.map((value,ci)=>{if(value===null||value===undefined||value==='')return '';const ref=excelColumn(ci+1)+(ri+1);if(typeof value==='number'&&Number.isFinite(value))return `<c r="${ref}"${ri===0?' s="1"':''}><v>${value}</v></c>`;return `<c r="${ref}" t="inlineStr"${ri===0?' s="1"':''}><is><t xml:space="preserve">${xmlEscape(value)}</t></is></c>`}).join('')}</row>`).join('');
 const filter=rows.length>1?`<autoFilter ref="A1:${lastRef}"/>`:'';
 return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><dimension ref="A1:${lastRef}"/><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><sheetFormatPr defaultRowHeight="17"/>${cols}<sheetData>${data}</sheetData>${filter}</worksheet>`;
}
function zipStoredFiles(files){
 const encoder=new TextEncoder(),locals=[],centrals=[];let offset=0;
 const table=(()=>{const t=new Uint32Array(256);for(let n=0;n<256;n++){let c=n;for(let k=0;k<8;k++)c=(c&1)?(0xedb88320^(c>>>1)):(c>>>1);t[n]=c>>>0}return t})();
 const crc32=bytes=>{let c=0xffffffff;for(const b of bytes)c=table[(c^b)&255]^(c>>>8);return (c^0xffffffff)>>>0};
 const now=new Date(),dosTime=(now.getHours()<<11)|(now.getMinutes()<<5)|Math.floor(now.getSeconds()/2),dosDate=((now.getFullYear()-1980)<<9)|((now.getMonth()+1)<<5)|now.getDate();
 const u16=(view,at,val)=>view.setUint16(at,val,true),u32=(view,at,val)=>view.setUint32(at,val>>>0,true);
 for(const [path,text] of Object.entries(files)){
  const name=encoder.encode(path),data=encoder.encode(text),crc=crc32(data),local=new Uint8Array(30+name.length),lv=new DataView(local.buffer);
  u32(lv,0,0x04034b50);u16(lv,4,20);u16(lv,6,0x0800);u16(lv,8,0);u16(lv,10,dosTime);u16(lv,12,dosDate);u32(lv,14,crc);u32(lv,18,data.length);u32(lv,22,data.length);u16(lv,26,name.length);u16(lv,28,0);local.set(name,30);locals.push(local,data);
  const central=new Uint8Array(46+name.length),cv=new DataView(central.buffer);u32(cv,0,0x02014b50);u16(cv,4,20);u16(cv,6,20);u16(cv,8,0x0800);u16(cv,10,0);u16(cv,12,dosTime);u16(cv,14,dosDate);u32(cv,16,crc);u32(cv,20,data.length);u32(cv,24,data.length);u16(cv,28,name.length);u16(cv,30,0);u16(cv,32,0);u16(cv,34,0);u16(cv,36,0);u32(cv,38,0);u32(cv,42,offset);central.set(name,46);centrals.push(central);offset+=local.length+data.length;
 }
 const centralSize=centrals.reduce((n,p)=>n+p.length,0),end=new Uint8Array(22),ev=new DataView(end.buffer);u32(ev,0,0x06054b50);u16(ev,4,0);u16(ev,6,0);u16(ev,8,centrals.length);u16(ev,10,centrals.length);u32(ev,12,centralSize);u32(ev,16,offset);u16(ev,20,0);
 return new Blob([...locals,...centrals,end],{type:'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'});
}
function createXlsx(sheets){
 const files={
  '[Content_Types].xml':'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'+sheets.map((_,i)=>`<Override PartName="/xl/worksheets/sheet${i+1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`).join('')+'</Types>',
  '_rels/.rels':'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
  'xl/workbook.xml':'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'+sheets.map((s,i)=>`<sheet name="${xmlEscape(s.name)}" sheetId="${i+1}" r:id="rId${i+1}"/>`).join('')+'</sheets></workbook>',
  'xl/_rels/workbook.xml.rels':'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'+sheets.map((s,i)=>`<Relationship Id="rId${i+1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${i+1}.xml"/>`).join('')+`<Relationship Id="rId${sheets.length+1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>`,
  'xl/styles.xml':'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><color rgb="FFFFFFFF"/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF005F93"/><bgColor indexed="64"/></patternFill></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>'
 };
 sheets.forEach((s,i)=>files[`xl/worksheets/sheet${i+1}.xml`]=makeSheetXml(s.rows,s.widths||[]));return zipStoredFiles(files);
}
async function exportGanttJpg(){
 const source=$('#gantt-chart');
 if(!source||!source.firstElementChild){message('Keine Gantt-Daten für den Bildexport vorhanden.',true);return}
 if(typeof window.html2canvas!=='function'){message('Der Bildexport konnte nicht geladen werden. Bitte Seite neu laden oder Verbindung prüfen.',true);return}
 const btn=$('#gantt-export-jpg');btn.disabled=true;btn.textContent='JPG wird erstellt …';
 let stage;
 try{
  // scrollWidth enthält die komplette Zeitachse – auch Monate ausserhalb des sichtbaren Ausschnitts.
  const fullWidth=Math.max(source.scrollWidth,source.clientWidth,900);
  const fullHeight=Math.max(source.scrollHeight,source.clientHeight,150);
  const chartCopy=source.cloneNode(true);
  chartCopy.id='gantt-chart-jpg-copy';
  chartCopy.style.width=`${fullWidth}px`;
  chartCopy.style.minWidth=`${fullWidth}px`;
  chartCopy.style.maxWidth='none';
  chartCopy.style.height='auto';
  chartCopy.style.maxHeight='none';
  chartCopy.style.overflow='visible';
  chartCopy.style.position='relative';
  chartCopy.style.background='#ffffff';
  chartCopy.scrollLeft=0;
  const inner=chartCopy.querySelector('.timeline');
  if(inner){inner.style.width='100%';inner.style.minWidth=`${fullWidth}px`;inner.style.maxWidth='none'}
  const title=document.createElement('div');
  title.style.cssText='font:700 20px system-ui,-apple-system,Segoe UI,sans-serif;color:#233d46;margin:0 0 5px 0';
  title.textContent='Gantt – Projekte/Aufgaben, Unterprojekte und Teams';
  const subtitle=document.createElement('div');
  subtitle.style.cssText='font:12px system-ui,-apple-system,Segoe UI,sans-serif;color:#738991;margin:0 0 16px 0';
  const from=$('#gantt-from').value||monthIso(new Date()),count=Number($('#gantt-count').value||12),months=getMonths(from,count);
  subtitle.textContent=`Zeitraum: ${monthLabel(months[0])} – ${monthLabel(months[months.length-1])} · ${count} Monate · Export der aktuell gefilterten und aufgeklappten Ansicht`;
  const legend=$('.gantt-legend')?.cloneNode(true);
  stage=document.createElement('div');
  stage.style.cssText=`position:fixed;left:0;top:0;z-index:-99999;width:${fullWidth+48}px;max-width:none;padding:24px;background:#ffffff;color:#233d46;box-sizing:border-box;pointer-events:none`;
  stage.append(title,subtitle,chartCopy);
  if(legend){legend.style.margin='14px 0 0';stage.append(legend)}
  document.body.appendChild(stage);
  // Ensure the browser has completed layout before rasterising the full-width clone.
  await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));
  const width=stage.scrollWidth,height=stage.scrollHeight;
  const pixelBudget=28000000;
  const scale=Math.max(0.35,Math.min(1.5,8192/width,8192/height,Math.sqrt(pixelBudget/(width*height))));
  const canvas=await window.html2canvas(stage,{backgroundColor:'#ffffff',scale,width,height,windowWidth:Math.max(window.innerWidth,width),windowHeight:Math.max(window.innerHeight,height),scrollX:0,scrollY:0,useCORS:true,logging:false});
  const blob=await new Promise((resolve,reject)=>canvas.toBlob(b=>b?resolve(b):reject(new Error('JPEG konnte nicht erzeugt werden.')),'image/jpeg',0.93));
  const url=URL.createObjectURL(blob),link=document.createElement('a');link.href=url;link.download=`Gantt_Projektportfolio_${from}_${count}M.jpg`;document.body.appendChild(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),3000);
  message(`JPG-Export erstellt: gesamte Zeitachse mit ${count} Monaten und ${Math.max(0,chartCopy.querySelectorAll('.tl-cell.tl-label').length-1)} sichtbaren Zeilen.`);
 }catch(error){console.error('Gantt-JPG-Export fehlgeschlagen',error);message('JPG-Export fehlgeschlagen: '+(error?.message||String(error)),true)}
 finally{if(stage)stage.remove();btn.disabled=false;btn.textContent='Bild exportieren (.jpg)'}
}

function renderGantt(){
 const from=$('#gantt-from').value||monthIso(new Date()),months=getMonths(from,$('#gantt-count').value||12),begin=months[0],finish=addMonths(begin,months.length),duration=finish-begin;
 const mode=$('#gantt-type').value,needle=($('#gantt-search').value||'').trim().toLowerCase(),showTeams=$('#gantt-teams').checked,hideUndated=$('#gantt-hide-undated').checked,showDescription=$('#gantt-show-description').checked,statuses=selectedStatuses('#gantt-status-options'),priorities=selectedPriorities('#gantt-priority-options'),department=$('#gantt-department-filter')?.value||'all';
 const all=projectOrder(),roots=all.filter(p=>p.kind==='Projekt'&&!p.parent_id),tasks=all.filter(p=>p.kind==='Aufgabe'&&!p.parent_id);
 let selected=(mode==='tasks'?tasks:mode==='parents'?roots:mode==='subs'?all.filter(p=>p.parent_id):mode==='projects'?all.filter(p=>p.kind==='Projekt'):all).filter(p=>statuses.includes(p.status)&&priorities.includes(p.priority)&&departmentMatches(p,department));
 if(needle){const matching=selected.filter(p=>[p.number,p.name,p.client,p.leader_cis,p.department].some(v=>String(v||'').toLowerCase().includes(needle)));const ids=new Set(matching.map(p=>p.id));for(const p of matching)if(p.parent_id&&mode!=='subs'){const parent=project(p.parent_id);if(parent&&statuses.includes(parent.status)&&priorities.includes(parent.priority)&&departmentMatches(parent,department))ids.add(parent.id)}selected=all.filter(p=>ids.has(p.id)&&statuses.includes(p.status)&&priorities.includes(p.priority)&&departmentMatches(p,department))}
 const selectedIds=new Set(selected.map(p=>p.id));const rowList=[];
 for(const p of all){if(!selectedIds.has(p.id))continue;if(hideUndated&&(!p.start_date||!p.end_date))continue;if(p.parent_id&&state.ganttCollapsed.has(p.parent_id)&&!needle)continue;rowList.push(p)}
 const c=months.length,grid=`repeating-linear-gradient(to right,#ffffff 0,#ffffff calc(${100/c}% - 1px),#e4ecee calc(${100/c}% - 1px),#e4ecee ${100/c}%)`;
 const segment=(a,b,category,label,progress,displayValue)=>{if(!a||!b)return '';let st=(new Date(a+'T12:00:00')-begin)/duration*100,ed=(new Date(b+'T12:00:00').getTime()+86400000-begin)/duration*100;st=Math.max(0,st);ed=Math.min(100,ed);if(!(ed>st))return '';const pct=Math.max(0,Math.min(100,Number(progress)||0)),width=ed-st;const value=displayValue===undefined?`${pct.toFixed(0)} %`:displayValue;const showText=width>=Math.min(18,Math.max(4.5,String(value).length*1.0));return `<div class="gantt-range gantt-${category}" title="${esc(label)} · ${fmtDate(a)}–${fmtDate(b)} · ${esc(value)}" aria-label="${esc(value)}" style="left:${st}%;width:${width}%"><div class="gantt-progress" style="width:${pct}%"></div>${showText?`<span class="gantt-bar-value ${pct>=50.5?'on-progress':''}">${esc(value)}</span>`:''}</div>`};
 const timecell=segments=>`<div class="tl-cell gantt-timecell" style="grid-column:span ${c};background:${grid}"><div class="gantt-bar gantt-slim">${segments}</div></div>`;
 let html=`<div class="timeline gantt-compact" style="--months:${c}"><div class="tl-cell tl-head gantt-label-sticky">Projekt/Aufgabe / Team / Mitarbeitende</div>${months.map(d=>`<div class="tl-cell tl-head">${esc(monthLabel(d))}</div>`).join('')}`;
 let count=0,teamCount=0;
 for(const p of rowList){const hasChildren=all.some(ch=>ch.parent_id===p.id&&selectedIds.has(ch.id)),hasAlloc=showTeams&&state.allocations.some(a=>a.project_id===p.id),foldable=hasChildren||hasAlloc,closed=state.ganttCollapsed.has(p.id);const label=`${p.parent_id?'↳ ':''}${esc(p.number)} · ${esc(p.name)}`,category=p.kind==='Aufgabe'?'task':p.parent_id?'sub':'main';
 html+=`<div class="tl-cell tl-label gantt-label-sticky gantt-kind-${category}"><div class="gantt-label-line">${foldable?`<button type="button" class="gantt-fold" data-fold="${p.id}" title="${closed?'Details aufklappen':'Details einklappen'}" aria-expanded="${!closed}" aria-label="${closed?'Aufklappen':'Einklappen'}">${closed?'▸':'▾'}</button>`:'<span class="gantt-fold-placeholder"></span>'}<button class="gantt-name ${isOverdue(p)?'overdue-project':''}" data-edit-project="${p.id}" title="${label}">${label}</button></div>${departmentValue(p)?`<small>Abteilung: ${esc(departmentValue(p))}</small>`:''}${(!p.start_date||!p.end_date)?'<small>Termin offen</small>':''}${showDescription&&p.description?`<div class="gantt-description" title="${xattr(p.description)}">${esc(p.description)}</div>`:''}</div>${timecell(segment(p.start_date,p.end_date,category,p.name,effectiveProgress(p)))}`;count++;
 if(showTeams&&!closed){const groups=new Map();for(const a of state.allocations.filter(a=>a.project_id===p.id).sort(orderByDate)){const key=a.employee_id?`employee:${a.employee_id}`:`team:${a.team_id}`;if(!groups.has(key))groups.set(key,[]);groups.get(key).push(a)}
 for(const [resourceKey,assignments] of groups){const first=assignments[0],person=first.employee_id?employee(first.employee_id):null,t=first.team_id?team(first.team_id):employeeTeam(person),resourceName=person?`${person.name} · ${t?.name||'Team'}`:(t?.name||'Team gelöscht'),summary=assignments.length===1?allocationSummary(first):`${assignments.length} separate Einsätze`,kindLabel=person?'Mitarbeiter':'Team';
 html+=`<div class="tl-cell tl-label gantt-label-sticky gantt-team" title="${esc(resourceName)}"><span>↳ ${esc(resourceName)}</span><small>${kindLabel} · ${esc(summary)}${active(p)?'':' · historisch'}</small></div>${timecell(assignments.map(a=>segment(a.start_date,a.end_date,'team',`${resourceName}: ${allocationSummary(a)}`,100,allocationShort(a))).join(''))}`;count++;teamCount++}
 }
 }
 $('#gantt-chart').innerHTML=count?html+'</div>':`<div class="empty">Keine passenden Projekte/Aufgaben in der Auswahl.</div>`;
 $('#gantt-summary').textContent=`${rowList.length} Projekte/Aufgaben · ${teamCount} Ressourcenzeilen angezeigt`;
}
function field(label,name,type='text',value='',opts={}){const req=opts.required?'required':'';const wide=opts.wide?'wide':'';const step=opts.step?`step="${opts.step}"`:'';const min=opts.min!==undefined?`min="${opts.min}"`:'';const max=opts.max!==undefined?`max="${opts.max}"`:'';const readonly=opts.readonly?'readonly aria-readonly="true"':'';return `<label class="${wide}">${esc(label)}${type==='textarea'?`<textarea name="${name}" rows="${opts.rows||2}" ${req}>${esc(value)}</textarea>`:`<input type="${type}" name="${name}" value="${xattr(value)}" ${req} ${step} ${min} ${max} ${readonly}>`}</label>`}
function select(label,name,choices,value,wide=false){return `<label class="${wide?'wide':''}">${esc(label)}<select name="${name}" required>${choices.map(([v,t])=>`<option value="${xattr(v)}" ${v===value?'selected':''}>${esc(t)}</option>`).join('')}</select></label>`}
function check(label,name,v){return `<label class="check-line"><input type="checkbox" name="${name}" ${v?'checked':''}> ${esc(label)}</label>`}
function projectFields(p={},defaultParentId=null){
 const parent=p.parent_id||defaultParentId||'',isTask=(p.kind||'Projekt')==='Aufgabe';
 const roots=state.projects.filter(x=>x.kind==='Projekt'&&!x.parent_id&&x.id!==p.id);
 const parentField=`<label>Hauptprojekt<select name="parent_id" ${isTask?'disabled aria-disabled="true" title="Für Aufgaben nicht anwendbar"':''}><option value="">${isTask?'Für Aufgaben nicht anwendbar':'Kein Hauptprojekt'}</option>${roots.map(x=>`<option value="${esc(x.id)}" ${x.id===parent?'selected':''}>${esc(x.number)} · ${esc(x.name)}</option>`).join('')}</select></label>`;
 const numberHint=`<label>Nummer<input value="${esc(p.number||'Wird beim Speichern automatisch vergeben')}" readonly></label>`;
 const kindChoices=select('Kennzeichnung *','kind',[['Projekt','Projekt'],['Aufgabe','Aufgabe']],p.kind||'Projekt');
 const derived=hasDatedSubprojects(p),progress=derived?effectiveProgress(p):(p.progress??0);
 const progressField=field(derived?'Fortschritt (%) · automatisch':'Fortschritt (%) *','progress','number',progress,{required:true,min:0,max:100,step:1,readonly:derived});
 const progressHint=derived?'<p class="subtle wide derived-progress-note">Der Fortschritt des Hauptprojekts wird zeitgewichtet aus den Fortschritten seiner datierten Unterprojekte über die gesamte Laufzeit des Hauptprojekts berechnet. Tage ohne aktives Unterprojekt zählen mit 0 %.</p>':'';
 const inheritedDepartment=p.parent_id?projectDepartment(project(p.parent_id)):'';
 return numberHint+field('Projekt-/Aufgabenname *','name','text',p.name||'',{required:true})+`<label>Abteilung<input name="department" list="department-options" value="${xattr(p.department||inheritedDepartment)}" placeholder="Abteilung eingeben oder auswählen"></label>`+kindChoices+field('Beschreibung','description','textarea',p.description||'',{wide:true,rows:2})+parentField+field('Auftraggeber','client','text',p.client||'')+field('Projektleiter CIS','leader_cis','text',p.leader_cis||'')+field('Start (optional)','start_date','date',p.start_date||'')+field('Ende (optional)','end_date','date',p.end_date||'')+select('Status *','status',['Geplant','In Arbeit','Pausiert','Abgeschlossen'].map(s=>[s,s]),p.status||'Geplant')+select('Priorität *','priority',['niedrig','normal','hoch'].map(s=>[s,s]),p.priority||'normal')+progressField+progressHint+`<p class="subtle wide">Ohne Start- und Enddatum erscheint das Vorhaben in der Liste, jedoch noch nicht als Balken im Gantt. Termine können später erfasst werden.</p>`+check('Schlüsselprojekt','key_project',p.key_project)+check('Thema aus IT Board','it_board',p.it_board)+check('Budget vorhanden','has_budget',p.has_budget)
}
function teamFields(t={}){return field('Teamname *','name','text',t.name||'',{required:true,wide:true})+`<label>Abteilung<input name="department" list="department-options" value="${xattr(t.department||'')}" placeholder="Abteilung eingeben oder auswählen"></label>`+field('Manuelle Fallback-Kapazität in FTE *','capacity_fte','number',t.capacity_fte??1,{required:true,min:0,step:0.05})+field('Betrieb (FTE) – manuelle Fallback-Kapazität *','operations_fte','number',t.operations_fte??0,{required:true,min:0,step:0.05})+field('Beschreibung','description','textarea',t.description||'',{wide:true})+`<p class="subtle wide">Diese beiden FTE-Werte gelten nur, solange keine Mitarbeitenden im Team erfasst sind. Sobald Mitarbeitende vorhanden sind, werden Betriebs- und Projektanteil pro Person definiert und aus Beschäftigungsgrad sowie Abwesenheiten berechnet.</p>`}
function employeeFields(e={},teamId=null){
 const shares=employeeShareDefaults(e,teamId);
 return field('Name Mitarbeitende/r *','name','text',e.name||'',{required:true})+select('Team *','team_id',state.teams.map(t=>[t.id,t.name]),e.team_id||teamId||state.teams[0]?.id||'')+field('Beschäftigungsgrad (%) *','employment_percent','number',e.employment_percent??100,{required:true,min:0,max:100,step:'any'})+field('Verfügbarkeit für Betrieb (%) *','operations_percent','number',shares.operations,{required:true,min:0,max:100,step:0.01})+field('Verfügbarkeit für Projekte (%) *','projects_percent','number',shares.projects,{required:true,min:0,max:100,step:0.01})+`<p class="subtle wide" id="employee-split-help">Betrieb und Projekte müssen zusammen 100 % der individuellen Verfügbarkeit ergeben. Die Aufteilung wird nach Beschäftigungsgrad und Abwesenheiten angewendet.</p>`+check('Aktiv','active',e.active!==false)+field('Beschreibung','description','textarea',e.description||'',{wide:true});
}
function syncEmployeeSplit(changedName){
 const form=$('#entity-form');if(!form||state.modal?.type!=='employee')return;
 const operations=form.elements.operations_percent,projects=form.elements.projects_percent;if(!operations||!projects)return;
 const source=changedName==='projects_percent'?projects:operations,value=Number(source.value);
 if(!Number.isFinite(value))return;
 const normalized=Math.round(Math.max(0,Math.min(100,value))*100)/100;source.value=normalized.toFixed(2).replace(/\.00$/,'');
 const target=changedName==='projects_percent'?operations:projects;target.value=(100-normalized).toFixed(2).replace(/\.00$/,'');
 const help=$('#employee-split-help');if(help)help.textContent=`Aufteilung: ${Number(operations.value||0).toLocaleString('de-CH')} % Betrieb + ${Number(projects.value||0).toLocaleString('de-CH')} % Projekte = 100 %. Die Aufteilung wird nach Beschäftigungsgrad und Abwesenheiten angewendet.`;
}
function absenceFields(a={},employeeId=null){return select('Mitarbeitende/r *','employee_id',state.employees.map(e=>[e.id,`${e.name} · ${employeeTeam(e)?.name||'Team'}`]),a.employee_id||employeeId||state.employees[0]?.id||'')+select('Abwesenheitsart *','absence_type',[['Ferien','Ferien'],['Krankheit','Krankheit'],['Weiterbildung','Weiterbildung'],['Militär/Zivildienst','Militär/Zivildienst'],['Unbezahlt','Unbezahlt'],['Sonstiges','Sonstiges']],a.absence_type||'Ferien')+field('Beginn *','start_date','date',a.start_date||dateIso(new Date()),{required:true})+field('Ende *','end_date','date',a.end_date||dateIso(new Date()),{required:true})+field('Bemerkung','description','text',a.description||'',{wide:true})}
function allocationFields(a={}){a=a||{};const hasHours=a.hours_total!==null&&a.hours_total!==undefined,unit=a.effort_unit==='days'?'days':hasHours?'hours':'fte',resourceType=a.employee_id?'employee':'team';return select('Projekt/Aufgabe *','project_id',projectOrder().map(p=>[p.id,pathLabel(p)]),a.project_id||state.projects[0]?.id||'')+select('Zuteilungsart *','resource_type',[['team','Ganzes Team'],['employee','Einzelne/r Mitarbeitende/r']],resourceType)+`<div id="team-resource-field">${select('Team *','team_id',state.teams.map(t=>[t.id,t.name]),a.team_id||state.teams[0]?.id||'')}</div><div id="employee-resource-field">${select('Mitarbeitende/r *','employee_id',state.employees.filter(e=>e.active!==false||e.id===a.employee_id).map(e=>[e.id,`${e.name}${e.active===false?' (inaktiv)':''} · ${employeeTeam(e)?.name||'Team'}`]),a.employee_id||state.employees.find(e=>e.active!==false)?.id||'')}</div>`+field('Beginn *','start_date','date',a.start_date||dateIso(new Date()),{required:true})+field('Ende *','end_date','date',a.end_date||dateIso(new Date()),{required:true})+select('Planungsart','planning_mode',[['fte','FTE (durchschnittlich)'],['days','Personentage (Gesamtaufwand)'],['hours','Stunden (Gesamtaufwand)']],unit,true)+`<div id="plan-fte">${field('Zuteilung (FTE)','fte','number',a.fte??0.2,{min:0.001,step:'any'})}</div><div id="plan-days">${field('Aufwand (Personentage)','days_total','number',hasHours?Number(a.hours_total)/8:2,{min:0.001,step:'any'})}</div><div id="plan-hours">${field('Aufwand (Stunden)','hours_total','number',a.hours_total??40,{min:0.001,step:'any'})}</div><p class="subtle wide" id="hours-preview">Bei Tagen und Stunden wird mit 8 Stunden je Arbeitstag (Mo–Fr) gerechnet. Feiertage bleiben unberücksichtigt.</p><p class="subtle wide">Bei Einzelzuweisungen wird die Belastung dem Team der ausgewählten Person zugerechnet. Beschäftigungsgrad und Abwesenheiten reduzieren die verfügbare Kapazität. Mehrere Einsätze bleiben getrennt erfasst.</p>`}
function updateAllocationMode(){const form=$('#entity-form');if(!form||state.modal?.type!=='allocation')return;const mode=form.elements.planning_mode.value,resourceType=form.elements.resource_type.value;$('#plan-hours').classList.toggle('hidden',mode!=='hours');$('#plan-days').classList.toggle('hidden',mode!=='days');$('#plan-fte').classList.toggle('hidden',mode!=='fte');$('#team-resource-field').classList.toggle('hidden',resourceType!=='team');$('#employee-resource-field').classList.toggle('hidden',resourceType!=='employee');form.elements.team_id.disabled=resourceType!=='team';form.elements.employee_id.disabled=resourceType!=='employee';form.elements.hours_total.required=mode==='hours';form.elements.days_total.required=mode==='days';form.elements.fte.required=mode==='fte';form.elements.hours_total.disabled=mode!=='hours';form.elements.days_total.disabled=mode!=='days';form.elements.fte.disabled=mode!=='fte';const days=workdays(form.elements.start_date.value,form.elements.end_date.value),num=Number(mode==='days'?form.elements.days_total.value:form.elements.hours_total.value)||0,total=mode==='days'?num*8:num;$('#hours-preview').textContent=mode==='fte'?'FTE ist die durchschnittlich zugewiesene Kapazität im gewählten Zeitraum.':`${days} Arbeitstage im Zeitraum · ${total.toLocaleString('de-CH')} Aufwandstunden entsprechen durchschnittlich ${(days?total/(days*8):0).toFixed(2)} FTE (8 h/Arbeitstag, ohne Feiertage).`}

function openModal(type,id,defaultParentId=null,allocationDefaults=null){
 if(type==='allocation'&&(!state.projects.length||(!state.teams.length&&!state.employees.length))){message('Zuerst mindestens ein Team und ein Projekt/Aufgabe erfassen.',true);return}
 state.modal={type,id,defaultParentId,defaultTeamId:allocationDefaults?.team_id||defaultParentId};
 const p=(type==='project'?project(id):type==='team'?team(id):type==='employee'?employee(id):type==='absence'?(id?state.absences.find(a=>a.id===id):allocationDefaults):(id?state.allocations.find(a=>a.id===id):allocationDefaults))||{};
 const titles={project:'Projekt/Aufgabe',team:'Team',employee:'Mitarbeitende/r',absence:'Abwesenheit',allocation:'Ressourcenzuteilung'};
 $('#modal-title').textContent=titles[type]||'Eintrag';$('#modal-label').textContent=id?'BEARBEITEN':'NEU ERFASSEN';
 $('#modal-fields').innerHTML=type==='project'?projectFields(p,defaultParentId):type==='team'?teamFields(p):type==='employee'?employeeFields(p,defaultParentId):type==='absence'?absenceFields(p,defaultParentId):allocationFields(p);
 $('#modal-extra').innerHTML=type==='project'&&id?renderProjectExtras(id):type==='employee'&&id?renderEmployeeExtras(id):'';
 const kind=$('#entity-form select[name="kind"]'),parent=$('#entity-form select[name="parent_id"]');
 if(kind&&parent){if(id){kind.disabled=true;parent.disabled=true}else{kind.addEventListener('change',()=>{if(kind.value==='Aufgabe'){parent.value='';parent.disabled=true;parent.title='Für Aufgaben nicht anwendbar'}else{parent.disabled=false;parent.title=''}});if(kind.value==='Aufgabe'){parent.value='';parent.disabled=true;parent.title='Für Aufgaben nicht anwendbar'}}}
 if(type==='allocation')updateAllocationMode();if($('#modal').open)$('#modal').close();$('#modal').showModal();
}
function renderEmployeeExtras(id){const abs=state.absences.filter(a=>a.employee_id===id).sort((a,b)=>a.start_date.localeCompare(b.start_date));return `<section class="detail-panel"><h3>Abwesenheiten (${abs.length})</h3>${abs.map(a=>`<div class="item-row employee-absence-row"><span><strong>${esc(a.absence_type)}</strong> · ${fmtDate(a.start_date)} – ${fmtDate(a.end_date)} ${a.description?`· ${esc(a.description)}`:''}</span><span><button type="button" class="secondary" data-edit-absence="${a.id}">Bearbeiten</button><button type="button" class="danger" data-delete-absence="${a.id}">Löschen</button></span></div>`).join('')||'<p class="subtle">Keine Abwesenheiten erfasst.</p>'}<button type="button" class="secondary" data-add-absence="${id}">+ Abwesenheit erfassen</button> <button type="button" class="danger" data-delete-employee="${id}">Mitarbeiter/in löschen</button></section>`}
function renderProjectExtras(id){const comments=state.comments.filter(c=>c.project_id===id).sort((a,b)=>b.created_at.localeCompare(a.created_at)),files=state.attachments.filter(a=>a.project_id===id),alloc=state.allocations.filter(a=>a.project_id===id),p=project(id);return `<section class="detail-panel"><h3>Ressourceneinsatz ${p&&!active(p)?'(Historie – nicht in Auslastung)':''}</h3>${alloc.map(a=>`<div class="item-row allocation-detail-row"><span>${esc(allocationResourceLabel(a))} · ${esc(allocationSummary(a))} · ${fmtDate(a.start_date)}–${fmtDate(a.end_date)}</span><span class="allocation-row-actions"><button type="button" class="icon-button" data-edit-allocation="${a.id}">Bearbeiten</button><button type="button" class="secondary" data-duplicate-allocation="${a.id}">Weiterer Einsatz</button><button type="button" class="danger" data-delete-allocation="${a.id}">Löschen</button></span></div>`).join('')||'<p class="subtle">Keine Zuteilungen.</p>'}<div class="allocation-extra-actions"><button type="button" class="secondary" data-add-allocation-to="${id}">+ Team- oder Einzelzuteilung erfassen</button></div><h3>Kommentare mit Zeitstempel</h3>${comments.map(c=>`<div class="item-row"><small>${new Date(c.created_at).toLocaleString('de-CH')} · ${esc(c.author_email||'')}</small><p>${esc(c.body)}</p></div>`).join('')||'<p class="subtle">Noch keine Kommentare.</p>'}<div class="comment-entry"><textarea id="comment-body" placeholder="Kommentar erfassen ..." aria-label="Neuer Kommentar"></textarea><button type="button" class="secondary" id="add-comment">Kommentar speichern</button></div><h3>Anhänge (privat)</h3><div class="attachments">${files.map(f=>`<div class="item-row attach-entry"><span>${esc(f.file_name)} <small>(${Math.round(f.size_bytes/1024)} KB)</small></span><span><button type="button" class="icon-button" data-download="${f.id}">Öffnen</button> <button type="button" class="danger" data-remove-file="${f.id}">Löschen</button></span></div>`).join('')||'<p class="subtle">Noch keine Anhänge.</p>'}</div><div class="comment-entry"><label>Datei hochladen (max. 10 MB)<input id="attachment-file" type="file"></label><button type="button" class="secondary" id="upload-file">Anhang hinzufügen</button></div></section>`}

async function saveEntity(e){
 e.preventDefault();const {type,id}=state.modal||{};if(!type)return;const saveButton=$('#save-modal');saveButton.disabled=true;const form=$('#entity-form'),f=new FormData(form),v=Object.fromEntries(f.entries());
 try{
  let table,record;
  if(type==='project'){
   table='projects';record={name:v.name.trim(),kind:v.kind||project(id)?.kind||'Projekt',leader_cis:v.leader_cis.trim(),client:v.client.trim(),status:v.status,priority:v.priority,progress:Number(v.progress),start_date:v.start_date||null,end_date:v.end_date||null,key_project:f.has('key_project'),it_board:f.has('it_board'),has_budget:f.has('has_budget'),description:v.description.trim(),department:normalizeDepartment(v.department)||null};
   record.parent_id=record.kind==='Aufgabe'?null:(id?(project(id)?.parent_id||null):(v.parent_id||state.modal.defaultParentId||null));if(record.parent_id&&!record.department)record.department=projectDepartment(project(record.parent_id))||null;if(record.parent_id&&record.kind!=='Projekt')throw Error('Nur Projekte können Unterprojekte sein.');if(record.status==='Abgeschlossen')record.progress=100;else if(id&&hasDatedSubprojects(project(id)))record.progress=Number(project(id).progress)||0;if(id)delete record.kind;if(record.progress<0||record.progress>100)throw Error('Fortschritt muss zwischen 0 und 100 % liegen.');
  }else if(type==='team'){
   table='teams';record={name:v.name.trim(),capacity_fte:Number(v.capacity_fte),operations_fte:Number(v.operations_fte),description:v.description.trim(),department:normalizeDepartment(v.department)||null};if(!state.employees.some(e=>e.team_id===(id||''))&&record.operations_fte>record.capacity_fte)throw Error('Der Betrieb darf die manuelle Fallback-Kapazität nicht überschreiten.');
  }else if(type==='employee'){
   table='employees';record={name:v.name.trim(),team_id:v.team_id,employment_percent:Number(v.employment_percent),operations_percent:Number(Number(v.operations_percent).toFixed(2)),projects_percent:Number(Number(v.projects_percent).toFixed(2)),active:f.has('active'),description:(v.description||'').trim()};if(!record.name)throw Error('Bitte einen Namen erfassen.');if(!Number.isFinite(record.employment_percent)||record.employment_percent<0||record.employment_percent>100)throw Error('Beschäftigungsgrad muss zwischen 0 und 100 % liegen.');if(!Number.isFinite(record.operations_percent)||record.operations_percent<0||record.operations_percent>100||!Number.isFinite(record.projects_percent)||record.projects_percent<0||record.projects_percent>100)throw Error('Die Anteile für Betrieb und Projekte müssen jeweils zwischen 0 und 100 % liegen.');if(Math.abs(record.operations_percent+record.projects_percent-100)>0.001)throw Error('Betrieb und Projekte müssen zusammen 100 % ergeben.');if(id&&employee(id)?.team_id!==record.team_id&&state.allocations.some(a=>a.employee_id===id))throw Error('Das Team kann nicht gewechselt werden, solange Einzelzuteilungen in der Historie oder Planung bestehen. So bleibt die Teamzuordnung in Auswertungen eindeutig. Für einen Teamwechsel bitte eine neue Mitarbeitenden-Zuordnung erfassen und die bisherige Person deaktivieren.');
  }else if(type==='absence'){
   table='employee_absences';record={employee_id:v.employee_id,absence_type:v.absence_type,start_date:v.start_date,end_date:v.end_date,description:(v.description||'').trim()};if(!record.start_date||!record.end_date||record.start_date>record.end_date)throw Error('Bitte einen gültigen Abwesenheitszeitraum erfassen.');
  }else{
   table='allocations';const resourceType=v.resource_type;const selectedEmployee=resourceType==='employee'?employee(v.employee_id):null;record={project_id:v.project_id,team_id:resourceType==='team'?v.team_id:selectedEmployee?.team_id,employee_id:resourceType==='employee'?v.employee_id:null,start_date:v.start_date,end_date:v.end_date};
   if(resourceType==='employee'&&(!selectedEmployee||selectedEmployee.active===false))throw Error('Bitte eine aktive Person auswählen.');if(resourceType==='team'&&!team(record.team_id))throw Error('Bitte ein gültiges Team auswählen.');
   if(v.planning_mode!=='fte'){const days=workdays(v.start_date,v.end_date),amount=Number(v.planning_mode==='days'?v.days_total:v.hours_total),hours=amount*(v.planning_mode==='days'?8:1);if(days<1)throw Error('Der Zeitraum muss mindestens einen Arbeitstag enthalten.');if(!Number.isFinite(amount)||amount<=0)throw Error('Der Aufwand muss positiv sein.');record.hours_total=hours;record.effort_unit=v.planning_mode;record.fte=Number((hours/(days*8)).toFixed(6))}else{record.hours_total=null;record.effort_unit='fte';record.fte=Number(v.fte);if(!Number.isFinite(record.fte)||record.fte<=0)throw Error('Die Zuteilung muss positiv sein.')}
  }
  if(type==='project'&&Boolean(record.start_date)!==Boolean(record.end_date))throw Error('Bitte entweder Start und Ende beide erfassen oder beide offen lassen.');
  if((type==='project'||type==='allocation'||type==='absence')&&record.end_date&&record.start_date>record.end_date)throw Error('Ende muss nach dem Beginn liegen.');
  if(type==='allocation'){
   const p=project(record.project_id);if(p&&(!p.start_date||!p.end_date))throw Error('Für Ressourcenzuteilungen müssen zuerst die Start- und Endtermine des Vorhabens eingetragen werden.');if(p&&(record.start_date<p.start_date||record.end_date>p.end_date))throw Error('Zuteilung muss innerhalb der Projekt-/Aufgabenlaufzeit liegen.');
  }
  if(id){const saved=await request(state.db.from(table).update(record).eq('id',id).select('id'));if(!saved?.length)throw Error('Keine Zeile aktualisiert: Datenbankberechtigung und Datensatz-ID prüfen.')}else{const saved=await request(state.db.from(table).insert(record).select('id'));if(!saved?.length)throw Error('Es wurde kein Datensatz gespeichert. Bitte Datenbankrechte prüfen.')}
  $('#modal').close();state.modal=null;await load();message('Änderungen zentral gespeichert.');
 }catch(err){if(type==='allocation'&&(err.code==='23505'||/duplicate key|unique constraint/i.test(err.message||'')))fail(new Error('Die Datenbank verhindert diese zusätzliche Zuteilung durch eine UNIQUE-Regel. '+(err.message||'')));else fail(err)}finally{saveButton.disabled=false}
}
async function addComment(){const body=($('#comment-body').value||'').trim();if(!body)return message('Bitte Kommentar eingeben.',true);try{await request(state.db.from('comments').insert({project_id:state.modal.id,body,author_email:state.user.email}));await load();openModal('project',state.modal.id);message('Kommentar gespeichert.')}catch(err){fail(err)}}
async function uploadAttachment(){const file=$('#attachment-file')?.files?.[0];if(!file)return message('Bitte zuerst eine Datei auswählen.',true);if(file.size>10*1024*1024)return message('Maximale Dateigrösse: 10 MB.',true);const projectId=state.modal?.id;if(!projectId)return;const path=`${projectId}/${crypto.randomUUID()}`;try{await request(state.db.storage.from('portfolio-attachments').upload(path,file,{contentType:file.type||'application/octet-stream',upsert:false}));try{await request(state.db.from('attachments').insert({project_id:projectId,file_name:file.name,storage_path:path,size_bytes:file.size,uploaded_by:state.user.id}))}catch(e){await state.db.storage.from('portfolio-attachments').remove([path]);throw e}await load();openModal('project',projectId);message('Datei zentral hochgeladen.')}catch(e){fail(e)}}
async function downloadAttachment(id){const f=state.attachments.find(x=>x.id===id);if(!f)return;try{const {data,error}=await state.db.storage.from('portfolio-attachments').createSignedUrl(f.storage_path,60);if(error)throw error;window.open(data.signedUrl,'_blank','noopener,noreferrer')}catch(e){fail(e)}}
async function removeAttachment(id){const f=state.attachments.find(x=>x.id===id);if(!f||!confirm(`Anhang «${f.file_name}» löschen?`))return;try{await request(state.db.storage.from('portfolio-attachments').remove([f.storage_path]));await request(state.db.from('attachments').delete().eq('id',f.id));await load();openModal('project',f.project_id);message('Anhang gelöscht.')}catch(e){fail(e)}}
async function removeAllocation(id){const a=state.allocations.find(x=>x.id===id);if(!a)return message('Zuteilung nicht gefunden. Bitte Seite aktualisieren.',true);if(!confirm(`Diesen einzelnen Einsatz wirklich löschen?\n${allocationResourceLabel(a)} · ${fmtDate(a.start_date)} bis ${fmtDate(a.end_date)} · ${allocationSummary(a)}`))return;const parentId=state.modal?.type==='project'?state.modal.id:null;try{const removed=await request(state.db.from('allocations').delete().eq('id',id).select('id'));if(!removed?.length)throw Error('Zuteilung wurde nicht gelöscht. Bitte Datenbankberechtigungen prüfen.');await load();if(parentId)openModal('project',parentId);message('Einzelner Einsatz gelöscht. Auslastung und Gantt aktualisiert.')}catch(e){fail(e)}}
async function removeProject(id){
 const root=project(id);if(!root)return message('Projekt/Aufgabe nicht gefunden. Bitte Ansicht aktualisieren.',true);
 try{
  // Fresh hierarchy read ensures all descendants are included, even if the list is filtered.
  const all=await request(state.db.from('projects').select('id,parent_id,number,name'));
  const byParent=new Map();for(const row of all){const key=row.parent_id||'__ROOT__';if(!byParent.has(key))byParent.set(key,[]);byParent.get(key).push(row)}
  const ordered=[],visited=new Set();
  const collect=pid=>{if(visited.has(pid))throw new Error('Zyklische Projektzuordnung erkannt. Löschung abgebrochen.');visited.add(pid);for(const child of (byParent.get(pid)||[]))collect(child.id);ordered.push(pid)};
  collect(id);
  const childCount=Math.max(0,ordered.length-1);
  const label=root.number?`${root.number} · ${root.name}`:root.name;
  const detail=root.kind==='Projekt'&&!root.parent_id&&childCount?`\n\nEs werden auch ${childCount} Unterprojekt(e) und alle darunterliegenden Daten gelöscht.`:childCount?`\n\nEs werden auch ${childCount} untergeordnete Einträge gelöscht.`:'';
  if(!confirm(`Soll «${label}» wirklich dauerhaft gelöscht werden?${detail}\n\nZugehörige Teamzuteilungen, Kommentare und Anhänge werden ebenfalls gelöscht. Diese Aktion kann nicht rückgängig gemacht werden.`))return;
  const ids=ordered;
  const files=state.attachments.filter(a=>ids.includes(a.project_id));
  const paths=files.map(f=>f.storage_path).filter(Boolean);
  if(paths.length){await request(state.db.storage.from('portfolio-attachments').remove(paths));}
  // Remove dependent records explicitly; the self-reference uses ON DELETE RESTRICT.
  await request(state.db.from('attachments').delete().in('project_id',ids));
  await request(state.db.from('comments').delete().in('project_id',ids));
  await request(state.db.from('allocations').delete().in('project_id',ids));
  for(const pid of ordered){
   const removed=await request(state.db.from('projects').delete().eq('id',pid).select('id'));
   if(!removed?.length)throw new Error(`Eintrag ${pid} wurde nicht gelöscht. Bitte DELETE-Rechte und RLS-Richtlinien prüfen.`);
  }
  if(state.modal?.type==='project')$('#modal').close();state.modal=null;
  await load();message(`«${label}» und ${childCount} untergeordnete Einträge wurden gelöscht.`);
 }catch(error){fail(new Error('Löschen fehlgeschlagen: '+(error?.message||String(error))+' Prüfe die beigefügte SQL-Berechtigungsmigration.'));}
}
async function removeAbsence(id){const a=state.absences.find(x=>x.id===id);if(!a||!confirm(`Abwesenheit ${a.absence_type} vom ${fmtDate(a.start_date)} bis ${fmtDate(a.end_date)} löschen?`))return;try{await request(state.db.from('employee_absences').delete().eq('id',id));await load();const e=employee(a.employee_id);if(e)openModal('employee',e.id);message('Abwesenheit gelöscht.')}catch(err){fail(err)}}
async function removeTeam(id){
 const t=team(id);if(!t)return message('Team nicht gefunden. Bitte Ansicht aktualisieren.',true);
 try{
  // Fresh dependency check: never cascade-delete employees or resource allocations.
  const [members,allocations]=await Promise.all([
   request(state.db.from('employees').select('id').eq('team_id',id)),
   request(state.db.from('allocations').select('id').eq('team_id',id))
  ]);
  const memberCount=members.length,allocationCount=allocations.length;
  if(memberCount||allocationCount){
   const details=[];if(memberCount)details.push(`${memberCount} Mitarbeitende/r`);if(allocationCount)details.push(`${allocationCount} Zuteilung(en)`);
   message(`Team «${t.name}» kann noch nicht gelöscht werden. Zugeordnet sind ${details.join(' und ')}. Bitte Mitarbeitende und Zuteilungen zuerst entfernen oder anderen Teams zuordnen. Es wurden keine Daten verändert.`,true);
   return;
  }
  if(!confirm(`Team «${t.name}» wirklich dauerhaft löschen?

Das Team hat keine Mitarbeitenden und keine Zuteilungen. Diese Aktion kann nicht rückgängig gemacht werden.`))return;
  const removed=await request(state.db.from('teams').delete().eq('id',id).select('id'));
  if(!removed?.length)throw new Error('Team wurde nicht gelöscht. Bitte die DELETE-Berechtigung für die Tabelle teams prüfen.');
  await load();message(`Team «${t.name}» wurde gelöscht.`);
 }catch(err){
  const text=String(err?.message||err);
  if(err?.code==='23503')fail(new Error('Team kann nicht gelöscht werden, weil noch abhängige Datensätze bestehen. Bitte Mitarbeitende und Zuteilungen zuerst entfernen oder umordnen.'));
  else if(err?.code==='42501'||/permission|policy|rls/i.test(text))fail(new Error('Team-Löschung nicht erlaubt. Bitte zuerst die SQL-Migration 06-team-loeschen.sql in Supabase ausführen.'));
  else fail(err);
 }
}
async function removeEmployee(id){const e=employee(id);if(!e||!confirm(`Mitarbeiter/in «${e.name}» wirklich löschen? Zugehörige Abwesenheiten und Einzelzuteilungen werden ebenfalls gelöscht. Teamzuteilungen bleiben bestehen.`))return;try{await request(state.db.from('employees').delete().eq('id',id));await load();message('Mitarbeiter/in und zugehörige Einzelzuteilungen gelöscht.')}catch(err){fail(err)}}
function bind(){ $('#kpis').addEventListener('click',e=>{const chip=e.target.closest('[data-kpi-filter]');if(chip)applyKpiFilter(chip)}); $$('.nav').forEach(b=>b.onclick=()=>setView(b.dataset.view));$('#new-project').onclick=()=>openModal('project');$('#new-team').onclick=()=>openModal('team');$('#new-allocation').onclick=()=>openModal('allocation');$('#refresh').onclick=()=>load().then(()=>message('Daten aktualisiert.')).catch(fail);$('#close-modal').onclick=$('#cancel-modal').onclick=()=>$('#modal').close();$('#entity-form').addEventListener('submit',saveEntity);$('#entity-form').addEventListener('invalid',e=>{const field=e.target;message('Eingabe ungültig: '+(field.closest('label')?.textContent?.trim()||field.name||'Eingabefeld')+'. '+field.validationMessage,true)},true);$('#entity-form').addEventListener('input',e=>{if(state.modal?.type==='allocation'&&['planning_mode','resource_type','hours_total','days_total','start_date','end_date'].includes(e.target.name))updateAllocationMode();if(state.modal?.type==='employee'&&['operations_percent','projects_percent'].includes(e.target.name))syncEmployeeSplit(e.target.name)});$('#entity-form').addEventListener('change',e=>{if(state.modal?.type==='allocation')updateAllocationMode();if(state.modal?.type==='employee'&&['operations_percent','projects_percent'].includes(e.target.name))syncEmployeeSplit(e.target.name);if(state.modal?.type==='project'&&e.target.name==='status'&&e.target.value==='Abgeschlossen'){const progress=$('#entity-form [name="progress"]');if(progress)progress.value='100'}});$$('#project-status-options input[type=checkbox]').forEach(i=>i.addEventListener('change',renderProjects));$$('#project-priority-options input[type=checkbox]').forEach(i=>i.addEventListener('change',renderProjects));$$('#gantt-status-options input[type=checkbox]').forEach(i=>i.addEventListener('change',renderGantt));$$('#gantt-priority-options input[type=checkbox]').forEach(i=>i.addEventListener('change',renderGantt));for(const s of ['load-from','load-count','load-type','gantt-from','gantt-count','gantt-type','gantt-search','gantt-teams','gantt-hide-undated','gantt-show-description','project-search','project-kind-filter','project-department-filter','load-department-filter','gantt-department-filter']){const el=$("#"+s);el.addEventListener('input',render);el.addEventListener('change',render)}$('#load-team-filter').addEventListener('change',()=>{const selected=$('#load-team-filter').value;if(selected!=='all')state.loadExpanded.add(selected);render()});$('#current-load-from').addEventListener('input',()=>syncCurrentLoadPeriod('current-load-from'));$('#current-load-from').addEventListener('change',()=>syncCurrentLoadPeriod('current-load-from'));$('#current-load-to').addEventListener('input',()=>syncCurrentLoadPeriod('current-load-to'));$('#current-load-to').addEventListener('change',()=>syncCurrentLoadPeriod('current-load-to'));$('#load-view-bars').addEventListener('click',()=>{state.loadChartMode='bar';renderCurrentLoad()});$('#load-view-pie').addEventListener('click',()=>{state.loadChartMode='pie';renderCurrentLoad()});$('#projects-export-xlsx').addEventListener('click',exportProjectsXlsx);$('#gantt-export-xlsx-open').addEventListener('click',openGanttExport);$('#gantt-export-form').addEventListener('submit',e=>{e.preventDefault();try{runGanttExcelExport()}catch(err){console.error(err);message('Excel-Export fehlgeschlagen: '+(err?.message||String(err)),true)}});$('#gantt-export-cancel').onclick=()=>$('#gantt-export-dialog').close();$('#gantt-export-close').onclick=()=>$('#gantt-export-dialog').close();$('#gantt-export-jpg').addEventListener('click',exportGanttJpg);document.body.addEventListener('change',e=>{const select=e.target.closest('select[data-inline-project-field]');if(select)updateInlineProjectField(select).catch(fail)});
 document.body.addEventListener('click',e=>{const fold=e.target.closest('[data-load-fold]');if(fold){const id=fold.dataset.loadFold;state.loadExpanded.has(id)?state.loadExpanded.delete(id):state.loadExpanded.add(id);renderLoads();return;}const b=e.target.closest('[data-fold],#gantt-collapse-all,#gantt-expand-all,[data-new-subproject],[data-edit-project],[data-delete-project],[data-edit-team],[data-delete-team],[data-add-employee],[data-edit-employee],[data-delete-employee],[data-add-absence],[data-edit-absence],[data-delete-absence],[data-edit-allocation],[data-delete-allocation],[data-duplicate-allocation],[data-add-allocation-to],[data-download],[data-remove-file],[data-go],#add-comment,#upload-file');if(!b)return;if(b.dataset.fold){state.ganttCollapsed.has(b.dataset.fold)?state.ganttCollapsed.delete(b.dataset.fold):state.ganttCollapsed.add(b.dataset.fold);renderGantt()}else if(b.id==='gantt-collapse-all'){for(const p of state.projects)state.ganttCollapsed.add(p.id);renderGantt()}else if(b.id==='gantt-expand-all'){state.ganttCollapsed.clear();renderGantt()}else if(b.dataset.newSubproject)openModal('project',null,b.dataset.newSubproject);else if(b.dataset.editProject)openModal('project',b.dataset.editProject);else if(b.dataset.deleteProject)removeProject(b.dataset.deleteProject);else if(b.dataset.editTeam)openModal('team',b.dataset.editTeam);else if(b.dataset.deleteTeam)removeTeam(b.dataset.deleteTeam);else if(b.dataset.addEmployee)openModal('employee',null,b.dataset.addEmployee);else if(b.dataset.editEmployee)openModal('employee',b.dataset.editEmployee);else if(b.dataset.deleteEmployee)removeEmployee(b.dataset.deleteEmployee);else if(b.dataset.addAbsence)openModal('absence',null,b.dataset.addAbsence);else if(b.dataset.editAbsence)openModal('absence',b.dataset.editAbsence);else if(b.dataset.deleteAbsence)removeAbsence(b.dataset.deleteAbsence);else if(b.dataset.editAllocation)openModal('allocation',b.dataset.editAllocation);else if(b.dataset.deleteAllocation)removeAllocation(b.dataset.deleteAllocation);else if(b.dataset.duplicateAllocation){const original=state.allocations.find(a=>a.id===b.dataset.duplicateAllocation);if(original)openModal('allocation',null,null,{...original,id:undefined});}else if(b.dataset.addAllocationTo)openModal('allocation',null,null,{project_id:b.dataset.addAllocationTo,start_date:project(b.dataset.addAllocationTo)?.start_date||'',end_date:project(b.dataset.addAllocationTo)?.end_date||''});else if(b.dataset.download)downloadAttachment(b.dataset.download);else if(b.dataset.removeFile)removeAttachment(b.dataset.removeFile);else if(b.dataset.go)setView(b.dataset.go);else if(b.id==='add-comment')addComment();else if(b.id==='upload-file')uploadAttachment()});$('#login-form').onsubmit=handlePasswordLogin;$('#send-magic').onclick=()=>sendAuthEmail('magic');$('#send-recovery').onclick=openResetRequest;$('#request-reset-form').onsubmit=submitResetRequest;$('#reset-back').onclick=()=>loginMode(false);$('#recovery-form').onsubmit=handleNewPassword;$('#login-email').addEventListener('input',rememberEmail);$('#remember-email').addEventListener('change',rememberEmail);loadRememberedEmail();$('#logout').onclick=async()=>{await state.db.auth.signOut();state.user=null;if(state.channel)await state.db.removeChannel(state.channel);hide('#app');show('#login');const connectionEl=$('#connection');if(connectionEl)connectionEl.textContent='Abgemeldet'};$('#load-from').value=$('#gantt-from').value=monthIso(new Date());$('#current-load-from').value=$('#current-load-to').value=monthIso(new Date());syncCurrentLoadPeriod('current-load-from')}
const EMAIL_STORAGE_KEY='portfolio-manager-login-email';
function loadRememberedEmail(){try{const val=localStorage.getItem(EMAIL_STORAGE_KEY);if(val){$('#login-email').value=val;$('#remember-email').checked=true}}catch(e){console.warn('E-Mail nicht lokal speicherbar',e)}}
function rememberEmail(){try{const email=$('#login-email').value.trim();if($('#remember-email').checked&&email)localStorage.setItem(EMAIL_STORAGE_KEY,email);else localStorage.removeItem(EMAIL_STORAGE_KEY)}catch(e){console.warn('E-Mail nicht lokal speicherbar',e)}}
function feedback(id,text,error=false){const el=$(id);el.textContent=text;el.classList.remove('hidden');el.classList.toggle('error',error)}
function loginMode(reset=false){show('#login');$('#login-form').classList.toggle('hidden',reset);$('#recovery-form').classList.toggle('hidden',!reset);$('#request-reset-form').classList.add('hidden');hide('#app')}
function openResetRequest(){show('#login');hide('#app');hide('#login-form');hide('#recovery-form');show('#request-reset-form');$('#reset-email').value=$('#login-email').value.trim()||'';$('#reset-request-feedback').classList.add('hidden');$('#reset-email').focus()}
async function submitResetRequest(event){event.preventDefault();const email=$('#reset-email').value.trim();const button=$('#reset-request-submit');if(!email||!$('#reset-email').checkValidity()){feedback('#reset-request-feedback','Bitte eine gültige E-Mail-Adresse eingeben.',true);return}button.disabled=true;try{const redirect=window.location.origin+window.location.pathname;const {error}=await state.db.auth.resetPasswordForEmail(email,{redirectTo:redirect});if(error)throw error;feedback('#reset-request-feedback','Falls für diese E-Mail-Adresse ein Konto besteht, wird ein Link zum Zurücksetzen versendet. Bitte Posteingang und Spam prüfen. Öffne den Link auf diesem Gerät.');}catch(err){feedback('#reset-request-feedback',authError(err),true);console.error(err)}finally{button.disabled=false}}
function authError(e){const m=String(e?.message||e||'Unbekannter Fehler');const lower=m.toLowerCase();if(lower.includes('invalid login credentials'))return 'E-Mail oder Passwort ungültig. Bitte Zugangsdaten prüfen oder einen Anmeldelink anfordern.';if(lower.includes('email not confirmed'))return 'Die E-Mail-Adresse ist in Supabase noch nicht bestätigt. Bitte Bestätigungs-E-Mail öffnen oder die Authentifizierungseinstellungen prüfen.';if(lower.includes('refresh token')&&(lower.includes('invalid')||lower.includes('not found')))return 'Die gespeicherte Anmeldung ist abgelaufen oder ungültig. Bitte erneut mit E-Mail und Passwort anmelden.';if(lower.includes('failed to fetch')||lower.includes('network'))return 'Supabase ist momentan nicht erreichbar. Bitte Internetverbindung und Supabase-Projektstatus prüfen.';if(lower.includes('password should be'))return 'Das Passwort erfüllt die in Supabase festgelegten Anforderungen nicht.';return m}
async function handlePasswordLogin(e){e.preventDefault();const btn=$('#login-submit');btn.disabled=true;$('#login-feedback').classList.add('hidden');try{const email=$('#login-email').value.trim();if(!email||!$('#login-email').checkValidity())throw Error('Bitte eine gültige E-Mail-Adresse eingeben.');if(!$('#login-password').value)throw Error('Bitte ein Passwort eingeben oder den Anmeldelink verwenden.');if(!state.db)throw Error('Die Verbindung zu Supabase ist noch nicht bereit. Bitte Seite aktualisieren.');rememberEmail();const {data,error}=await state.db.auth.signInWithPassword({email,password:$('#login-password').value});if(error)throw error;if(!data?.user)throw Error('Supabase hat kein angemeldetes Benutzerkonto zurückgegeben.');$('#login-password').value='';await activateAuthenticatedUser(data.user)}catch(err){feedback('#login-feedback',authError(err),true);console.error('Passwort-Anmeldung fehlgeschlagen:',err)}finally{btn.disabled=false}}
async function sendAuthEmail(mode){const email=$('#login-email').value.trim();if(!email||!$('#login-email').checkValidity()){feedback('#login-feedback','Bitte zuerst eine gültige E-Mail-Adresse eingeben.',true);return}rememberEmail();const button=$('#send-magic');button.disabled=true;try{const redirect=window.location.origin+window.location.pathname;const {error}=await state.db.auth.signInWithOtp({email,options:{emailRedirectTo:redirect,shouldCreateUser:false}});if(error)throw error;feedback('#login-feedback','Falls die E-Mail-Adresse bei Supabase registriert ist, erhältst du einen '+'Anmeldelink.'+' Prüfe auch den Spam-Ordner.')}catch(err){feedback('#login-feedback',authError(err),true);console.error(err)}finally{button.disabled=false}}
async function handleNewPassword(e){e.preventDefault();const first=$('#new-password').value,second=$('#confirm-password').value;if(first!==second){feedback('#recovery-feedback','Die beiden Passwörter stimmen nicht überein.',true);return}if(first.length<12||!/[A-Za-z]/.test(first)||!/[0-9]/.test(first)){feedback('#recovery-feedback','Mindestens 12 Zeichen sowie Buchstaben und Zahlen verwenden.',true);return}const btn=$('#recovery-submit');btn.disabled=true;try{const {error}=await state.db.auth.updateUser({password:first});if(error)throw error;$('#new-password').value='';$('#confirm-password').value='';const {data:{user},error:authErr}=await state.db.auth.getUser();if(authErr)throw authErr;feedback('#recovery-feedback','Passwort erfolgreich gesetzt.');if(user)await setUser(user);else loginMode(false);message('Neues Passwort gespeichert. Deine Sitzung wird automatisch wiederhergestellt.')}catch(err){feedback('#recovery-feedback',authError(err),true);console.error(err)}finally{btn.disabled=false}}
let activationInProgress=null;
async function activateAuthenticatedUser(user){if(!user)return;if(state.user?.id===user.id&&!$('#app').classList.contains('hidden'))return;if(activationInProgress)return activationInProgress;activationInProgress=(async()=>{state.user=user;const emailEl=$('#user-email');if(emailEl)emailEl.textContent=user.email||'';hide('#login');show('#app');const connectionEl=$('#connection');if(connectionEl)connectionEl.textContent='Zentral verbunden';try{await load();subscribe()}catch(e){fail(e)}})();try{await activationInProgress}finally{activationInProgress=null}}
async function setUser(user){return activateAuthenticatedUser(user)}
async function init(){bind();if(!configured()||!window.supabase?.createClient){show('#setup');hide('#app');hide('#login');if(configured()&&!window.supabase?.createClient)$('#setup p').textContent='Die Supabase-Bibliothek konnte nicht geladen werden. Bitte Internetverbindung oder CDN-Zugriff prüfen.';return}
state.db=window.supabase.createClient(cfg.SUPABASE_URL,cfg.SUPABASE_PUBLISHABLE_KEY,{auth:{persistSession:true,autoRefreshToken:true,detectSessionInUrl:true,flowType:'implicit'}});
let recovering=window.location.hash.includes('type=recovery')||new URLSearchParams(window.location.search).get('type')==='recovery';
state.db.auth.onAuthStateChange((event,session)=>{
 if(event==='PASSWORD_RECOVERY'){recovering=true;loginMode(true)}
 if(event==='SIGNED_OUT'){state.user=null;loginMode(false)}
 // Magic-Link- und Callback-Anmeldungen werden ebenfalls aktiviert. Die
 // Aktivierung läuft ausserhalb des Auth-Callbacks, damit keine Supabase-
 // Aufrufe innerhalb von onAuthStateChange blockieren.
 if((event==='SIGNED_IN'||event==='INITIAL_SESSION')&&session?.user&&!recovering){queueMicrotask(()=>activateAuthenticatedUser(session.user).catch(fail))}
});
if(recovering){loginMode(true);return}
try{
 const {data,error}=await state.db.auth.getSession();
 if(error)throw error;
 if(data?.session?.user){await activateAuthenticatedUser(data.session.user);return}
 loginMode(false);
}catch(err){
 console.error('Gespeicherte Supabase-Sitzung konnte nicht wiederhergestellt werden:',err);
 // Eine defekte lokale Sitzung darf die frische Anmeldung nicht blockieren.
 try{await state.db.auth.signOut({scope:'local'})}catch(cleanupError){console.warn('Lokale Sitzung konnte nicht bereinigt werden:',cleanupError)}
 state.user=null;loginMode(false);feedback('#login-feedback','Die gespeicherte Sitzung konnte nicht wiederhergestellt werden. Bitte melde dich erneut an. '+authError(err),true);
}
}
init().catch(err=>{fail(err);if(!state.user)loginMode(false)});
})();
