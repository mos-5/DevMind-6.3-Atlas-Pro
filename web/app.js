(() => {
"use strict";
const $=id=>document.getElementById(id);let report=null;
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
function showError(msg){$("error").textContent=msg}
async function analyze(file){
  if(!file||!file.name.toLowerCase().endsWith(".zip")){showError("Please choose a ZIP archive.");return}
  if(file.size>30*1024*1024){showError("Maximum upload size is 30 MB.");return}
  $("error").textContent="";$("progress").classList.remove("hidden");
  try{
    const r=await fetch("/api/v1/analyze",{method:"POST",headers:{"Content-Type":"application/zip"},body:file});
    const data=await r.json();if(!r.ok)throw new Error(data.error||"Analysis failed.");
    report=data;render(data,file.name);$("results").classList.remove("hidden");$("results").scrollIntoView({behavior:"smooth"});
  }catch(e){showError(e.message||"Could not analyze archive.")}finally{$("progress").classList.add("hidden")}
}
function render(r,name){
  $("projecttitle").textContent=name.replace(/\.zip$/i,"");
  const s=r.summary;const cards=[["Files",s.files_total],["Source files",s.source_files],["Symbols",s.symbols],["Dependencies",s.resolved_dependencies],["Findings",s.findings]];
  $("stats").innerHTML=cards.map(([k,v])=>`<div class="stat"><b>${Number(v)||0}</b><span>${k}</span></div>`).join("");
  $("findingcount").textContent=s.findings;$("findings").innerHTML=r.findings.length?r.findings.map(f=>`<div class="finding"><strong class="sev-${esc(f.severity)}">${esc(f.severity.toUpperCase())} · ${esc(f.code)}</strong><p>${esc(f.message)}</p><p>${esc(f.file||"Repository")} ${f.line?`· line ${f.line}`:""}</p></div>`).join(""):'<p class="muted">No findings from the enabled checks.</p>';
  $("edgecount").textContent=`${r.edges.length} resolved links`;$("edges").innerHTML=r.edges.length?r.edges.map(e=>`<div class="edge">${esc(e.source)} <span style="color:#66e0d2">→</span> ${esc(e.target)}</div>`).join(""):'<p class="muted">No local dependency links were resolved.</p>';
  $("changed").innerHTML='<option value="">Choose a file…</option>'+r.files.map(f=>`<option value="${esc(f)}">${esc(f)}</option>`).join("");
  $("filelist").innerHTML=r.files.map(f=>`<div class="fileitem" data-file="${esc(f.toLowerCase())}">${esc(f)}<span>${esc(f.split(".").pop().toUpperCase())}</span></div>`).join("");
  $("limits").innerHTML=r.limitations.map(x=>`<li>${esc(x)}</li>`).join("");
}
$("file").addEventListener("change",e=>{const f=e.target.files[0];$("filename").textContent=f?f.name:"ZIP only · up to 30 MB";if(f)analyze(f)});
$("drop").addEventListener("dragover",e=>{e.preventDefault();$("drop").style.borderColor="#66e0d2"});
$("drop").addEventListener("dragleave",()=>{$("drop").style.borderColor=""});
$("drop").addEventListener("drop",e=>{e.preventDefault();$("drop").style.borderColor="";analyze(e.dataTransfer.files[0])});
$("changed").addEventListener("change",async e=>{
  const file=e.target.value;if(!file||!report){$("impact").textContent="No file selected.";return}
  $("impact").textContent="Calculating…";
  try{const r=await fetch("/api/v1/impact",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({report,changed_file:file})});const d=await r.json();if(!r.ok)throw new Error(d.error);$("impact").innerHTML=`<b>${d.count} potentially affected file(s)</b><ul>${d.potentially_affected_files.map(x=>`<li>${esc(x)}</li>`).join("")||"<li>None resolved.</li>"}</ul><small>${esc(d.caveat)}</small>`}catch(err){$("impact").textContent=err.message}
});
$("filter").addEventListener("input",e=>{const q=e.target.value.toLowerCase();document.querySelectorAll(".fileitem").forEach(el=>el.style.display=el.dataset.file.includes(q)?"flex":"none")});
$("export").addEventListener("click",()=>{if(!report)return;const blob=new Blob([JSON.stringify(report,null,2)],{type:"application/json"});const a=document.createElement("a");a.href=URL.createObjectURL(blob);a.download="devmind-report.json";a.click();URL.revokeObjectURL(a.href)});
})();
