'use strict';

    
    /* ── localStorage DB adapter ── */
    const DB={
      get(k){try{return JSON.parse(localStorage.getItem('mtcgs_'+k)||'null')}catch(e){return null}},
      set(k,v){localStorage.setItem('mtcgs_'+k,JSON.stringify(v));if(typeof onDataChange==='function')onDataChange();return v},
      push(k,item){const a=this.get(k)||[];a.push(item);this.set(k,a);return item},
      update(k,id,data){const a=this.get(k)||[];const i=a.findIndex(x=>x.id===id);if(i>-1){a[i]={...a[i],...data};this.set(k,a);return a[i]}return null},
      delete(k,id){this.set(k,(this.get(k)||[]).filter(x=>x.id!==id))},
      nextId(k){const a=this.get(k)||[];return a.length>0?Math.max(...a.map(x=>x.id||0))+1:1}
    };

    /* ═══════════════ CORE SERVICES ═══════════════ */

    /* Transactions: run several related writes as one unit. If anything throws, every mtcgs_ key is put back as it was. */
    DB.tx=function(fn){
      const snap={};
      for(let i=0;i<localStorage.length;i++){const k=localStorage.key(i);if(k&&k.startsWith('mtcgs_'))snap[k]=localStorage.getItem(k)}
      try{return fn()}
      catch(err){
        Object.keys(localStorage).filter(k=>k.startsWith('mtcgs_')&&!(k in snap)).forEach(k=>localStorage.removeItem(k));
        Object.entries(snap).forEach(([k,v])=>localStorage.setItem(k,v));
        if(typeof onDataChange==='function')onDataChange();
        throw err;
      }
    };

    /* ── Security: hashed passwords (PBKDF2-SHA256, random salt) and unpredictable temporary passwords ── */
    const b64e=u8=>btoa(String.fromCharCode(...u8));
    const b64d=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
    const SEC={
      ITER:100000,
      rnd(n){const a=new Uint32Array(1);const lim=Math.floor(4294967296/n)*n;let x;do{crypto.getRandomValues(a);x=a[0]}while(x>=lim);return x%n},
      /* exactly 12 characters with at least one uppercase, one lowercase and one number (look-alike characters left out) */
      randomPassword(){
        const U='ABCDEFGHJKLMNPQRSTUVWXYZ',L='abcdefghijkmnpqrstuvwxyz',D='23456789',A=U+L+D;
        const p=[U[this.rnd(U.length)],L[this.rnd(L.length)],D[this.rnd(D.length)]];
        while(p.length<12)p.push(A[this.rnd(A.length)]);
        for(let i=p.length-1;i>0;i--){const j=this.rnd(i+1);[p[i],p[j]]=[p[j],p[i]]}
        return p.join('');
      },
      async hash(pw,saltB64){
        if(!(window.crypto&&crypto.subtle))throw new Error('Secure password hashing needs the site to be opened over https.');
        const salt=saltB64?b64d(saltB64):crypto.getRandomValues(new Uint8Array(16));
        const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveBits']);
        const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt,iterations:this.ITER,hash:'SHA-256'},key,256);
        return{hash:b64e(new Uint8Array(bits)),salt:b64e(salt)};
      },
      async verify(pw,user){
        if(!user||!user.pwHash||!user.pwSalt)return false;
        const h=(await this.hash(pw,user.pwSalt)).hash;
        let diff=h.length^user.pwHash.length;for(let i=0;i<h.length;i++)diff|=h.charCodeAt(i)^(user.pwHash.charCodeAt(i)||0);
        return diff===0;
      },
      async setPassword(userId,pw,mustChange){
        const h=await this.hash(pw);
        DB.update('users',userId,{pwHash:h.hash,pwSalt:h.salt,password:undefined,mustChange:!!mustChange,pwSetAt:new Date().toISOString()});
      },
      /* 8–15 characters with an uppercase letter, a lowercase letter and a number */
      strong(pw){return typeof pw==='string'&&pw.length>=8&&pw.length<=15&&/[A-Z]/.test(pw)&&/[a-z]/.test(pw)&&/\d/.test(pw)},
      RULE:'Use 8–15 characters with an uppercase letter, a lowercase letter and a number.',
    };
    /* Any account still holding a plain-text password from an older version is converted once, then the plain text is deleted */
    let _secReady=null;
    function migratePasswords(){
      _secReady=(async()=>{
        for(const key of ['users','pending_users']){
          const list=DB.get(key)||[];let changed=false;
          for(const u of list){if(typeof u.password==='string'){const h=await SEC.hash(u.password);u.pwHash=h.hash;u.pwSalt=h.salt;delete u.password;changed=true}}
          if(changed)DB.set(key,list);
        }
      })().catch(e=>{console.error(e)});
      return _secReady;
    }

    /* ── File store: uploads live in IndexedDB (localStorage is too small for photos and PDFs) ── */
    const UPLOAD_TYPES={'image/jpeg':['jpg','jpeg'],'image/png':['png'],'image/webp':['webp'],'application/pdf':['pdf']};
    const UPLOAD_MAX=5*1024*1024;
    const FILES={
      _db:null,
      open(){
        if(this._db)return Promise.resolve(this._db);
        return new Promise((res,rej)=>{
          if(!window.indexedDB)return rej(new Error('This browser cannot store files.'));
          const r=indexedDB.open('mtcgs-files',1);
          r.onupgradeneeded=()=>r.result.createObjectStore('files',{keyPath:'id'});
          r.onsuccess=()=>{this._db=r.result;res(r.result)};r.onerror=()=>rej(r.error);
        });
      },
      async run(mode,fn){const db=await this.open();return new Promise((res,rej)=>{const tx=db.transaction('files',mode);const st=tx.objectStore('files');const q=fn(st);tx.oncomplete=()=>res(q&&q.result);tx.onerror=()=>rej(tx.error)})},
      put(rec){return this.run('readwrite',st=>st.put(rec))},
      get(id){return this.run('readonly',st=>st.get(id))},
      del(id){return this.run('readwrite',st=>st.delete(id))},
    };
    /* Checks size, extension, declared type AND the file's first bytes, so a renamed .html or .exe is refused */
    async function validateUpload(file){
      if(!file)throw new Error('Choose a file first.');
      if(file.size>UPLOAD_MAX)throw new Error(`“${file.name}” is ${(file.size/1048576).toFixed(1)} MB. The limit is 5 MB.`);
      if(!file.size)throw new Error(`“${file.name}” is empty.`);
      const ext=(file.name.split('.').pop()||'').toLowerCase();
      const type=Object.keys(UPLOAD_TYPES).find(t=>UPLOAD_TYPES[t].includes(ext));
      if(!type)throw new Error('Only JPG, PNG, WEBP images or PDF files can be uploaded.');
      if(file.type&&file.type!==type&&!(type==='image/jpeg'&&file.type==='image/jpg'))throw new Error(`“${file.name}” does not match its file type.`);
      const head=new Uint8Array(await file.slice(0,12).arrayBuffer());
      const s=String.fromCharCode(...head);
      const ok={'image/jpeg':head[0]===0xFF&&head[1]===0xD8&&head[2]===0xFF,'image/png':head[0]===0x89&&s.slice(1,4)==='PNG','image/webp':s.slice(0,4)==='RIFF'&&s.slice(8,12)==='WEBP','application/pdf':s.slice(0,4)==='%PDF'}[type];
      if(!ok)throw new Error(`“${file.name}” is not a valid ${ext.toUpperCase()} file.`);
      return type;
    }
    async function storeUpload(file,meta){
      const type=await validateUpload(file);
      const id='f'+Date.now().toString(36)+SEC.rnd(1e9).toString(36);
      await FILES.put({id,name:file.name,type,size:file.size,blob:file,uploadedAt:new Date().toISOString(),by:currentUser()?`${currentUser().fname} ${currentUser().lname}`:'',...meta});
      return{id,name:file.name,type,size:file.size,uploadedAt:new Date().toISOString(),by:currentUser()?`${currentUser().fname} ${currentUser().lname}`:''};
    }
    async function openStoredFile(id,download){
      try{
        const rec=await FILES.get(id);if(!rec)throw new Error('This file could not be found. It may have been uploaded in a different browser.');
        const url=URL.createObjectURL(rec.blob);
        if(download){const a=document.createElement('a');a.href=url;a.download=rec.name;a.click();setTimeout(()=>URL.revokeObjectURL(url),2000);return}
        openView(rec.name,rec.type==='application/pdf'?`<iframe class="file-frame" src="${url}" title="${esc(rec.name)}"></iframe>`:`<img class="file-img" src="${url}" alt="Uploaded file ${esc(rec.name)}">`,{noPrint:true});
      }catch(e){toast(e.message,'error')}
    }

    /* ── Toasts: success / error messages ── */
    function toast(msg,kind){
      let box=document.getElementById('toasts');
      if(!box){box=document.createElement('div');box.id='toasts';box.setAttribute('role','status');box.setAttribute('aria-live','polite');document.body.appendChild(box)}
      const t=document.createElement('div');t.className='toast toast-'+(kind||'ok');t.textContent=msg;box.appendChild(t);
      setTimeout(()=>{t.classList.add('out');setTimeout(()=>t.remove(),300)},kind==='error'?6000:3500);
    }

    /* ── Category colours: one palette, the same value always gets the same colour everywhere ── */
    const PAL=12;
    const CHIP_MAP={
      role:{finance:3,registrar:1,branch:0,teacher:10,parent:6},
      channel:{cash:2,gcash:1,bank:9},
      voucher:{ESC:5,SHS:0,'':11,none:11},
      vstatus:{approved:2,pending:3,rejected:6,none:11},
      discount:{sibling:4,alumni:1,employee:9,honor:3,none:11},
      strand:{JHS:0,STEM:1,ABM:3,HUMSS:4,TVL:10,'TVL - Home Economics':10,'TVL - ICT / Arts and Design':5,'Arts & Design':8},
      batch:{morning:3,afternoon:8},
      grade:{7:2,8:1,9:5,10:0,11:9,12:6},
      acat:{Login:11,Payment:2,Enrollment:1,Removal:6,Voucher:5,Timetable:8,Account:0,Report:10,Requirement:3,Refund:4,Other:9},
      pstatus:{verified:2,pending:3,void:6},
      req:{pending:11,submitted:3,completed:2},
      conflict:{teacher:6,room:9,homeroom:8,unassigned:3},
      refst:{eligible:4,released:2,cancelled:11},
      ustatus:{active:2,inactive:11,locked:6,'no-password':3,'must-change':5},
    };
    const hashIdx=v=>{let h=0;for(const c of String(v))h=(h*31+c.charCodeAt(0))>>>0;return h%PAL};
    function chip(kind,value,label){
      const m=CHIP_MAP[kind]||{};const key=value==null?'':String(value);
      const i=m[key]!=null?m[key]:(kind==='strand'&&/TVL/.test(key)?10:hashIdx(key));
      return`<span class="tg c${i}">${esc(label!=null?label:value)}</span>`;
    }
    const strandKey=s=>!s?'JHS':/STEM/i.test(s)?'STEM':/ABM/i.test(s)?'ABM':/HUMSS/i.test(s)?'HUMSS':/ICT|Arts/i.test(s)?'TVL - ICT / Arts and Design':/TVL|Home/i.test(s)?'TVL - Home Economics':s;
    const CHANNEL_LABEL={cash:'Cash',gcash:'GCash',bank:'Bank transfer'};
    const DISCOUNT_LABEL={sibling:'Sibling',alumni:'Alumni',employee:'Employee relative',honor:'Honor scholar',none:'None'};
    const roleChip=r=>chip('role',r,ROLE_LABELS[r]||String(r).replace(/^./,c=>c.toUpperCase()));   /* older audit entries may name a role that no longer exists */
    const channelChip=c=>chip('channel',c,CHANNEL_LABEL[c]||c);
    const gradeChip=g=>chip('grade',g,'Grade '+g);
    const batchChip=b=>chip('batch',b,BATCHES[b]?BATCHES[b].label.replace(' batch',''):b);
    const sectionChip=s=>s?chip('section',s.name,s.name):'<span class="td-muted">—</span>';
    const discountChip=d=>chip('discount',d||'none',DISCOUNT_LABEL[d||'none']||d);
    const voucherChip=(v,st)=>v?chip('voucher',v,v+(st&&st!=='approved'?' · '+st:'')):chip('voucher','none','None');

    /* ── Reusable data table: search + filters + pagination, state survives live refresh ── */
    const TBL={},TBLCFG={};
    function dataTable(id,cfg){
      TBLCFG[id]=cfg;
      const st=TBL[id]=TBL[id]||{q:'',f:{},page:1,size:cfg.size||10,sort:''};
      const bar=`<div class="dt-bar">
        <div class="search-box">${ic('eye')}<label class="sr-only" for="dtq-${id}">Search</label><input id="dtq-${id}" type="search" placeholder="${esc(cfg.placeholder||'Search…')}" value="${esc(st.q)}" oninput="dtInput('${id}',this.value)" autocomplete="off"></div>
        ${(cfg.filters||[]).map(f=>f.type==='date'?`<label class="dt-date"><span>${esc(f.label)}</span><input type="date" id="dtf-${id}-${f.k}" value="${esc(st.f[f.k]||'')}" onchange="dtSet('${id}','${f.k}',this.value)"></label>`
          :`<label class="sr-only" for="dtf-${id}-${f.k}">${esc(f.label)}</label><select class="filter-sel" id="dtf-${id}-${f.k}" onchange="dtSet('${id}','${f.k}',this.value)"><option value="">${esc(f.label)}: all</option>${f.opts.map(([v,l])=>`<option value="${esc(v)}" ${String(st.f[f.k]||'')===String(v)?'selected':''}>${esc(l)}</option>`).join('')}</select>`).join('')}
        <label class="sr-only" for="dto-${id}">Sort order</label><select class="filter-sel" id="dto-${id}" onchange="dtSet('${id}','sort',this.value)">${[['','Sort: default'],['new','Newest first'],['old','Oldest first']].map(([v,l])=>`<option value="${v}" ${(st.sort||'')===v?'selected':''}>${l}</option>`).join('')}</select>
        ${Object.values(st.f).some(Boolean)||st.q?`<button class="link-btn" onclick="dtReset('${id}')">Clear filters</button>`:''}
        ${cfg.tools||''}
      </div>`;
      return`<div class="dt" id="dt-${id}">${bar}<div class="dt-body" id="dtb-${id}">${dtBody(id)}</div></div>`;
    }
    function dtRows(id){
      const st=TBL[id],cfg=TBLCFG[id];const q=st.q.trim().toLowerCase();
      const out=cfg.rows.filter(r=>(!q||cfg.search(r).toLowerCase().includes(q))&&(cfg.filters||[]).every(f=>{const v=st.f[f.k];if(!v)return true;return f.test?f.test(r,v):String(f.get(r))===String(v)}));
      if(!st.sort)return out;
      /* record date = the first ISO date the row carries (logged, saved, created, enrolled, paid…); id breaks ties */
      const key=r=>[r.at,r.savedAt,r.createdAt,r.enrolledAt,r.voucherAppliedAt,r.removedAt,r.ts,r.date].find(x=>typeof x==='string'&&/^\d{4}-\d{2}-\d{2}/.test(x))||'';
      const s=out.map((r,i)=>[key(r),Number(r.id)||0,i,r]).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:a[1]-b[1]||a[2]-b[2]).map(x=>x[3]);
      return st.sort==='new'?s.reverse():s;
    }
    function dtBody(id){
      const st=TBL[id],cfg=TBLCFG[id];const rows=dtRows(id);
      const pages=Math.max(1,Math.ceil(rows.length/st.size));if(st.page>pages)st.page=pages;
      const from=(st.page-1)*st.size;const view=rows.slice(from,from+st.size);
      const nums=[];for(let p=1;p<=pages;p++)if(p===1||p===pages||Math.abs(p-st.page)<=1)nums.push(p);else if(nums[nums.length-1]!=='…')nums.push('…');
      return`<div class="table-scroll"><table class="data-table"><caption class="sr-only">${esc(cfg.caption||'Records')}</caption>
        <thead><tr>${cfg.cols.map(c=>`<th scope="col"${c.cls?` class="${c.cls}"`:''}>${c.h}</th>`).join('')}</tr></thead>
        <tbody>${view.map(r=>`<tr${cfg.rowAttr?' '+cfg.rowAttr(r):''}>${cfg.cols.map(c=>`<td${c.cls?` class="${c.cls}"`:''}${c.label!==false?` data-label="${esc(String(c.h).replace(/<[^>]+>/g,''))}"`:''}>${c.v(r)}</td>`).join('')}</tr>`).join('')||`<tr><td colspan="${cfg.cols.length}" class="dt-empty">${esc(rows.length||!cfg.rows.length?cfg.empty||'No records yet.':'No records match the search or filters.')}</td></tr>`}</tbody>
        ${cfg.foot?`<tfoot>${cfg.foot(rows)}</tfoot>`:''}</table></div>
        <div class="dt-pager"><span class="td-muted">${rows.length?`Showing ${from+1}–${from+view.length} of ${rows.length}`:'0 records'}${rows.length!==cfg.rows.length?` (filtered from ${cfg.rows.length})`:''}</span>
          <div class="dt-pages">${pages>1?`<button class="btn-outline btn-sm" ${st.page<=1?'disabled':''} onclick="dtSet('${id}','page',${st.page-1})" aria-label="Previous page">‹</button>${nums.map(p=>p==='…'?'<span class="td-muted">…</span>':`<button class="btn-sm ${p===st.page?'btn-primary':'btn-outline'}" ${p===st.page?'aria-current="page"':''} onclick="dtSet('${id}','page',${p})">${p}</button>`).join('')}<button class="btn-outline btn-sm" ${st.page>=pages?'disabled':''} onclick="dtSet('${id}','page',${st.page+1})" aria-label="Next page">›</button>`:''}
            <label class="sr-only" for="dts-${id}">Rows per page</label><select class="filter-sel" id="dts-${id}" onchange="dtSet('${id}','size',+this.value)">${[10,25,50,100].map(n=>`<option value="${n}" ${n===st.size?'selected':''}>${n} / page</option>`).join('')}</select></div></div>`;
    }
    let _dtTimer=null;
    function dtInput(id,v){TBL[id].q=v;TBL[id].page=1;clearTimeout(_dtTimer);_dtTimer=setTimeout(()=>dtRefresh(id),120)}
    function dtSet(id,k,v){const st=TBL[id];if(k==='page')st.page=v;else if(k==='size'){st.size=v;st.page=1}else if(k==='sort'){st.sort=v;st.page=1}else{st.f[k]=v;st.page=1}dtRefresh(id);
      const bar=document.querySelector(`#dt-${id} .dt-bar`);if(bar&&k!=='page'&&k!=='size'){const has=Object.values(st.f).some(Boolean)||st.q;const lb=bar.querySelector('.link-btn');if(has&&!lb)bar.insertAdjacentHTML('beforeend',`<button class="link-btn" onclick="dtReset('${id}')">Clear filters</button>`);if(!has&&lb)lb.remove()}}
    function dtReset(id){TBL[id]={q:'',f:{},page:1,size:TBL[id].size,sort:TBL[id].sort||''};const el=document.getElementById('dt-'+id);if(el)el.outerHTML=dataTable(id,TBLCFG[id])}
    function dtRefresh(id){const b=document.getElementById('dtb-'+id);if(b)b.innerHTML=dtBody(id)}
    function dtExport(id,name){const cfg=TBLCFG[id];const rows=dtRows(id);
      const plain=h=>{const t=document.createElement('div');t.innerHTML=String(h??'');return t.textContent.trim()};
      const csv=cfg.csv||{h:cfg.cols.filter(c=>c.label!==false).map(c=>plain(c.h)),v:r=>cfg.cols.filter(c=>c.label!==false).map(c=>plain(c.v(r)))};
      downloadCSV(name,[csv.h].concat(rows.map(csv.v)))}

    /* ── Printing: documents print from a clean frame sized for A4 or Letter, never the app screen ── */
    const PRINT_CSS=`@page{size:auto;margin:14mm 12mm}
      *{box-sizing:border-box}body{margin:0;font:10.5pt/1.45 Arial,Helvetica,sans-serif;color:#111;-webkit-print-color-adjust:exact;print-color-adjust:exact}
      .doc{max-width:186mm;margin:0 auto;position:relative}
      .doc-head{display:flex;justify-content:space-between;align-items:flex-start;border-bottom:2px solid #3E1568;padding-bottom:6pt;margin-bottom:10pt;gap:10pt}
      .doc-school{font:700 14pt Georgia,serif;color:#3E1568}.doc-sub{font-size:9pt;color:#444}
      .doc-title{font:700 12pt Georgia,serif;text-align:right}.doc-meta{font-size:9pt;text-align:right;color:#333}
      h2{font:700 11.5pt Georgia,serif;margin:12pt 0 5pt;color:#3E1568}
      table{width:100%;border-collapse:collapse;margin:4pt 0 8pt;page-break-inside:auto}tr{page-break-inside:avoid}
      th,td{border:1px solid #999;padding:3.5pt 5pt;text-align:left;vertical-align:top;font-size:9.5pt}
      th{background:#EEE7F7;font-weight:700}
      td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
      .kv{display:grid;grid-template-columns:repeat(2,1fr);gap:2pt 16pt;margin:4pt 0 8pt}.kv div{display:flex;justify-content:space-between;border-bottom:1px dotted #bbb;padding:2pt 0}
      .tot td{font-weight:700;background:#F6F2FB}
      .sig{display:flex;gap:30pt;margin-top:26pt}.sig div{flex:1;border-top:1px solid #333;padding-top:3pt;font-size:9pt;text-align:center}
      .note{font-size:8.5pt;color:#444;margin-top:8pt}
      .doc>.watermark{position:absolute;top:50%;left:50%;transform:translate(-50%,-50%) rotate(-22deg);font:800 72pt Georgia,serif;letter-spacing:8pt;color:rgba(62,21,104,.09);white-space:nowrap;z-index:0;pointer-events:none}
      .doc>*{position:relative;z-index:1}
      .ttx{width:100%;border-collapse:collapse}.ttx th,.ttx td{text-align:center;font-size:8.5pt;padding:3pt}.ttx thead th{background:#3E1568;color:#fff}
      .ttx-sub{display:block;font-weight:700}.ttx-t{display:block;font-size:7.5pt;color:#444}.ttx-brk td{background:#eee;font-weight:700}
      .ttx-flag{background:#F7EACB}.ttx-rhgp{background:#EFE9FB}.ttx-conf{background:#FDE2E2}.ttx-room{display:block;font-size:7pt;color:#555}
      .ttx-head{display:flex;justify-content:space-between}.ttx-title{font:700 13pt Georgia,serif;color:#3E1568}.ttx-meta{font-size:9pt}.ttx-note{font-size:8pt;color:#444}
      .badge,.tg,button,.no-print{display:none!important}
      .sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0)}`;
    function docHead(title,meta){
      return`<div class="doc-head"><div><div class="doc-school">Mother Theresa Colegio Group of Schools</div><div class="doc-sub">MTCGS · ${esc(currentUser()&&currentUser().branch!=='All Branches'?currentUser().branch+' branch':'All branches')} · S.Y. ${SY}</div></div><div><div class="doc-title">${esc(title)}</div><div class="doc-meta">${meta||''}</div></div></div>`;
    }
    function printDoc(title,bodyHtml,opts={}){
      const f=document.createElement('iframe');f.setAttribute('aria-hidden','true');f.tabIndex=-1;
      f.style.cssText='position:fixed;right:0;bottom:0;width:0;height:0;border:0;visibility:hidden';
      document.body.appendChild(f);
      const d=f.contentDocument;
      d.open();d.write(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${esc(title)}</title><style>${PRINT_CSS}</style></head><body><div class="doc">${opts.watermark?`<div class="watermark" aria-hidden="true">${esc(opts.watermark)}</div>`:''}${bodyHtml}</div></body></html>`);d.close();
      window.__lastPrint={title,html:bodyHtml,watermark:opts.watermark||null};
      setTimeout(()=>{try{f.contentWindow.focus();f.contentWindow.print()}catch(e){}setTimeout(()=>f.remove(),1500)},300);
    }
    
    function seedData(){
      if(DB.get('seeded'))return;
      DB.set('users',[
        {id:1,fname:'Maria',lname:'Santos',email:'finance@mtcgs.edu.ph',password:'password',role:'finance',branch:'Patnubay',status:'active',initials:'MS'},
        {id:2,fname:'Jose',lname:'Reyes',email:'registrar@mtcgs.edu.ph',password:'password',role:'registrar',branch:'Patnubay',status:'active',initials:'JR'},
        {id:3,fname:'Ana',lname:'Cruz',email:'branch@mtcgs.edu.ph',password:'password',role:'branch',branch:'Patnubay',status:'active',initials:'AC'},
        {id:5,fname:'Juan',lname:'Torres',email:'teacher@mtcgs.edu.ph',password:'password',role:'teacher',branch:'Patnubay',status:'active',initials:'JT'},
      ]);
      DB.set('students',[
        {id:1,lrn:'100234567890',fname:'Ana',lname:'Mabasa',grade:'11',section:'STEM-A',strand:'STEM',branch:'Patnubay',sy:SY_KEY,status:'enrolled',balance:12400,voucher:'SHS',voucherAmt:22400,discount:'none'},
        {id:2,lrn:'100234567891',fname:'Carlo',lname:'Reyes',grade:'12',section:'ABM-A',strand:'ABM',branch:'Patnubay',sy:SY_KEY,status:'enrolled',balance:8750,voucher:'SHS',voucherAmt:22400,discount:'none'},
        {id:3,lrn:'100234567892',fname:'Diana',lname:'Lim',grade:'11',section:'HUMSS-A',strand:'HUMSS',branch:'Patnubay',sy:SY_KEY,status:'enrolled',balance:6200,voucher:'SHS',voucherAmt:22400,discount:'sibling'},
        {id:4,lrn:'100234567893',fname:'Ramon',lname:'Santos',grade:'10',section:'10-A',strand:'JHS',branch:'Patnubay',sy:SY_KEY,status:'enrolled',balance:3500,voucher:'ESC',voucherAmt:18500,discount:'none'},
        {id:5,lrn:'100234567894',fname:'Frances',lname:'Garcia',grade:'12',section:'AD-A',strand:'Arts & Design',branch:'Patnubay',sy:SY_KEY,status:'enrolled',balance:15000,voucher:'SHS',voucherAmt:22400,discount:'none'},
        {id:6,lrn:'100234567895',fname:'Kevin',lname:'Villanueva',grade:'7',section:'7-A',strand:'JHS',branch:'Patnubay',sy:SY_KEY,status:'enrolled',balance:0,voucher:'ESC',voucherAmt:18500,discount:'none'},
        {id:7,lrn:'100234567896',fname:'Sophia',lname:'Tan',grade:'9',section:'9-B',strand:'JHS',branch:'Noveleta',sy:SY_KEY,status:'enrolled',balance:2200,voucher:'ESC',voucherAmt:18500,discount:'alumni'},
        {id:8,lrn:'100234567897',fname:'Miguel',lname:'Flores',grade:'11',section:'TVL-A',strand:'TVL',branch:'Patnubay',sy:SY_KEY,status:'enrolled',balance:4800,voucher:'SHS',voucherAmt:22400,discount:'honor'},
      ]);
      DB.set('payments',[
        {id:1,studentId:1,studentName:'Mabasa, Ana',amount:14500,channel:'cash',type:'tuition',orNum:'2025-05-1821',date:'2025-05-22',notes:'Partial payment May',branch:'Patnubay',by:'Maria Santos'},
        {id:2,studentId:6,studentName:'Villanueva, Kevin',amount:5000,channel:'gcash',type:'enrollment',orNum:'2025-05-1820',date:'2025-05-22',notes:'Upon enrollment fee',branch:'Patnubay',by:'Maria Santos'},
        {id:3,studentId:2,studentName:'Reyes, Carlo',amount:8000,channel:'bank',type:'tuition',orNum:'2025-05-1819',date:'2025-05-21',notes:'',branch:'Patnubay',by:'Maria Santos'},
        {id:4,studentId:4,studentName:'Santos, Ramon',amount:3500,channel:'cash',type:'misc',orNum:'2025-05-1818',date:'2025-05-21',notes:'Miscellaneous fees',branch:'Patnubay',by:'Maria Santos'},
      ]);
      DB.set('audit',[
        {id:1,action:'Payment posted',table:'payments',recordId:1,user:'Maria Santos',ts:'May 22, 10:42 AM',detail:'OR #2025-05-1821 - ₱14,500 - Mabasa, Ana'},
        {id:2,action:'Student enrolled',table:'students',recordId:6,user:'Jose Reyes',ts:'May 22, 9:15 AM',detail:'Villanueva, Kevin - Grade 7'},
        {id:3,action:'OR voided',table:'payments',recordId:0,user:'Maria Santos',ts:'May 21, 4:58 PM',detail:'OR #2025-05-1817 - voided after approval'},
      ]);
      DB.set('pending_users',[
        {id:101,fname:'Teresa',lname:'Macaraeg',email:'t.macaraeg@mtcgs.edu.ph',role:'registrar',branch:'Noveleta',password:'password123',ts:'2025-05-21'},
      ]);
      DB.set('timetables',[]);
      DB.set('notifications',[
        {id:1,msg:'Garcia, Frances - balance ₱15,000 overdue 62 days',type:'alert',read:false,ts:'May 22, 8:00 AM'},
        {id:2,msg:'14 students pending voucher verification',type:'info',read:false,ts:'May 22, 7:30 AM'},
        {id:3,msg:'New registration request: Teresa Macaraeg',type:'info',read:false,ts:'May 21, 4:00 PM'},
      ]);
      DB.set('seeded',true);
    }
    
    /* ── SESSION ── */
    let SESSION={user:null};
    const currentUser=()=>SESSION.user;
    
    /* ── ROLE CONFIGS ── */
    /* Five roles only. Finance covers the former cashier, accountant and auditor work. */
    const ROLE_LABELS={finance:'Finance / Cashier',teacher:'Teacher',parent:'Parent / Guardian',registrar:'Registrar',branch:'Branch Head'};
    /* accounts saved under a role that was retired are moved to the role that now does that work */
    const LEGACY_ROLE={cashier:'finance',accountant:'finance',auditor:'finance',admin:'registrar',lis:'registrar',president:'branch'};
    const ROLE_NAV={
      parent:[{s:'My Students',items:[{id:'dashboard',l:'Balances & Payments',i:'grid'},{id:'profile',l:'Account & Password',i:'user-check'}]}],
      finance:[
        {s:'Overview',items:[{id:'dashboard',l:'Dashboard',i:'grid'},{id:'collections',l:'Collections',i:'dollar',b:'3'},{id:'receivables',l:'Receivables',i:'file-text'},{id:'receipts',l:'Official Receipts',i:'clipboard'}]},
        {s:'Students',items:[{id:'soa',l:'Statement of Accounts',i:'list'},{id:'vouchers',l:'Vouchers & Grants',i:'tag'},{id:'discounts',l:'Discounts',i:'smile'}]},
        {s:'Reports',items:[{id:'daily-cash',l:'Daily Cash Report',i:'briefcase'},{id:'aging',l:'Aging Receivables',i:'activity'},{id:'audit',l:'Audit Trail',i:'shield'}]},
      ],
      registrar:[
        {s:'Enrollment',items:[{id:'dashboard',l:'Dashboard',i:'grid'},{id:'enroll',l:'Enrollment',i:'user-plus',b:'NEW'},{id:'students',l:'Student Records',i:'users'},{id:'requirements',l:'Requirements',i:'check-circle'}]},
        {s:'Records',items:[{id:'sections',l:'Sections',i:'list'},{id:'timetable',l:'Class Timetables',i:'calendar'},{id:'lis',l:'LIS / EBEIS Export',i:'download'},{id:'soa',l:'Statement of Accounts',i:'list'},{id:'vouchers',l:'Vouchers & Grants',i:'tag'}]},
        {s:'Reports',items:[{id:'sf-reports',l:'SF1–SF10 Reports',i:'file-text'},{id:'audit',l:'Audit Trail',i:'shield'}]},
      ],
      branch:[
        {s:'Overview',items:[{id:'dashboard',l:'Dashboard',i:'grid'},{id:'students',l:'Student Records',i:'users'},{id:'timetable',l:'AI Timetable',i:'calendar',b:'AI'},{id:'collections',l:'Collections',i:'dollar'},{id:'receivables',l:'Receivables',i:'file-text'},{id:'multi-branch',l:'Multi-Branch View',i:'map'}]},
        {s:'Management',items:[{id:'enroll',l:'Enrollment',i:'user-plus'},{id:'teachers',l:'Teachers',i:'user-check'},{id:'sections',l:'Sections',i:'list'},{id:'soa',l:'Statement of Accounts',i:'list'},{id:'vouchers',l:'Vouchers & Grants',i:'tag'},{id:'discounts',l:'Discounts',i:'smile'}]},
        {s:'Reports',items:[{id:'daily-cash',l:'Daily Cash Report',i:'briefcase'},{id:'sf-reports',l:'SF Reports',i:'file-text'},{id:'audit',l:'Audit Trail',i:'shield'}]},
        {s:'Admin',items:[{id:'user-mgmt',l:'User Management',i:'user-check'}]},
      ],
      teacher:[
        {s:'My Classes',items:[{id:'dashboard',l:'Dashboard',i:'grid'},{id:'timetable',l:'My Timetable',i:'calendar'},{id:'students',l:'My Students',i:'users'}]},
        {s:'Records',items:[{id:'sf-reports',l:'Class Records',i:'file-text'},{id:'audit',l:'Activity Log',i:'shield'}]},
      ],
    };
    
    /* ── SVG ICONS ── */
    const ICONS={
      grid:`<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>`,
      dollar:`<line x1="12" y1="1" x2="12" y2="23"/><path d="M17 5H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6"/>`,
      'file-text':`<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/>`,
      clipboard:`<path d="M9 5H7a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-2"/><rect x="9" y="3" width="6" height="4" rx="1"/><line x1="9" y1="12" x2="15" y2="12"/><line x1="9" y1="16" x2="12" y2="16"/>`,
      list:`<line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/>`,
      tag:`<path d="M20.59 13.41l-7.17 7.17a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82z"/><line x1="7" y1="7" x2="7.01" y2="7"/>`,
      smile:`<circle cx="12" cy="12" r="10"/><path d="M8 14s1.5 2 4 2 4-2 4-2"/><line x1="9" y1="9" x2="9.01" y2="9"/><line x1="15" y1="9" x2="15.01" y2="9"/>`,
      briefcase:`<rect x="2" y="7" width="20" height="14" rx="2"/><path d="M16 21V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v16"/>`,
      activity:`<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>`,
      shield:`<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>`,
      'user-check':`<path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="8.5" cy="7" r="4"/><polyline points="17 11 19 13 23 9"/>`,
      'user-plus':`<path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="8.5" cy="7" r="4"/><line x1="20" y1="8" x2="20" y2="14"/><line x1="23" y1="11" x2="17" y2="11"/>`,
      users:`<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>`,
      download:`<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>`,
      calendar:`<rect x="3" y="4" width="18" height="18" rx="2" ry="2"/><line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/>`,
      map:`<polygon points="1 6 1 22 8 18 16 22 23 18 23 2 16 6 8 2 1 6"/><line x1="8" y1="2" x2="8" y2="18"/><line x1="16" y1="6" x2="16" y2="22"/>`,
      'check-circle':`<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>`,
      'alert-triangle':`<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>`,
      'trending-up':`<polyline points="23 6 13.5 15.5 8.5 10.5 1 18"/><polyline points="17 6 23 6 23 12"/>`,
      printer:`<polyline points="6 9 6 2 18 2 18 9"/><path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/><rect x="6" y="14" width="12" height="8"/>`,
      edit:`<path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/>`,
      trash:`<polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>`,
      eye:`<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>`,
      'eye-off':`<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><path d="M14.12 14.12a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/>`,
      plus:`<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>`,
    };
    const ic=(n)=>`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${ICONS[n]||''}</svg>`;
    
    /* ── HELPERS ── */
    const now=()=>new Date().toLocaleString('en-PH',{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});
    const peso=(n)=>'₱'+Number(n||0).toLocaleString('en-PH',{minimumFractionDigits:0});
    const initials=(s)=>{const p=s.trim().split(' ');return(p[0][0]+(p[p.length-1][0])).toUpperCase()};
    const statusBadge=(b)=>b<=0?'<span class="badge bg-green">Paid</span>':b>10000?'<span class="badge bg-red">Overdue</span>':'<span class="badge bg-warn">Pending</span>';
    function filterRows(inputId,tableId){const q=document.getElementById(inputId)?.value?.toLowerCase()||'';document.querySelectorAll(`#${tableId} tbody tr`).forEach(r=>{r.style.display=r.textContent.toLowerCase().includes(q)?'':'none'})}
    function showScreen(id){document.querySelectorAll('.screen').forEach(s=>s.classList.remove('active'));document.getElementById(id).classList.add('active')}
    let _opener=null;
    function openModal(id){const m=document.getElementById(id);_opener=document.activeElement;m.setAttribute('role','dialog');m.setAttribute('aria-modal','true');const t=m.querySelector('.modal-title');if(t){t.id=t.id||id+'-t';m.setAttribute('aria-labelledby',t.id)}m.classList.add('open');a11yPass();setTimeout(()=>{(m.querySelector('input:not([readonly]):not([type=hidden]),select,textarea')||m.querySelector('.modal-close')||m).focus()},30)}
    function closeModal(id){const el=document.getElementById(id);if(el&&el.dataset.locked==='1'){cancelForcedChange();return}el.classList.remove('open');if(_opener&&document.contains(_opener))_opener.focus();if(typeof _livePending!=='undefined'&&_livePending)setTimeout(()=>liveRefresh(true),50)}
    document.addEventListener('click',e=>{if(e.target.classList.contains('modal-overlay')&&e.target.dataset.locked!=='1')closeModal(e.target.id)});
    
    /* ── AUTH ── */
    function showLoginLoading(user){
      const ov=document.getElementById('login-loading-overlay');
      const txt=document.getElementById('lload-text');
      if(txt)txt.textContent=`Welcome, ${user.fname}. Preparing your dashboard…`;
      if(ov)ov.classList.add('show');
      setTimeout(()=>{
        launchApp(user);
        if(ov)ov.classList.remove('show');
      },900);
    }
    /* ── APP LAUNCH ── */
    function launchApp(user){
      document.getElementById('login-screen').classList.remove('active');
      const app=document.getElementById('app-screen');
      app.style.display='block';
      const initl=user.initials||user.fname[0]+user.lname[0];
      document.getElementById('sb-av').textContent=initl;
      document.getElementById('sb-name').textContent=user.fname+' '+user.lname;
      document.getElementById('sb-role').textContent=ROLE_LABELS[user.role]||user.role;
      document.getElementById('sb-branch-name').textContent=user.branch;
      document.getElementById('topbar-av').textContent=initl;
      buildSidebar(user.role);
      const nb=document.getElementById('notif-btn');if(nb)nb.style.display=user.role==='parent'?'none':'';
      loadNotifications();updatePendingBadge();
      navigate('dashboard');
    }
    
    /* registration requests the signed-in Branch Head may approve: their own branch, or every branch for "All Branches" */
    function myPendingUsers(){const me=currentUser();return me&&me.role==='branch'?(DB.get('pending_users')||[]).filter(u=>me.branch==='All Branches'||u.branch===me.branch):[]}
    /* red count on "User Management" so a waiting request is seen from any page */
    function updatePendingBadge(){
      const item=document.getElementById('nav-user-mgmt');if(!item)return;
      const n=myPendingUsers().length;let b=item.querySelector('.nav-badge');
      if(!n){if(b)b.remove();return}
      if(!b){b=document.createElement('span');b.className='nav-badge red';item.appendChild(b)}
      b.textContent=n;b.title=`${n} registration request${n>1?'s':''} awaiting approval`;
    }
    function buildSidebar(role){
      const nav=ROLE_NAV[role]||ROLE_NAV.finance;
      document.getElementById('sidebar-nav').innerHTML=nav.map(section=>`
        <div class="sb-section"><div class="sb-lbl">${section.s}</div>
        ${section.items.map(item=>`
          <div class="nav-item" id="nav-${item.id}" onclick="navigate('${item.id}')" data-page="${item.id}">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${ICONS[item.i]||''}</svg>
            ${item.l}${item.b?`<span class="nav-badge">${item.b}</span>`:''}
          </div>`).join('')}
        </div>`).join('');
    }
    
    let currentPage='';
    const PAGE_TITLES={teachers:'Teachers',sections:'Sections',dashboard:'Dashboard','multi-branch':'Multi-Branch Overview',collections:'Collections',receivables:'Accounts Receivable',receipts:'Official Receipts',soa:'Statement of Accounts',vouchers:'Vouchers & Grants',discounts:'Discounts & Scholarships','daily-cash':'Daily Cash Report',aging:'Aging Receivables',audit:'Audit Trail',students:'Student Records',enroll:'Enrollment',requirements:'Requirements Checklist',lis:'LIS / EBEIS Export','sf-reports':'SF Reports','user-mgmt':'User Management',timetable:'AI Timetable Generator',profile:'My Profile'};
    
    const PAGES={dashboard:()=>renderDashboard(),collections:()=>renderCollections(),receivables:()=>renderReceivables(),receipts:()=>renderReceipts(),soa:()=>renderSOA(),vouchers:()=>renderVouchers(),discounts:()=>renderDiscounts(),'daily-cash':()=>renderDailyCash(),aging:()=>renderAging(),audit:()=>renderAudit(),students:()=>renderStudents(),enroll:()=>renderEnroll(),requirements:()=>renderRequirements(),lis:()=>renderLIS(),'sf-reports':()=>renderSFReports(),'user-mgmt':()=>renderUserMgmt(),timetable:()=>renderTimetablePage(),'multi-branch':()=>renderMultiBranch(),profile:()=>renderProfile(),teachers:()=>renderTeachers(),sections:()=>renderSections()};
    function navigate(page){
      const u=currentUser();
      if(u&&!allowedPages(u.role).has(page)){toast('You do not have access to that page.','error');page='dashboard'}
      if(currentPage==='enroll'&&page!=='enroll'&&document.getElementById('enroll-content')){captureEnrollStep();saveEnrollDraft()}
      if(currentPage==='timetable'&&page!=='timetable'&&_ttEdit&&_ttEdit.changes&&!confirm('Leave without saving your timetable changes?'))return;
      if(page!=='timetable')_ttEdit=null;
      document.body.classList.remove('sb-open');
      currentPage=page;
      document.querySelectorAll('.nav-item').forEach(n=>n.classList.remove('active'));
      const active=document.getElementById('nav-'+page);
      if(active) active.classList.add('active');
      document.getElementById('page-title').textContent=(page==='timetable'&&currentUser()?.role==='teacher')?'My Timetable':(PAGE_TITLES[page]||page);
      const mc=document.getElementById('main-content');
      mc.classList.remove('page-enter');
      mc.innerHTML=renderSkeleton();
      _lastNav=Date.now();
      const fn=PAGES[page];
      setTimeout(()=>{
        if(!currentUser())return; /* signed out during the skeleton delay */
        if(fn) fn();
        else document.getElementById('main-content').innerHTML=`<div class="empty-state">${ic('grid')}<h3>Page not found</h3><p>Choose a page from the menu.</p></div>`;
        void mc.offsetWidth;mc.classList.add('page-enter');a11yPass();
      },220);
    }
    function renderSkeleton(){
      return `<div class="skel-stats">${Array.from({length:4}).map(()=>`<div class="skel-stat-card"><div class="skel"></div><div class="skel"></div></div>`).join('')}</div>
      <div class="skel-card">${Array.from({length:5}).map(()=>`<div class="skel skel-line"></div>`).join('')}</div>`;
    }
    
    function toggleSidebar(){
      if(window.matchMedia('(max-width:900px)').matches){document.body.classList.toggle('sb-open');return}
      document.body.classList.toggle('sb-collapsed');
    }
    
    /* ── NOTIFICATIONS ── */
    /* Notifications can be global (no forRole) or targeted (e.g. at the Branch Head of a specific branch) */
    function notifVisible(n,u){
      if(!n.forRole)return true;
      if(!u)return false;
      if(n.forRole!==u.role)return false;
      if(n.forBranch&&n.forBranch!=='All Branches'&&u.branch!==n.forBranch&&u.branch!=='All Branches')return false;
      return true;
    }
    function notifyBranchHead(branch,msg){
      if(!branch)return;
      DB.push('notifications',{id:DB.nextId('notifications'),msg,type:'info',read:false,ts:now(),forRole:'branch',forBranch:branch});
      loadNotifications();
    }
    function loadNotifications(){
      const u=currentUser();if(u&&u.role==='parent')return;   /* guardians have no notifications */
      const notifs=(DB.get('notifications')||[]).filter(n=>notifVisible(n,u));
      const unread=notifs.filter(n=>!n.read);
      const dot=document.querySelector('.notif-dot');
      if(dot) dot.style.display=unread.length?'':'none';
      const list=document.getElementById('notif-list');
      if(!list) return;
      if(!notifs.length){list.innerHTML='<div style="padding:1rem;text-align:center;color:var(--text-3);font-size:13px">No notifications</div>';return}
      list.innerHTML=notifs.slice().reverse().map(n=>`<div class="notif-item${n.read?'':' notif-unread'}"><div class="notif-msg">${n.forRole?'👤 ':''}${n.msg}</div><div class="notif-time">${n.ts}</div></div>`).join('');
    }
    function toggleNotif(){const d=document.getElementById('notif-dropdown');d.style.display=d.style.display==='none'?'block':'none'}
    function markAllRead(e){
      e.stopPropagation();
      const u=currentUser();
      DB.set('notifications',(DB.get('notifications')||[]).map(n=>notifVisible(n,u)?{...n,read:true}:n));
      loadNotifications();
      document.getElementById('notif-dropdown').style.display='none';
    }
    document.addEventListener('click',e=>{const btn=document.getElementById('notif-btn');const drop=document.getElementById('notif-dropdown');if(drop&&btn&&!btn.contains(e.target)&&drop.style.display!=='none')drop.style.display='none'});
    
    /* ═══ PAGE RENDERS ═══ */
    const countedPay=p=>p.status!=='pending'&&p.status!=='void';
    const localDate=()=>{const d=new Date();return `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`};
    function renderDashboard(){
      const role=currentUser().role;
      if(role==='teacher'){renderTeacherDashboard();return}
      if(role==='parent'){renderParentDashboard();return}
      const students=(DB.get('students')||[]).filter(inMyBranch);
      const payments=(DB.get('payments')||[]).filter(inMyBranch);
      const audit=(DB.get('audit')||[]);
      const ok=payments.filter(countedPay);
      const totalColl=ok.filter(countedPay).reduce((s,p)=>s+p.amount,0);
      const pendingPays=payments.filter(p=>p.status==='pending');
      const owing=students.filter(s=>s.balance>0).sort((a,b)=>b.balance-a.balance);
      const overdue=owing.filter(s=>s.balance>10000).length,pendingAcc=owing.length-overdue;
      const totalBal=owing.reduce((s,st)=>s+st.balance,0);
      const enrolled=students.filter(s=>s.status==='enrolled').length;
      const ym=d=>`${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}`;const nowD=new Date();
      const thisM=ym(nowD),lastM=ym(new Date(nowD.getFullYear(),nowD.getMonth()-1,1));
      const cm=ok.filter(p=>p.date.startsWith(thisM)).filter(countedPay).reduce((s,p)=>s+p.amount,0),lm=ok.filter(p=>p.date.startsWith(lastM)).filter(countedPay).reduce((s,p)=>s+p.amount,0);
      const trend=lm?`${cm>=lm?'+':''}${Math.round((cm-lm)/lm*100)}% vs last month`:cm?`${peso(cm)} collected this month`:'No collections yet this month';
      const ch=k=>ok.filter(p=>p.channel===k).filter(countedPay).reduce((s,p)=>s+p.amount,0);
      const esc_=students.filter(s=>s.voucher==='ESC').length,shs_=students.filter(s=>s.voucher==='SHS').length,unver=students.filter(s=>s.voucher&&s.voucherStatus!=='verified').length;
      const isReadOnly=role==='parent';
      const scope=currentUser().branch==='All Branches'?'All branches':currentUser().branch+' branch';
      document.getElementById('main-content').innerHTML=`
      <div class="stats-grid fade-up">
        <div class="stat-card sc-gold d1"><div class="stat-icon si-gold">${ic('dollar')}</div><div class="stat-label">Total Collections</div><div class="stat-val">${peso(totalColl)}</div><div class="stat-change ${cm>=lm?'sc-up':'sc-dn'}"><span class="${cm>=lm?'':'down'}" style="display:inline-flex">${ic('trending-up')}</span> ${trend}</div></div>
        <div class="stat-card sc-navy d2"><div class="stat-icon si-navy">${ic('file-text')}</div><div class="stat-label">Outstanding Receivables</div><div class="stat-val">${peso(totalBal)}</div><div class="stat-change sc-dn">${ic('alert-triangle')} ${overdue} overdue · ${pendingAcc} pending</div></div>
        <div class="stat-card sc-green d3"><div class="stat-icon si-green">${ic('users')}</div><div class="stat-label">Enrolled Students</div><div class="stat-val">${enrolled}</div><div class="stat-change sc-neutral">S.Y. ${SY} · ${scope}</div></div>
        <div class="stat-card sc-red d4"><div class="stat-icon si-red">${ic('clipboard')}</div><div class="stat-label">Payments to Verify</div><div class="stat-val">${pendingPays.length}</div><div class="stat-change sc-neutral">${peso(pendingPays.reduce((s,p)=>s+p.amount,0))} in GCash / bank</div></div>
      </div>
      <div class="grid-2 fade-up d2">
        <div class="card">
          <div class="card-header"><div><div class="card-title">Collected vs. outstanding</div><div class="card-sub">S.Y. ${SY} · ${scope} · verified payments</div></div><div class="tab-row" role="group" aria-label="Chart period"><button class="tab-btn ${_chartMode==='monthly'?'active':''}" aria-pressed="${_chartMode==='monthly'}" onclick="_chartMode='monthly';renderDashboard()">Monthly</button><button class="tab-btn ${_chartMode==='quarterly'?'active':''}" aria-pressed="${_chartMode==='quarterly'}" onclick="_chartMode='quarterly';renderDashboard()">Quarterly</button></div></div>
          <div class="card-body">${collectionsChart()}</div>
        </div>
        <div class="card">
          <div class="card-header"><div class="card-title">Payment Channels</div><span class="badge bg-gold">S.Y. to date</span></div>
          <div class="card-body">
            ${channelDonut(Object.fromEntries(['cash','gcash','bank'].map(k=>[k,{amount:ch(k),count:ok.filter(p=>p.channel===k).length}])),'Verified collections by payment channel')}
          </div>
        </div>
      </div>
      <div class="card fade-up d2" style="margin-bottom:1rem"><div class="card-header"><div><div class="card-title">Enrollment and collection by grade and strand</div><div class="card-sub">S.Y. ${SY} · ${scope} · collected = verified payments less refunds, as a share of net fees</div></div></div>
        <div class="card-body">${gradeStrandHTML()}</div></div>
      <div class="grid-2 fade-up d3">
        <div class="card">
          <div class="card-header"><div><div class="card-title">Outstanding Accounts</div><div class="card-sub">Overdue and pending balances only · ${owing.length} account${owing.length===1?'':'s'}</div></div><button class="link-btn" onclick="navigate('receivables')">View all</button></div>
          <div class="card-body">
            ${owing.length?`<div class="filter-bar" style="margin-bottom:.75rem">
              <div class="search-box">${ic('eye')}<label class="sr-only" for="dash-search">Search outstanding accounts</label><input id="dash-search" type="text" placeholder="Search student…" oninput="filterRows('dash-search','dash-table')"/></div>
            </div>
            <table class="data-table" id="dash-table"><caption class="sr-only">Students with overdue or pending balances</caption>
              <thead><tr><th scope="col">Student</th><th scope="col">Grade</th><th scope="col">Balance</th><th scope="col">Status</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
              <tbody>${owing.slice(0,8).map(s=>`
                <tr onclick="openStudentDetail(${s.id})">
                  <td><div style="display:flex;align-items:center;gap:.45rem"><div class="stu-av">${initials(s.fname+' '+s.lname)}</div><div><div class="td-bold">${s.lname}, ${s.fname}</div><div class="td-muted">${s.sectionId&&sectionById(s.sectionId)?esc(sectionById(s.sectionId).name):s.strand}</div></div></div></td>
                  <td>G${s.grade}</td>
                  <td style="font-weight:600;color:${s.balance>10000?'var(--red)':'var(--warn)'}">${peso(s.balance)}</td>
                  <td>${statusBadge(s.balance)}</td>
                  <td>${!isReadOnly?`<button class="btn-primary btn-sm" onclick="event.stopPropagation();openPayment(${s.id})">Pay</button>`:''}</td>
                </tr>`).join('')}
              </tbody>
            </table>${owing.length>8?`<p class="td-muted" style="margin-top:.5rem">Showing the 8 largest of ${owing.length}. <button class="link-btn" onclick="navigate('receivables')">See all receivables</button></p>`:''}`
            :'<div class="empty-state"><h3>No overdue or pending accounts</h3><p>Every student in this view is fully paid.</p></div>'}
          </div>
        </div>
        <div class="stack">
          <div class="card">
            <div class="card-header"><div class="card-title">Recent Activity</div></div>
            <div class="card-body-sm">
              ${audit.slice(-5).reverse().map(a=>`
              <div class="activity-item">
                <div class="act-icon ${a.action.includes('Payment')?'ai-pay':a.action.includes('enroll')?'ai-enroll':a.action.includes('void')?'ai-alert':'ai-info'}">${ic(a.action.includes('Payment')?'dollar':a.action.includes('enroll')?'user-plus':a.action.includes('void')?'alert-triangle':'shield')}</div>
                <div><div class="act-main">${esc(a.detail)}</div><div class="act-time">${esc(a.ts)} · ${esc(a.user)}</div></div>
              </div>`).join('')||'<p class="td-muted">No activity yet.</p>'}
            </div>
          </div>
          <div class="card">
            <div class="card-header"><div class="card-title">Voucher Tracking</div><span class="badge bg-gold">${SY}</span></div>
            <div class="card-body">
              <div class="voucher-row"><div class="vou-label">ESC Voucher (JHS)</div><div><div class="vou-amt">₱18,500/yr</div><div class="vou-sub">${esc_} grantee${esc_===1?'':'s'}</div></div></div>
              <div class="voucher-row"><div class="vou-label">SHS Voucher</div><div><div class="vou-amt">₱22,400/yr</div><div class="vou-sub">${shs_} grantee${shs_===1?'':'s'}</div></div></div>
              ${unver?`<div class="alert-box alert-warn" style="margin-top:.5rem"><p>⚠ ${unver} voucher${unver>1?'s':''} awaiting Branch Head verification</p><small><button class="link-btn" onclick="navigate('vouchers')">Open Vouchers &amp; Grants</button></small></div>`:'<div class="alert-box alert-success" style="margin-top:.5rem"><p>✓ All vouchers verified</p></div>'}
            </div>
          </div>
        </div>
      </div>
      ${!isReadOnly?`<div style="display:flex;gap:.65rem;flex-wrap:wrap;margin-top:.5rem" class="fade-up d4">
        ${['finance','branch'].includes(role)?'<button class="btn-gold" onclick="openPaymentModal()">+ Record Payment</button>':''}
        ${['branch','registrar'].includes(role)?`<button class="btn-primary" onclick="navigate('enroll')">+ Enroll Student</button>`:''}
        ${role==='branch'?`<button class="btn-outline" onclick="navigate('timetable')">✦ AI Timetable</button><button class="btn-outline" onclick="navigate('multi-branch')">Multi-Branch View</button>`:''}
      </div>`:''}`;
    }
    
    function downloadCSV(name,rows){
      if(typeof rows==='string'){const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([rows],{type:'text/csv'}));a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);return}
      const cell=v=>{v=String(v==null?'':v);if(/^[=+\-@]/.test(v))v="'"+v;return '"'+v.replace(/"/g,'""')+'"'};
      const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([rows.map(r=>r.map(cell).join(',')).join('\r\n')],{type:'text/csv'}));
      a.download=name;a.click();URL.revokeObjectURL(a.href);
    }
    /* Age of a balance = days since the student's last verified payment (or since classes opened in June if none yet) */
    function balanceAge(s){
      const last=(DB.get('payments')||[]).filter(p=>p.studentId===s.id&&countedPay(p)).map(p=>p.date).sort().pop();
      const from=new Date((last||SY_KEY.slice(0,4)+'-06-08')+'T00:00:00');
      return Math.max(0,Math.floor((Date.now()-from.getTime())/86400000));
    }
    function renderAging(){
      const wb=(DB.get('students')||[]).filter(inMyBranch).filter(s=>s.balance>0).map(s=>({...s,age:balanceAge(s)})).sort((a,b)=>b.age-a.age||b.balance-a.balance);
      const B=[['0–30 days',0,30],['31–60 days',31,60],['61–90 days',61,90],['90+ days',91,1e9]].map(([l,a,b])=>{const g=wb.filter(s=>s.age>=a&&s.age<=b);return{l,n:g.length,v:g.reduce((t,s)=>t+s.balance,0)}});
      const ro=isRO();
      document.getElementById('main-content').innerHTML=`
      <div class="grid-eq fade-up">
        <div class="card"><div class="card-header"><div><div class="card-title">Aging Summary</div><div class="card-sub">Days since the last verified payment</div></div></div><div class="card-body">
          ${B.map((b,i)=>`<div class="sum-row"><span class="sum-label">${b.l} · ${b.n} account${b.n===1?'':'s'}</span><span class="sum-val" style="color:${i<2?'var(--warn)':'var(--red)'}">${peso(b.v)}</span></div>`).join('')}
          <div class="sum-row"><span>TOTAL</span><span>${peso(wb.reduce((t,s)=>t+s.balance,0))}</span></div>
        </div></div>
        <div class="card"><div class="card-header"><div><div class="card-title">Balance by age</div><div class="card-sub">Darker = older balance</div></div></div><div class="card-body">
          ${barsSVG(B.map((b,i)=>({label:b.l,vals:[b.v],color:CH_COL.aging[i],tip:`${b.n} account${b.n===1?'':'s'}`})),[{name:'Outstanding balance',color:CH_COL.aging[3]}],'Outstanding balance by days since the last verified payment')}
          ${chartTable('Balance by age',['Age','Accounts','Balance'],B.map(b=>[b.l,b.n,peso(b.v)]))}</div></div>
      </div>
      <div class="card fade-up d2">
        <div class="card-header"><div><div class="card-title">Accounts with a balance</div><div class="card-sub">Oldest first</div></div>${wb.length?'<button class="btn-outline btn-sm" onclick="exportReminders()">Download reminder list (CSV)</button>':''}</div>
        <div class="card-body">${wb.length?`
          <table class="data-table"><caption class="sr-only">Accounts by age of balance</caption>
            <thead><tr><th scope="col">Student</th><th scope="col">Grade</th><th scope="col">Balance</th><th scope="col">Days since last payment</th><th scope="col"><span class="sr-only">Action</span></th></tr></thead>
            <tbody>${wb.map(s=>`
              <tr><td class="td-bold">${esc(s.lname)}, ${esc(s.fname)}</td><td>G${s.grade}</td>
              <td style="color:${s.balance>10000?'var(--red)':'var(--warn)'};font-weight:600">${peso(s.balance)}</td>
              <td><span class="badge ${s.age>60?'bg-red':'bg-warn'}">${s.age} days</span></td>
              <td>${ro?'':`<button class="btn-primary btn-sm" onclick="openPayment(${s.id})">Record Payment</button>`}</td></tr>`).join('')}
            </tbody></table>`:'<div class="empty-state"><h3>No outstanding balances</h3><p>Every student is fully paid.</p></div>'}
        </div>
      </div>`;
    }
    function exportReminders(){
      const wb=(DB.get('students')||[]).filter(inMyBranch).filter(s=>s.balance>0);
      downloadCSV('Payment_Reminders.csv',[['Student','Grade','Section','Guardian','Contact no.','Balance','Days since last payment']].concat(wb.map(s=>{const d=s.enrollmentDetails||{};return[`${s.lname}, ${s.fname}`,s.grade,s.section||'',d.guardianName||'',d.contact||'',s.balance,balanceAge(s)]})));
      auditLog('Report downloaded','students',0,'Payment reminder list exported');
    }
    
    /* ── LEGAL / COMPLIANCE ── */
    const LEGAL={
      privacy:['Privacy Policy',`<p>MTCGS follows the principles of the Data Privacy Act of 2012 (RA 10173): transparency, legitimate purpose, and proportionality.</p>
      <h4>What we collect</h4><ul><li>Student name, grade level, strand, branch, and enrollment details required on the school's enrollment form</li><li>Fees, payments (date, amount, channel, reference number) and balances</li><li>Staff and parent account names, emails, roles, and an audit trail of actions</li></ul>
      <h4>What we do not collect</h4><ul><li>No advertising or behavioral tracking, no device identifiers, no location, and no contacts or camera access</li><li>No data is sent to third parties, except for GCash QR payments: PayMongo, the payment processor, receives the amount, a reference number and an internal student number (no names or contact details)</li></ul>
      <h4>Why and how long</h4><p>Data is used only for enrollment, fee tracking, payment verification, and reports. Records are kept only as long as school and audit rules require.</p>
      <h4>Who can see it</h4><p>Access depends on role and branch (Patnubay and Noveleta). Parents see only their own child.</p>
      <h4>Your rights</h4><p>You may ask the school to access, correct, or delete your data, or object to its processing, through your branch office.</p>
      <p><small>This prototype stores data in your browser's local storage on this device only.</small></p>`],
      terms:['Terms of Service',`<ul><li>Use the system only for school tasks that match your role.</li><li>Keep your password private. Do not share accounts.</li><li>Record payments accurately. You cannot verify a payment you recorded yourself.</li><li>All actions are logged for audit. Misuse may lead to loss of access and school disciplinary action.</li><li>There are no subscriptions, hidden fees, or automatic renewals. Fees shown are the school's published fees.</li><li>Downloaded reports contain private data. Store and share them only as the school permits.</li><li>The school will post any change to these terms here.</li></ul>`],
      sdk:['Third-party audit',`<p>This system loads <b>no third-party scripts, trackers, analytics, CDNs, or web fonts</b>. Everything runs from three local files.</p><table class="data-table"><thead><tr><th scope="col">Item</th><th scope="col">Use</th><th scope="col">License</th></tr></thead><tbody><tr><td>Inline SVG icons</td><td>Interface icons</td><td>Own / Lucide-style (ISC)</td></tr><tr><td>System font stack (Inter if installed)</td><td>Text</td><td>No download. Inter is OFL if self-hosted</td></tr><tr><td>Browser APIs</td><td>Local storage, CSV export</td><td>n/a</td></tr></tbody></table>`],
      keys:['Keyboard help',`<ul><li><b>Tab / Shift+Tab</b>: move between controls</li><li><b>Enter or Space</b>: activate buttons, menu items, and table rows</li><li><b>Escape</b>: close a dialog</li><li>Use "Skip to main content" at the top of the page to jump past the menu.</li></ul>`]
    };
    function openLegal(k){document.getElementById('legal-title').textContent=LEGAL[k][0];document.getElementById('legal-body').className='modal-body legal-body';document.getElementById('legal-body').innerHTML=LEGAL[k][1];openModal('modal-legal')}
    /* Every password box gets a show/hide button and the 15-character limit */
    function pwToggles(){
      document.querySelectorAll('input[type=password]:not([data-pw])').forEach(i=>{
        i.dataset.pw='1';if(!['l-pwd','cur-pwd'].includes(i.id))i.maxLength=15;   /* sign-in and current-password boxes must still accept older passwords longer than 15 */
        const w=document.createElement('span');w.className='pw-wrap';i.parentNode.insertBefore(w,i);w.appendChild(i);
        w.insertAdjacentHTML('beforeend',`<button type="button" class="pw-eye" aria-label="Show password" aria-pressed="false" onclick="togglePw(this)">${ic('eye')}</button>`);
      });
    }
    function togglePw(b){const i=b.previousElementSibling;const show=i.type==='password';i.type=show?'text':'password';b.setAttribute('aria-pressed',String(show));b.setAttribute('aria-label',show?'Hide password':'Show password');b.innerHTML=ic(show?'eye-off':'eye');i.focus()}
    /* Accessibility pass: labels, alt text, keyboard focus for clickable non-buttons */
    function a11yPass(){
      pwToggles();
      document.querySelectorAll('img:not([alt])').forEach(i=>i.alt='Uploaded document preview');
      document.querySelectorAll('svg:not([aria-hidden]):not([role])').forEach(s=>s.setAttribute('aria-hidden','true'));
      document.querySelectorAll('button:not([aria-label])').forEach(b=>{if(!b.textContent.trim()&&b.title)b.setAttribute('aria-label',b.title)});
      document.querySelectorAll('input:not([aria-label]):not([type=hidden]),select:not([aria-label])').forEach(i=>{if(i.labels&&i.labels.length)return;const l=i.closest('.form-group')&&i.closest('.form-group').querySelector('label');const t=(l&&l.textContent)||i.placeholder;if(t)i.setAttribute('aria-label',t)});
      document.querySelectorAll('.nav-item,tr[onclick],[onclick]:not(button):not(a):not(input):not(select):not(textarea):not(tr)').forEach(e=>{if(!e.hasAttribute('tabindex'))e.setAttribute('tabindex','0');if(e.classList.contains('nav-item')&&!e.hasAttribute('role'))e.setAttribute('role','button')});
    }
    /* Input rules, applied while typing and pasting: names keep letters, spaces, hyphens and periods; digit fields keep digits;
       every other text box drops characters that could break markup or spreadsheet exports (passwords and the sign-in box are left alone) */
    const INPUT_STRIP={name:/[^A-Za-zÀ-ÖØ-öø-ÿ\s.\-]/g,digits:/\D/g,text:/[<>{}\[\]$%^*=+~\\|]/g};
    document.addEventListener('input',e=>{
      const el=e.target;if(!el||!el.dataset||el.dataset.pw)return;
      const rule=el.dataset.rule||((el.tagName==='TEXTAREA'||el.type==='text')&&el.id!=='l-email'?'text':'');
      const re=INPUT_STRIP[rule];if(!re)return;
      const v=el.value,c=v.replace(re,'');if(c===v)return;
      const p=Math.max(0,(el.selectionStart==null?c.length:el.selectionStart)-(v.length-c.length));el.value=c;try{el.setSelectionRange(p,p)}catch(_){}
    },true);
    document.addEventListener('keydown',e=>{
      const open=[...document.querySelectorAll('.modal-overlay.open')].pop();
      if(e.key==='Escape'&&open){closeModal(open.id);return}
      if(e.key==='Tab'&&open){const f=[...open.querySelectorAll('button,[href],input:not([type=hidden]),select,textarea,[tabindex="0"]')].filter(x=>x.offsetParent);if(!f.length)return;const a=f[0],z=f[f.length-1];if(e.shiftKey&&document.activeElement===a){e.preventDefault();z.focus()}else if(!e.shiftKey&&document.activeElement===z){e.preventDefault();a.focus()}}
      if((e.key==='Enter'||e.key===' ')&&e.target.matches('.nav-item,tr[onclick],[onclick]:not(button):not(a):not(input):not(select):not(textarea)')){e.preventDefault();e.target.click()}
    });
    /* One-time data migration: rename old branches, make sure the demo accounts exist, move retired roles to the five current ones */
    function migrateData(){
      Object.keys(localStorage).filter(k=>k.startsWith('mtcgs_')).forEach(k=>{const v=localStorage.getItem(k);const n=v.replace(/"Branch 1"/g,'"Patnubay"').replace(/"Branch 2"/g,'"Noveleta"');if(n!==v)localStorage.setItem(k,n)});
      const users=DB.get('users');if(!users)return;
      [['parent','Parent','Guardian','parent','Patnubay'],['branch2','Nina','Salazar','branch','Noveleta']].forEach(([em,f,l,role,br])=>{
        if(!users.some(u=>u.email===em+'@mtcgs.edu.ph'))users.push({id:users.reduce((m,u)=>Math.max(m,u.id||0),0)+1,fname:f,lname:l,email:em+'@mtcgs.edu.ph',password:'password',role,branch:br,status:'active',initials:f[0]+l[0],...(role==='parent'?{studentId:1}:{})});
      });
      users.forEach(u=>{if(LEGACY_ROLE[u.role])u.role=LEGACY_ROLE[u.role]});
      DB.set('users',users);
      const pend=DB.get('pending_users')||[];
      if(pend.some(u=>LEGACY_ROLE[u.role])){pend.forEach(u=>{if(LEGACY_ROLE[u.role])u.role=LEGACY_ROLE[u.role]});DB.set('pending_users',pend)}
    }
    /* ── ENROLLMENT ── */
    /* ── enrollData helpers (fixes prior bug where field values reset between steps) ── */
    function isCanvasBlank(c){const ctx=c.getContext('2d');if(!ctx)return true;const p=ctx.getImageData(0,0,c.width,c.height).data;for(let i=3;i<p.length;i+=4){if(p[i]!==0)return false}return true}
    const enrollBranchDefault=()=>currentUser()&&currentUser().branch!=='All Branches'?currentUser().branch:'Patnubay';
    /* staff tied to one branch can only enroll into that branch; only all-branch accounts get a choice */
    const enrollBranches=()=>currentUser()&&currentUser().branch&&currentUser().branch!=='All Branches'?[currentUser().branch]:['Patnubay','Noveleta'];
    function refillEnrollSections(){
      const el=document.getElementById('en-section');if(!el)return;
      el.innerHTML=sectionOptions(document.getElementById('en-grade').value,'',document.getElementById('en-branch')?.value||enrollBranchDefault());
      refreshReqMarks();
    }
    /* Birthdate limits for a Junior / Senior High learner: 10 to 25 years old today */
    function dobLimits(){const d=new Date();return{max:ymd(new Date(d.getFullYear()-10,d.getMonth(),d.getDate())),min:ymd(new Date(d.getFullYear()-26,d.getMonth(),d.getDate()+1))}}
    function ageFrom(dob){if(!/^\d{4}-\d{2}-\d{2}$/.test(dob||''))return'';const b=new Date(dob+'T00:00:00'),n=new Date();let a=n.getFullYear()-b.getFullYear();if(n.getMonth()<b.getMonth()||(n.getMonth()===b.getMonth()&&n.getDate()<b.getDate()))a--;return a>=0?String(a):''}
    const REQ_MARK='<span class="req-mark" aria-hidden="true" title="Still needed">!</span>';
    function enroll1(){const L=dobLimits(),tr=ev('en-transfer','no')==='yes',vax=ev('en-vaccinated','no')==='yes';return `
      <div class="alert-box alert-info" style="margin-bottom:1rem"><p>Student Information - matches the official MTCGS enrollment form</p><small>Bold labels are required. A red ${REQ_MARK} marks what still needs an answer.</small></div>
      <div class="form-row"><div class="form-group"><label class="form-label" for="en-grade">Grade level</label>
        <select class="form-input input-compact" id="en-grade" required onchange="refillEnrollSections()">${['7','8','9','10','11','12'].map(g=>`<option ${evSel('en-grade',g)}>${g}</option>`).join('')}</select></div>
      <div class="form-group"><label class="form-label" for="en-transfer">Transferee?</label>
        <select class="form-input" id="en-transfer" required onchange="toggleTransferee()"><option value="no" ${evSel('en-transfer','no')}>No - returning/incoming</option><option value="yes" ${evSel('en-transfer','yes')}>Yes - transferee</option></select></div></div>
      <div class="form-row"><div class="form-group"><label class="form-label" for="en-lrn" id="lrn-lbl">${tr?'LRN (transferee)':'LRN (auto-generated)'}</label>
        <input class="form-input input-compact" id="en-lrn" required data-rule="digits" inputmode="numeric" maxlength="12" autocomplete="off" value="${esc(tr?ev('en-lrn-manual'):ev('en-lrn-auto'))}" ${tr?'':'readonly'} aria-describedby="lrn-hint" style="font-weight:600;letter-spacing:.04em"/>
        <div class="field-hint" id="lrn-hint">${tr?'Type the 12-digit DepEd LRN from the previous school.':'System-generated Learner Reference Number - no manual entry needed'}</div></div>
      <div class="form-group"><label class="form-label" for="en-scholarship">Scholarship grant (optional)</label>
        <select class="form-input" id="en-scholarship"><option value="" ${evSel('en-scholarship','')}>None</option><option value="ESC" ${evSel('en-scholarship','ESC')}>ESC</option><option value="SHS" ${evSel('en-scholarship','SHS')}>SHS Voucher</option><option value="Other" ${evSel('en-scholarship','Other')}>Other</option></select></div></div>
      <div class="form-row"><div class="form-group"><label class="form-label" for="en-fname">First name</label><input class="form-input" id="en-fname" required data-rule="name" maxlength="50" placeholder="Maria" value="${esc(ev('en-fname'))}"/></div>
      <div class="form-group"><label class="form-label" for="en-lname">Last name</label><input class="form-input" id="en-lname" required data-rule="name" maxlength="50" placeholder="Santos" value="${esc(ev('en-lname'))}"/></div></div>
      <div class="form-row"><div class="form-group"><label class="form-label" for="en-strand">Track &amp; Strand</label>
        <select class="form-input" id="en-strand" required>${['JHS','STEM','ABM','HUMSS','TVL','Arts & Design'].map(s=>`<option ${evSel('en-strand',s)}>${esc(s)}</option>`).join('')}</select></div>
      <div class="form-group"><label class="form-label" for="en-section">Section</label>
        <select class="form-input" id="en-section" required>${sectionOptions(ev('en-grade','7'),ev('en-section'),ev('en-branch')||enrollBranchDefault())}</select></div></div>
      <div class="form-row"><div class="form-group"><label class="form-label" for="en-gender">Gender</label>
        <select class="form-input input-compact" id="en-gender" required><option value="" ${evSel('en-gender','')}>Select…</option><option value="Male" ${evSel('en-gender','Male')}>Male</option><option value="Female" ${evSel('en-gender','Female')}>Female</option></select></div>
      <div class="form-group"><label class="form-label" for="en-dob">Birthdate</label><input class="form-input" type="date" id="en-dob" required min="${L.min}" max="${L.max}" value="${esc(ev('en-dob'))}" onchange="syncAge(true)" aria-describedby="dob-hint"/><div class="field-hint" id="dob-hint">The student must be 10 to 25 years old.</div></div></div>
      <div class="form-row"><div class="form-group"><label class="form-label" for="en-age">Age (from birthdate)</label><input class="form-input" type="number" id="en-age" readonly tabindex="-1" value="${esc(ageFrom(ev('en-dob'))||ev('en-age'))}" aria-describedby="dob-hint"/></div>
      <div class="form-group"><label class="form-label" for="en-siblings">No. of siblings</label><input class="form-input" type="number" min="0" max="20" id="en-siblings" required value="${esc(ev('en-siblings'))}"/></div></div>
      <div class="form-row"><div class="form-group"><label class="form-label" for="en-birthplace">Birthplace</label><input class="form-input" id="en-birthplace" required maxlength="100" value="${esc(ev('en-birthplace'))}"/></div>
      <div class="form-group"><label class="form-label" for="en-religion">Religion</label><input class="form-input" id="en-religion" required maxlength="60" value="${esc(ev('en-religion'))}"/></div></div>
      <div class="form-row"><div class="form-group"><label class="form-label" for="en-schoollast">School last attended</label><input class="form-input" id="en-schoollast" required maxlength="120" value="${esc(ev('en-schoollast'))}"/></div>
      <div class="form-group"><label class="form-label" for="en-branch">Branch</label>
        <select class="form-input" id="en-branch" required onchange="refillEnrollSections()"${enrollBranches().length===1?' aria-describedby="en-branch-note"':''}>${enrollBranches().map(b=>`<option ${(enrollBranches().includes(ev('en-branch'))?ev('en-branch'):enrollBranchDefault())===b?'selected':''}>${b}</option>`).join('')}</select>
        ${enrollBranches().length===1?`<div class="field-hint" id="en-branch-note">Students you enroll are added to your branch, ${esc(enrollBranches()[0])}.</div>`:''}</div></div>
      <div class="card" style="background:var(--cream);box-shadow:none;padding:.9rem 1rem;margin-top:.5rem">
        <div class="form-label" style="margin-bottom:.6rem">Vaccination record</div>
        <div class="form-group"><label class="form-label" for="en-vaccinated">Vaccinated?</label>
          <select class="form-input input-compact" id="en-vaccinated" required onchange="toggleVaxFields(this.value)"><option value="no" ${evSel('en-vaccinated','no')}>No</option><option value="yes" ${evSel('en-vaccinated','yes')}>Yes</option></select></div>
        <div id="vax-more" ${vax?'':'hidden'}>
          <div class="form-group"><label class="form-label" for="en-vaxbrand">Brand</label><input class="form-input" id="en-vaxbrand" required maxlength="60" value="${esc(ev('en-vaxbrand'))}"/></div>
          <div class="form-row"><div class="form-group" style="margin-bottom:0"><label class="form-label" for="en-vaxdate1">Date of 1st dose</label><input class="form-input" type="date" id="en-vaxdate1" required max="${localDate()}" value="${esc(ev('en-vaxdate1'))}"/></div>
          <div class="form-group" style="margin-bottom:0"><label class="form-label" for="en-vaxdate2">Date of 2nd dose (optional)</label><input class="form-input" type="date" id="en-vaxdate2" max="${localDate()}" value="${esc(ev('en-vaxdate2'))}"/></div></div>
        </div>
      </div>`}
    function toggleVaxFields(v){const m=document.getElementById('vax-more');if(m)m.hidden=v!=='yes';refreshReqMarks()}
    /* Not a transferee: the system LRN, read-only. Transferee: cleared so the registrar types the learner's existing 12-digit LRN. */
    function toggleTransferee(){
      const yes=document.getElementById('en-transfer')?.value==='yes',el=document.getElementById('en-lrn');if(!el)return;
      el.readOnly=!yes;el.value=yes?'':ev('en-lrn-auto');el.classList.remove('is-invalid');
      if(yes){enrollData['en-lrn-manual']='';el.focus()}
      document.getElementById('lrn-lbl').firstChild.textContent=yes?'LRN (transferee)':'LRN (auto-generated)';
      document.getElementById('lrn-hint').textContent=yes?'Type the 12-digit DepEd LRN from the previous school.':'System-generated Learner Reference Number - no manual entry needed';
      refreshReqMarks();
    }
    /* Age always follows the birthdate; a birthdate outside the 10–25 range is refused */
    function syncAge(fromUser){
      const d=document.getElementById('en-dob'),a=document.getElementById('en-age');if(!d||!a)return;
      if(d.value&&((d.min&&d.value<d.min)||(d.max&&d.value>d.max))){if(fromUser)toast('That birthdate is outside the allowed range: the student must be 10 to 25 years old.','error');d.value='';a.value='';d.classList.add('is-invalid');return}
      a.value=ageFrom(d.value);
    }
    const INCOME_BRACKETS=['Below ₱10,000','₱10,000 – ₱19,999','₱20,000 – ₱39,999','₱40,000 – ₱69,999','₱70,000 – ₱99,999','₱100,000 and above'];
    function enroll2(){return `
      <div class="alert-box alert-info" style="margin-bottom:1rem"><p>Guardian &amp; family information</p><small>The guardian's own email is kept for school notices. The guardian signs in with the username issued when enrollment is confirmed.</small></div>
      <div class="form-row"><div class="form-group"><label class="form-label" for="en-guardian-name">Name of guardian</label><input class="form-input" id="en-guardian-name" required data-rule="name" maxlength="80" value="${esc(ev('en-guardian-name'))}"/></div>
      <div class="form-group"><label class="form-label" for="en-guardian-relationship">Relationship to student</label><input class="form-input" id="en-guardian-relationship" required maxlength="40" placeholder="e.g. Mother, Aunt" value="${esc(ev('en-guardian-relationship'))}"/></div></div>
      <div class="form-row"><div class="form-group"><label class="form-label" for="en-guardian-email">Guardian's personal email</label><input class="form-input" type="email" id="en-guardian-email" required maxlength="80" placeholder="e.g. maria.santos@gmail.com" value="${esc(ev('en-guardian-email'))}"/></div>
      <div class="form-group"><label class="form-label" for="en-contact">Contact no.</label><input class="form-input input-compact" id="en-contact" required data-rule="digits" inputmode="numeric" maxlength="11" placeholder="09XXXXXXXXX" value="${esc(ev('en-contact'))}" aria-describedby="contact-hint"/><div class="field-hint" id="contact-hint">11-digit mobile number starting with 09</div></div></div>
      <div class="form-row"><div class="form-group"><label class="form-label" for="en-guardian-education">Highest educational attainment</label><input class="form-input" id="en-guardian-education" required maxlength="80" value="${esc(ev('en-guardian-education'))}"/></div>
      <div class="form-group"><label class="form-label" for="en-guardian-occupation">Occupation</label><input class="form-input" id="en-guardian-occupation" required maxlength="80" value="${esc(ev('en-guardian-occupation'))}"/></div></div>
      <div class="form-row"><div class="form-group"><label class="form-label" for="en-guardian-income">Monthly household income</label><select class="form-input input-compact" id="en-guardian-income" required><option value="">Select bracket…</option>${INCOME_BRACKETS.map(b=>`<option ${evSel('en-guardian-income',b)}>${b}</option>`).join('')}</select></div>
      <div class="form-group"><label class="form-label" for="en-address">Complete address</label><input class="form-input" id="en-address" required maxlength="200" value="${esc(ev('en-address'))}"/></div></div>
      <div class="form-row"><div class="form-group"><label class="form-label" for="en-mother-name">Mother's maiden name</label><input class="form-input" id="en-mother-name" required data-rule="name" maxlength="80" value="${esc(ev('en-mother-name'))}"/></div>
      <div class="form-group"><label class="form-label" for="en-mother-occupation">Mother's occupation</label><input class="form-input" id="en-mother-occupation" required maxlength="80" value="${esc(ev('en-mother-occupation'))}"/></div></div>
      <div class="form-row"><div class="form-group"><label class="form-label" for="en-father-name">Father's name</label><input class="form-input" id="en-father-name" required data-rule="name" maxlength="80" value="${esc(ev('en-father-name'))}"/></div>
      <div class="form-group"><label class="form-label" for="en-father-occupation">Father's occupation</label><input class="form-input" id="en-father-occupation" required maxlength="80" value="${esc(ev('en-father-occupation'))}"/></div></div>`}
    const ENROLL_REQS=[['en-req-sf9','Report card (SF9)'],['en-req-goodmoral','Good moral certificate'],['en-req-psa','PSA birth certificate']];
    function enroll5(){
      const u=currentUser(),tr=ev('en-transfer')==='yes',v=ev('en-voucher'),amt=parseFloat(ev('en-pay-amt'))||0;
      const row=(l,x)=>`<div class="sum-row"><span class="sum-label">${l}</span><span class="sum-val">${esc(x||'—')}</span></div>`;
      return `<div class="alert-box alert-success" style="margin-bottom:1rem"><p>✓ Ready to confirm enrollment</p><small>Review everything below. Use ← Back to correct anything before confirming.</small></div>
      ${row('Student name',`${ev('en-fname')} ${ev('en-lname')}`)}
      ${row('LRN',tr?ev('en-lrn-manual')+' (transferee)':ev('en-lrn-auto'))}
      ${row('Grade level',`Grade ${ev('en-grade')} - ${ev('en-strand')}`)}
      ${row('Section',(sectionById(Number(ev('en-section')))||{}).name)}
      ${row('Birthdate / age',`${ev('en-dob')} · ${ev('en-age')} years old`)}
      ${row('Branch',ev('en-branch'))}
      ${row('Guardian',`${ev('en-guardian-name')} (${ev('en-guardian-relationship')})`)}
      ${row('Guardian contact',`${ev('en-contact')} · ${ev('en-guardian-email')}`)}
      ${row('Voucher',v?`${v} · ${ev('en-vground')}`:'None')}
      ${row('Discount',DISCOUNT_LABEL[ev('en-discount','none')])}
      ${row('First payment',amt>0?`${peso(amt)} · ${CHANNEL_LABEL[ev('en-pay-ch','cash')]}`:'None')}
      ${row('School year',SY)}
      <div class="sig-review">${[['en-guardian-sig','Parent / guardian signature'],['en-student-sig','Student signature']].map(([k,l])=>enrollData[k]?`<figure><img src="${enrollData[k]}" alt="${l}"><figcaption>${l}</figcaption></figure>`:'').join('')}</div>
      <div style="display:flex;align-items:center;gap:.6rem;margin-top:1rem;padding:.75rem;background:var(--cream);border-radius:var(--radius)">
        <input type="checkbox" id="en-verify" style="width:16px;height:16px;accent-color:var(--gold)">
        <label for="en-verify" style="font-size:14px">I, <strong>${esc(u?u.fname+' '+u.lname:'Registrar')}</strong>, certify this enrollment record is complete and accurate.</label>
      </div>`}
    function mountSigPads(){
      initSigPad('en-sig-guardian','en-guardian-sig');
      initSigPad('en-sig-student','en-student-sig');
      refreshSigMarks();
    }
    function refreshSigMarks(){
      [['en-sig-guardian','en-guardian-sig'],['en-sig-student','en-student-sig']].forEach(([c,k])=>{
        const cv=document.getElementById(c),lab=document.querySelector(`label[for="${c}"]`);if(!cv||!lab)return;
        const has=!!enrollData[k]||!isCanvasBlank(cv);const m=lab.querySelector('.req-mark');
        if(!has&&!m)lab.insertAdjacentHTML('beforeend',REQ_MARK);
        if(has){if(m)m.remove();cv.classList.remove('is-invalid')}
      });
    }
    function initSigPad(canvasId,dataKey){
      const c=document.getElementById(canvasId);if(!c)return;
      const ctx=c.getContext('2d');if(!ctx)return;
      ctx.strokeStyle='#1a1a2e';ctx.lineWidth=2;ctx.lineCap='round';
      if(enrollData[dataKey]){const img=new Image();img.onload=()=>ctx.drawImage(img,0,0);img.src=enrollData[dataKey]}
      let drawing=false,last=null;
      const pos=(e)=>{const r=c.getBoundingClientRect();const t=e.touches?e.touches[0]:e;return{x:t.clientX-r.left,y:t.clientY-r.top}};
      const start=(e)=>{drawing=true;last=pos(e);e.preventDefault()};
      const move=(e)=>{if(!drawing)return;const p=pos(e);ctx.beginPath();ctx.moveTo(last.x,last.y);ctx.lineTo(p.x,p.y);ctx.stroke();last=p;e.preventDefault()};
      const end=()=>{if(!drawing)return;drawing=false;captureEnrollStep();refreshSigMarks();saveEnrollDraft()};
      c.addEventListener('mousedown',start);c.addEventListener('mousemove',move);window.addEventListener('mouseup',end);
      c.addEventListener('touchstart',start,{passive:false});c.addEventListener('touchmove',move,{passive:false});c.addEventListener('touchend',end);
    }
    function clearSigPad(canvasId){
      const c=document.getElementById(canvasId);if(!c)return;
      const ctx=c.getContext('2d');if(ctx)ctx.clearRect(0,0,c.width,c.height);
      const key=canvasId==='en-sig-guardian'?'en-guardian-sig':'en-student-sig';
      delete enrollData[key];refreshSigMarks();saveEnrollDraft();
    }
    function refreshEnrollStepUI(){
      for(let i=1;i<=ENROLL_STEPS.length;i++){
        const n=document.getElementById(`step-num-${i}`);const l=document.getElementById(`step-lbl-${i}`);const c=document.getElementById(`step-conn-${i}`);
        if(n)n.className='step-num '+(i<enrollStep?'done':i===enrollStep?'active':'pending');
        if(l)l.className='step-label '+(i<=enrollStep?'active':'pending');
        if(c)c.className='step-connector '+(i<enrollStep?'done':'');
      }
    }
    function renderLIS(){
      const students=(DB.get('students')||[]).filter(inMyBranch);
      document.getElementById('main-content').innerHTML=`
      <div class="card fade-up">
        <div class="card-header"><div><div class="card-title">LIS / EBEIS Export</div><div class="card-sub">CSV files you can open in Excel and upload to the DepEd portals</div></div></div>
        <div class="card-body">
          <div class="grid-eq" style="margin-bottom:1rem">
            <div class="alert-box alert-info"><p>LIS learner list</p><small>One row per learner: LRN, name, sex, birth date, grade, section, strand, school year.</small></div>
            <div class="alert-box alert-success"><p>EBEIS enrolment summary</p><small>Learner counts per grade and sex, for the school statistical report.</small></div>
          </div>
          <div style="display:flex;gap:.65rem;margin-bottom:1.25rem;flex-wrap:wrap">
            <button class="btn-primary" onclick="exportLIS('lis')">Download LIS CSV</button>
            <button class="btn-outline" onclick="exportLIS('ebeis')">Download EBEIS CSV</button>
          </div>
          <table class="data-table"><caption class="sr-only">Learners included in the export</caption><thead><tr><th scope="col">LRN</th><th scope="col">Last Name</th><th scope="col">First Name</th><th scope="col">Grade</th><th scope="col">Section</th><th scope="col">Strand</th></tr></thead>
          <tbody>${students.map(s=>`<tr><td class="td-muted">${esc(s.lrn)}</td><td class="td-bold">${esc(s.lname)}</td><td>${esc(s.fname)}</td><td>G${s.grade}</td><td>${esc(s.section||'')}</td><td>${esc(s.strand)}</td></tr>`).join('')}</tbody></table>
        </div>
      </div>`;
    }
    function exportLIS(kind){
      const st=(DB.get('students')||[]).filter(inMyBranch);
      if(kind==='lis')downloadCSV('LIS_Learners.csv',[['LRN','Last name','First name','Sex','Birth date','Grade','Section','Strand','School year']].concat(st.map(s=>{const d=s.enrollmentDetails||{};return[s.lrn,s.lname,s.fname,d.gender||'',d.dob||'',s.grade,s.section||'',s.strand,s.sy||SY_KEY]})));
      else{const sex=s=>((s.enrollmentDetails||{}).gender||'').toLowerCase();downloadCSV('EBEIS_Enrolment_Summary.csv',[['Grade','Male','Female','Not recorded','Total']].concat([7,8,9,10,11,12].map(g=>{const x=st.filter(s=>Number(s.grade)===g);return[g,x.filter(s=>sex(s)==='male').length,x.filter(s=>sex(s)==='female').length,x.filter(s=>!['male','female'].includes(sex(s))).length,x.length]})))}
      auditLog('Report downloaded','students',0,(kind==='lis'?'LIS learner list':'EBEIS summary')+' exported');
    }
    
    function renderSFReports(){
      const forms=[
        ['SF1','School Register (Masterlist)','sf1','Every enrolled learner with LRN, sex, birth date, grade and section.'],
        ['SF2','Daily Attendance Report',null,'Needs daily attendance, which this system does not record yet.'],
        ['SF3','Books Issued & Returned',null,'Needs a textbook inventory, which this system does not record yet.'],
        ['SF4','Monthly Learner Movement','sf4','Enrolment counts per grade and section this school year.'],
        ['SF5','Report on Promotion & Proficiency',null,'Needs final grades, which this system does not record yet.'],
        ['SF6','Class Program','sf6','Every saved class program: time, subject, teacher, minutes per day and week.'],
        ['SF7','School Personnel Assignment','sf7','Each teacher\'s subjects, advisory class and weekly teaching minutes.'],
        ['SF8','Health & Nutrition Report',null,'Needs height and weight records, which this system does not record yet.'],
        ['SF9','Report Card',null,'Needs quarterly grades, which this system does not record yet.'],
        ['SF10','Permanent Record',null,'Needs grades history, which this system does not record yet.']];
      document.getElementById('main-content').innerHTML=`
      <div class="card fade-up">
        <div class="card-header"><div><div class="card-title">DepEd School Forms</div><div class="card-sub">Forms built from the records kept here download as CSV for Excel or Google Sheets</div></div></div>
        <div class="card-body"><div class="grid-eq">
          ${forms.map(([code,name,fn,desc])=>`<div class="voucher-row" style="align-items:center;gap:.75rem">
            <div class="stu-av" style="background:var(--navy);color:var(--gold-light);font-size:10px;width:38px;height:38px;flex-shrink:0">${code}</div>
            <div style="flex:1"><div class="vou-label">${code} - ${name}</div><div class="td-muted">${desc}</div></div>
            ${fn?`<button class="btn-outline btn-sm" onclick="exportSF('${fn}')">${ic('download')} Download</button>`:'<span class="badge bg-warn">Needs data</span>'}
          </div>`).join('')}
        </div></div>
      </div>`;
    }
    function exportSF(kind){
      const studs=(DB.get('students')||[]).filter(inMyBranch);const secs=mySections();
      const tag=(currentUser().branch||'').replace(/\s+/g,'');
      if(kind==='sf1')downloadCSV(`SF1_School_Register_${tag}.csv`,[['LRN','Learner name','Sex','Birth date','Grade','Section','Strand','Branch','School year']].concat(studs.map(s=>{const d=s.enrollmentDetails||{};return[s.lrn,`${s.lname}, ${s.fname}`,d.gender||'',d.dob||'',s.grade,s.section||'',s.strand,s.branch,s.sy||SY_KEY]})));
      if(kind==='sf4')downloadCSV(`SF4_Learner_Movement_${tag}.csv`,[['Grade','Section','Enrolled learners']].concat(secs.map(s=>[s.grade,s.name,studs.filter(x=>x.sectionId===s.id).length])));
      if(kind==='sf6'){const rows=[['Section','Time','Minutes per day','Monday','Tuesday','Wednesday','Thursday','Friday','Minutes per week']];
        secs.forEach(sec=>{const tt=getTimetables().find(t=>t.sectionId===sec.id);if(!tt)return;
          tt.rows.forEach(r=>{if(r.k==='brk')rows.push([secLabel(sec),fmtRange(r.s,r.e),'','Break time','','','','','']);
            else if(r.k==='flag')rows.push([secLabel(sec),fmtRange(r.s,r.e),JHS_CREDIT.flagDay,'Flag Ceremony','RHGP','RHGP','RHGP','RHGP',JHS_CREDIT.flagWeek]);
            else rows.push([secLabel(sec),fmtRange(r.s,r.e),r.m,...r.c.map(c=>c&&c.sub?`${subjLabel(c.sub,sec)} (${tName(c.t==='@adviser'?sec.adviser:c.t)})`:''),r.m*r.c.filter(c=>c&&c.sub).length])});
          const z=ttTotals(tt);rows.push([secLabel(sec),'Total',z.day,'','','','','',z.week],[]);});
        downloadCSV(`SF6_Class_Program_${tag}.csv`,rows)}
      if(kind==='sf7'){const ents=allEntries();downloadCSV(`SF7_Personnel_Assignment_${tag}.csv`,[['Teacher','Specialization','JHS subjects','SHS subjects','Advisory class','Sections handled','Credited minutes per week']].concat(myTeachers().map(t=>{const ld=teacherLoad(t.id,ents);return[t.name,t.spec||'',(t.subjects||[]).join('; '),(t.shs||[]).join('; '),getSections().filter(s=>s.adviser===t.id).map(secLabel).join('; '),ld.sections.map(i=>secLabel(sectionById(i))).join('; '),ld.week]})))}
      auditLog('Report downloaded','reports',0,kind.toUpperCase()+' exported');
    }
    
    function renderMultiBranch(){
      const branches=['Patnubay','Noveleta'];
      const students=DB.get('students')||[];
      const payments=DB.get('payments')||[];
      document.getElementById('main-content').innerHTML=`
      <div class="stats-grid fade-up">
        <div class="stat-card sc-gold"><div class="stat-icon si-gold">${ic('map')}</div><div class="stat-label">Total Branches</div><div class="stat-val">2</div></div>
        <div class="stat-card sc-green"><div class="stat-icon si-green">${ic('users')}</div><div class="stat-label">Total Students</div><div class="stat-val">${students.length}</div></div>
        <div class="stat-card sc-navy"><div class="stat-icon si-navy">${ic('dollar')}</div><div class="stat-label">Total Collections</div><div class="stat-val">${peso(payments.filter(countedPay).reduce((s,p)=>s+p.amount,0))}</div></div>
        <div class="stat-card sc-red"><div class="stat-icon si-red">${ic('file-text')}</div><div class="stat-label">Total Receivables</div><div class="stat-val">${peso(students.reduce((s,st)=>s+st.balance,0))}</div></div>
      </div>
      <div class="card fade-up d2">
        <div class="card-header"><div class="card-title">Branch Performance</div><span class="badge bg-gold">S.Y. ${SY}</span></div>
        <div class="card-body">
          <table class="data-table">
            <thead><tr><th>Branch</th><th>Students</th><th>Collected</th><th>Receivables</th><th>Grantees</th><th>Collection Rate</th></tr></thead>
            <tbody>${branches.map(b=>{
              const bs=students.filter(s=>s.branch===b);const bp=payments.filter(p=>p.branch===b);
              const coll=bp.filter(countedPay).reduce((s,p)=>s+p.amount,0);const recv=bs.reduce((s,st)=>s+st.balance,0);
              const rate=coll+recv>0?Math.round(coll/(coll+recv)*100):0;
              return `<tr>
                <td class="td-bold">${b.split('-')[0].trim()}</td><td>${bs.length}</td>
                <td style="color:var(--green);font-weight:500">${peso(coll)}</td>
                <td style="color:var(--red);font-weight:500">${peso(recv)}</td>
                <td>${bs.filter(s=>s.voucher).length}</td>
                <td><div>${rate}%</div><div class="prog-bar" style="width:100px"><div class="prog-fill pf-gold" style="width:${rate}%"></div></div></td>
              </tr>`;
            }).join('')}
            </tbody>
          </table>
        </div>
      </div>`;
    }
    
    function renderProfile(){
      const user=currentUser();
      document.getElementById('main-content').innerHTML=`
      <div class="profile-header fade-up">
        <div class="profile-av-lg">${user.initials||user.fname[0]+user.lname[0]}</div>
        <div><div class="profile-name">${user.fname} ${user.lname}</div><div class="profile-role">${ROLE_LABELS[user.role]||user.role} · ${user.branch}</div></div>
      </div>
      <div class="grid-eq fade-up d2">
        <div class="card">
          <div class="card-header"><div class="card-title">Account Details</div></div>
          <div class="card-body">
            <div class="sum-row"><span class="sum-label">Full name</span><span class="sum-val">${user.fname} ${user.lname}</span></div>
            <div class="sum-row"><span class="sum-label">Portal login</span><span class="sum-val mono">${esc(user.username||user.email)}</span></div>
            <div class="sum-row"><span class="sum-label">Personal email</span><span class="sum-val">${esc(user.personalEmail||'—')}</span></div>
            <div class="sum-row"><span class="sum-label">Role</span><span class="sum-val">${ROLE_LABELS[user.role]||user.role}</span></div>
            <div class="sum-row"><span class="sum-label">Branch</span><span class="sum-val">${user.branch}</span></div>
            <div class="sum-row"><span class="sum-label">Status</span><span><span class="badge bg-green">Active</span></span></div>
          </div>
        </div>
        <div class="card">
          <div class="card-header"><div class="card-title">Change Password</div></div>
          <div class="card-body">
            <div class="form-group"><label class="form-label" for="cur-pwd">Current password</label><input type="password" class="form-input" id="cur-pwd" placeholder="••••••••" autocomplete="current-password"/></div>
            <div class="form-group"><label class="form-label" for="new-pwd">New password</label><input type="password" class="form-input" id="new-pwd" placeholder="••••••••" maxlength="15" autocomplete="new-password"/></div>
            <div class="form-group"><label class="form-label" for="new-pwd2">Confirm new password</label><input type="password" class="form-input" id="new-pwd2" placeholder="••••••••" maxlength="15" autocomplete="new-password"/></div>
            <p class="td-muted" style="margin:-.25rem 0 .75rem">8–15 characters, with an uppercase letter, a lowercase letter and a number.</p>
            <button class="btn-primary" onclick="changePassword()">Update Password</button>
          </div>
        </div>
      </div>`;
    }
    
    /* ── PAYMENT ── */
    /* openPayment / openPaymentModal: see payment-form.js */
    /* ── STUDENT DETAIL / FORM ── */
    /* ── TIMETABLE ── */
    /* ═══════════════ SCHOOL STRUCTURE: teachers, sections, class programs ═══════════════
       Seeded from the Region IV-A harmonized schedule (Excel). Times are minutes after midnight,
       so clash checks compare real clock time across JHS and SHS. */
    const SCHOOL_SEED={"teachers":[{"id":"kristine","name":"Ms. Kristine","spec":"TLE teacher","subjects":["TLE","MAPEH"],"shs":[],"note":"","branch":"Patnubay","dept":["JHS"]},{"id":"luyon","name":"Sir Luyon","spec":"Science teacher","subjects":["Science"],"shs":[],"note":"","branch":"Patnubay","dept":["JHS"]},{"id":"rodante","name":"Sir Rodante","spec":"English teacher","subjects":["English"],"shs":[],"note":"","branch":"Patnubay","dept":["JHS"]},{"id":"leian","name":"Ms. Leian Casais","spec":"Values Education teacher","subjects":["Values Education"],"shs":[],"note":"","branch":"Patnubay","dept":["JHS"]},{"id":"chua","name":"Sir Chua","spec":"Math teacher","subjects":["Math"],"shs":[],"note":"","branch":"Patnubay","dept":["JHS"]},{"id":"zandra","name":"Ms. Zandra Lee","spec":"Araling Panlipunan teacher","subjects":["Araling Panlipunan"],"shs":[],"note":"","branch":"Patnubay","dept":["JHS"]},{"id":"abegail","name":"Ms. Abegail","spec":"Filipino teacher","subjects":["Filipino"],"shs":[],"note":"","branch":"Patnubay","dept":["JHS"]},{"id":"arbie","name":"Sir Arbie","spec":"MAPEH teacher","subjects":["MAPEH"],"shs":[],"note":"","branch":"Patnubay","dept":["JHS"]},{"id":"leo","name":"Sir Leo","spec":"Filipino / Araling Panlipunan teacher","subjects":["Filipino"],"shs":["Practical Research 2","Intro to Philosophy"],"note":"","branch":"Patnubay","dept":["JHS","SHS"]},{"id":"april","name":"Ms. April","spec":"English teacher","subjects":["English"],"shs":["CAPAR","Creative Writing","DIASS","IWRB"],"note":"","branch":"Patnubay","dept":["JHS","SHS"]},{"id":"jeffrey","name":"Sir Jeffrey","spec":"Math teacher","subjects":["Math","Araling Panlipunan","TLE","MAPEH"],"shs":[],"note":"","branch":"Patnubay","dept":["JHS"]},{"id":"kervin","name":"Sir Kervin","spec":"TLE teacher","subjects":["TLE"],"shs":[],"note":"","branch":"Patnubay","dept":["JHS"]},{"id":"margie","name":"Ms. Margie","spec":"Values Education teacher","subjects":["Values Education"],"shs":[],"note":"","branch":"Patnubay","dept":["JHS"]},{"id":"joshua","name":"Sir Joshua Adra","spec":"Science teacher","subjects":["Science"],"shs":["Earth and Life Science","General Physics"],"note":"","branch":"Patnubay","dept":["JHS","SHS"]},{"id":"gil","name":"Sir Gil","spec":"Math teacher","subjects":["Math","Values Education"],"shs":["General Mathematics","Pre-Calculus","Business Math","Business Finance","FABM 2"],"note":"","branch":"Patnubay","dept":["JHS","SHS"]},{"id":"joenel","name":"Sir Joenel","spec":"Values Education teacher","subjects":["Values Education"],"shs":["UCSP","Organization and Management","Bartending"],"note":"JHS Department Head","branch":"Patnubay","dept":["JHS","SHS"]},{"id":"ruel","name":"Sir Ruel","spec":"Math teacher","subjects":["Math"],"shs":[],"note":"","branch":"Patnubay","dept":["JHS"]},{"id":"aldrin","name":"Sir Aldrin","spec":"Science teacher","subjects":["Science"],"shs":["General Chemistry","General Biology","Practical Research 2"],"note":"","branch":"Patnubay","dept":["JHS","SHS"]},{"id":"averille","name":"Ms. Averille","spec":"Filipino teacher","subjects":[],"shs":["Komunikasyon at Pananaliksik","Piling Larang"],"note":"","branch":"Patnubay","dept":["SHS"]},{"id":"olivia","name":"Ms. Olivia","spec":"English teacher","subjects":[],"shs":["Oral Communication","MIL","CSS 1 - ICT"],"note":"","branch":"Patnubay","dept":["SHS"]},{"id":"angelica","name":"Ms. Angelica","spec":"Araling Panlipunan teacher","subjects":[],"shs":["PPG","Empowerment Technologies","Intro to Philosophy","CSS 4-6"],"note":"Sports coordinator","branch":"Patnubay","dept":["SHS"]}],"sections":[{"id":1,"level":"JHS","grade":7,"name":"Einstein","batch":"morning","branch":"Patnubay","adviser":null,"teachers":{"Araling Panlipunan":"zandra","Math":"chua","Filipino":"abegail","TLE":"kristine","MAPEH":"arbie","Science":"luyon","English":"rodante","Values Education":"leian"}},{"id":2,"level":"JHS","grade":7,"name":"Aristotle","batch":"morning","branch":"Patnubay","adviser":null,"teachers":{"Math":"chua","Filipino":"abegail","TLE":"kristine","MAPEH":"arbie","Science":"luyon","English":"rodante","Values Education":"leian","Araling Panlipunan":"zandra"}},{"id":3,"level":"JHS","grade":7,"name":"Socrates","batch":"morning","branch":"Patnubay","adviser":null,"teachers":{"Filipino":"abegail","TLE":"kristine","MAPEH":"arbie","Science":"luyon","English":"rodante","Values Education":"leian","Araling Panlipunan":"zandra","Math":"chua"}},{"id":4,"level":"JHS","grade":7,"name":"Thales","batch":"morning","branch":"Patnubay","adviser":null,"teachers":{"TLE":"kristine","MAPEH":"arbie","Science":"luyon","English":"rodante","Values Education":"leian","Araling Panlipunan":"zandra","Math":"chua","Filipino":"abegail"}},{"id":5,"level":"JHS","grade":7,"name":"Galilei","batch":"morning","branch":"Patnubay","adviser":null,"teachers":{"MAPEH":"arbie","Science":"luyon","English":"rodante","Values Education":"leian","Araling Panlipunan":"zandra","Math":"chua","Filipino":"abegail","TLE":"kristine"}},{"id":6,"level":"JHS","grade":8,"name":"Rizal","batch":"morning","branch":"Patnubay","adviser":null,"teachers":{"Science":"luyon","English":"april","Values Education":"leian","Araling Panlipunan":"zandra","Math":"jeffrey","Filipino":"leo","TLE":"kristine","MAPEH":"arbie"}},{"id":7,"level":"JHS","grade":8,"name":"Bonifacio","batch":"morning","branch":"Patnubay","adviser":null,"teachers":{"English":"april","Values Education":"leian","Araling Panlipunan":"zandra","Math":"jeffrey","Filipino":"leo","TLE":"kristine","MAPEH":"arbie","Science":"luyon"}},{"id":8,"level":"JHS","grade":8,"name":"Aguinaldo","batch":"morning","branch":"Patnubay","adviser":null,"teachers":{"Values Education":"leian","Araling Panlipunan":"zandra","Math":"jeffrey","Filipino":"leo","TLE":"kristine","MAPEH":"arbie","Science":"luyon","English":"april"}},{"id":9,"level":"JHS","grade":10,"name":"Da Vinci","batch":"afternoon","branch":"Patnubay","adviser":null,"teachers":{"Math":"chua","Science":"luyon","Filipino":"abegail","MAPEH":"arbie","Araling Panlipunan":"zandra","English":"rodante","Values Education":"leian","TLE":"kervin"}},{"id":10,"level":"JHS","grade":10,"name":"Michelangelo","batch":"afternoon","branch":"Patnubay","adviser":null,"teachers":{"Science":"luyon","Filipino":"abegail","MAPEH":"arbie","Araling Panlipunan":"zandra","English":"rodante","Values Education":"gil","TLE":"kervin","Math":"chua"}},{"id":11,"level":"JHS","grade":9,"name":"Flaubert","batch":"afternoon","branch":"Patnubay","adviser":null,"teachers":{"Filipino":"abegail","MAPEH":"kristine","Araling Panlipunan":"jeffrey","English":"rodante","Values Education":"leian","TLE":"jeffrey","Math":"chua","Science":"aldrin"}},{"id":12,"level":"JHS","grade":9,"name":"Shakespeare","batch":"afternoon","branch":"Patnubay","adviser":null,"teachers":{"MAPEH":"kristine","Araling Panlipunan":"jeffrey","English":"rodante","Values Education":"margie","TLE":"jeffrey","Math":"ruel","Science":"aldrin","Filipino":"abegail"}},{"id":13,"level":"JHS","grade":9,"name":"Orwell","batch":"afternoon","branch":"Patnubay","adviser":null,"teachers":{"Araling Panlipunan":"jeffrey","English":"rodante","Values Education":"joenel","TLE":"jeffrey","Math":"ruel","Science":"aldrin","Filipino":"abegail","MAPEH":"jeffrey"}},{"id":14,"level":"SHS","grade":11,"name":"Albania","batch":"morning","branch":"Patnubay","adviser":null,"strand":"HUMSS"},{"id":15,"level":"SHS","grade":11,"name":"Vatican","batch":"morning","branch":"Patnubay","adviser":null,"strand":"STEM"},{"id":16,"level":"SHS","grade":11,"name":"Skopje","batch":"morning","branch":"Patnubay","adviser":null,"strand":"ABM"},{"id":17,"level":"SHS","grade":11,"name":"Kosovo","batch":"morning","branch":"Patnubay","adviser":null,"strand":"TVL - Home Economics"},{"id":18,"level":"SHS","grade":11,"name":"Darjeeling","batch":"morning","branch":"Patnubay","adviser":null,"strand":"TVL - ICT / Arts and Design"},{"id":19,"level":"SHS","grade":12,"name":"Austria","batch":"afternoon","branch":"Patnubay","adviser":null,"strand":"HUMSS"},{"id":20,"level":"SHS","grade":12,"name":"Macedonia","batch":"afternoon","branch":"Patnubay","adviser":null,"strand":"STEM"},{"id":21,"level":"SHS","grade":12,"name":"Tanzania","batch":"afternoon","branch":"Patnubay","adviser":null,"strand":"ABM"},{"id":22,"level":"SHS","grade":12,"name":"Calcutta","batch":"afternoon","branch":"Patnubay","adviser":null,"strand":"TVL - ICT / Arts and Design"}],"timetables":[{"id":1,"sectionId":1,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"flag","s":360,"e":375,"m":15},{"k":"sub","s":375,"e":415,"m":45,"c":[{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"}]},{"k":"sub","s":415,"e":455,"m":45,"c":[{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"}]},{"k":"sub","s":455,"e":495,"m":45,"c":[{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"}]},{"k":"sub","s":495,"e":535,"m":45,"c":[{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"}]},{"k":"brk","s":535,"e":550,"m":0},{"k":"sub","s":550,"e":590,"m":45,"c":[{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"}]},{"k":"sub","s":590,"e":630,"m":45,"c":[{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"}]},{"k":"sub","s":630,"e":670,"m":45,"c":[{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"}]},{"k":"sub","s":670,"e":710,"m":45,"c":[{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"}]}]},{"id":2,"sectionId":2,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"flag","s":360,"e":375,"m":15},{"k":"sub","s":375,"e":415,"m":45,"c":[{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"}]},{"k":"sub","s":415,"e":455,"m":45,"c":[{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"}]},{"k":"sub","s":455,"e":495,"m":45,"c":[{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"}]},{"k":"sub","s":495,"e":535,"m":45,"c":[{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"}]},{"k":"brk","s":535,"e":550,"m":0},{"k":"sub","s":550,"e":590,"m":45,"c":[{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"}]},{"k":"sub","s":590,"e":630,"m":45,"c":[{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"}]},{"k":"sub","s":630,"e":670,"m":45,"c":[{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"}]},{"k":"sub","s":670,"e":710,"m":45,"c":[{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"}]}]},{"id":3,"sectionId":3,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"flag","s":360,"e":375,"m":15},{"k":"sub","s":375,"e":415,"m":45,"c":[{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"}]},{"k":"sub","s":415,"e":455,"m":45,"c":[{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"}]},{"k":"sub","s":455,"e":495,"m":45,"c":[{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"}]},{"k":"sub","s":495,"e":535,"m":45,"c":[{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"}]},{"k":"brk","s":535,"e":550,"m":0},{"k":"sub","s":550,"e":590,"m":45,"c":[{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"}]},{"k":"sub","s":590,"e":630,"m":45,"c":[{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"}]},{"k":"sub","s":630,"e":670,"m":45,"c":[{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"}]},{"k":"sub","s":670,"e":710,"m":45,"c":[{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"}]}]},{"id":4,"sectionId":4,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"flag","s":360,"e":375,"m":15},{"k":"sub","s":375,"e":415,"m":45,"c":[{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"}]},{"k":"sub","s":415,"e":455,"m":45,"c":[{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"}]},{"k":"sub","s":455,"e":495,"m":45,"c":[{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"}]},{"k":"sub","s":495,"e":535,"m":45,"c":[{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"}]},{"k":"brk","s":535,"e":550,"m":0},{"k":"sub","s":550,"e":590,"m":45,"c":[{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"}]},{"k":"sub","s":590,"e":630,"m":45,"c":[{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"}]},{"k":"sub","s":630,"e":670,"m":45,"c":[{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"}]},{"k":"sub","s":670,"e":710,"m":45,"c":[{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"}]}]},{"id":5,"sectionId":5,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"flag","s":360,"e":375,"m":15},{"k":"sub","s":375,"e":415,"m":45,"c":[{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"}]},{"k":"sub","s":415,"e":455,"m":45,"c":[{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"}]},{"k":"sub","s":455,"e":495,"m":45,"c":[{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"}]},{"k":"sub","s":495,"e":535,"m":45,"c":[{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"}]},{"k":"brk","s":535,"e":550,"m":0},{"k":"sub","s":550,"e":590,"m":45,"c":[{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"}]},{"k":"sub","s":590,"e":630,"m":45,"c":[{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"}]},{"k":"sub","s":630,"e":670,"m":45,"c":[{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"}]},{"k":"sub","s":670,"e":710,"m":45,"c":[{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"}]}]},{"id":6,"sectionId":6,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"flag","s":360,"e":375,"m":15},{"k":"sub","s":375,"e":415,"m":45,"c":[{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"}]},{"k":"sub","s":415,"e":455,"m":45,"c":[{"sub":"English","t":"april"},{"sub":"English","t":"april"},{"sub":"English","t":"april"},{"sub":"English","t":"april"},{"sub":"English","t":"april"}]},{"k":"sub","s":455,"e":495,"m":45,"c":[{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"}]},{"k":"sub","s":495,"e":535,"m":45,"c":[{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"}]},{"k":"brk","s":535,"e":550,"m":0},{"k":"sub","s":550,"e":590,"m":45,"c":[{"sub":"Math","t":"jeffrey"},{"sub":"Math","t":"jeffrey"},{"sub":"Math","t":"jeffrey"},{"sub":"Math","t":"jeffrey"},{"sub":"Math","t":"jeffrey"}]},{"k":"sub","s":590,"e":630,"m":45,"c":[{"sub":"Filipino","t":"leo"},{"sub":"Filipino","t":"leo"},{"sub":"Filipino","t":"leo"},{"sub":"Filipino","t":"leo"},{"sub":"Filipino","t":"leo"}]},{"k":"sub","s":630,"e":670,"m":45,"c":[{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"}]},{"k":"sub","s":670,"e":710,"m":45,"c":[{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"}]}]},{"id":7,"sectionId":7,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"flag","s":360,"e":375,"m":15},{"k":"sub","s":375,"e":415,"m":45,"c":[{"sub":"English","t":"april"},{"sub":"English","t":"april"},{"sub":"English","t":"april"},{"sub":"English","t":"april"},{"sub":"English","t":"april"}]},{"k":"sub","s":415,"e":455,"m":45,"c":[{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"}]},{"k":"sub","s":455,"e":495,"m":45,"c":[{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"}]},{"k":"sub","s":495,"e":535,"m":45,"c":[{"sub":"Math","t":"jeffrey"},{"sub":"Math","t":"jeffrey"},{"sub":"Math","t":"jeffrey"},{"sub":"Math","t":"jeffrey"},{"sub":"Math","t":"jeffrey"}]},{"k":"brk","s":535,"e":550,"m":0},{"k":"sub","s":550,"e":590,"m":45,"c":[{"sub":"Filipino","t":"leo"},{"sub":"Filipino","t":"leo"},{"sub":"Filipino","t":"leo"},{"sub":"Filipino","t":"leo"},{"sub":"Filipino","t":"leo"}]},{"k":"sub","s":590,"e":630,"m":45,"c":[{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"}]},{"k":"sub","s":630,"e":670,"m":45,"c":[{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"}]},{"k":"sub","s":670,"e":710,"m":45,"c":[{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"}]}]},{"id":8,"sectionId":8,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"flag","s":360,"e":375,"m":15},{"k":"sub","s":375,"e":415,"m":45,"c":[{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"}]},{"k":"sub","s":415,"e":455,"m":45,"c":[{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"}]},{"k":"sub","s":455,"e":495,"m":45,"c":[{"sub":"Math","t":"jeffrey"},{"sub":"Math","t":"jeffrey"},{"sub":"Math","t":"jeffrey"},{"sub":"Math","t":"jeffrey"},{"sub":"Math","t":"jeffrey"}]},{"k":"sub","s":495,"e":535,"m":45,"c":[{"sub":"Filipino","t":"leo"},{"sub":"Filipino","t":"leo"},{"sub":"Filipino","t":"leo"},{"sub":"Filipino","t":"leo"},{"sub":"Filipino","t":"leo"}]},{"k":"brk","s":535,"e":550,"m":0},{"k":"sub","s":550,"e":590,"m":45,"c":[{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"},{"sub":"TLE","t":"kristine"}]},{"k":"sub","s":590,"e":630,"m":45,"c":[{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"}]},{"k":"sub","s":630,"e":670,"m":45,"c":[{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"}]},{"k":"sub","s":670,"e":710,"m":45,"c":[{"sub":"English","t":"april"},{"sub":"English","t":"april"},{"sub":"English","t":"april"},{"sub":"English","t":"april"},{"sub":"English","t":"april"}]}]},{"id":9,"sectionId":9,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"flag","s":735,"e":750,"m":15},{"k":"sub","s":750,"e":790,"m":45,"c":[{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"}]},{"k":"sub","s":790,"e":830,"m":45,"c":[{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"}]},{"k":"sub","s":830,"e":870,"m":45,"c":[{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"}]},{"k":"sub","s":870,"e":910,"m":45,"c":[{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"}]},{"k":"brk","s":910,"e":925,"m":0},{"k":"sub","s":925,"e":965,"m":45,"c":[{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"}]},{"k":"sub","s":965,"e":1005,"m":45,"c":[{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"}]},{"k":"sub","s":1005,"e":1045,"m":45,"c":[{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"}]},{"k":"sub","s":1045,"e":1085,"m":45,"c":[{"sub":"TLE","t":"kervin"},{"sub":"TLE","t":"kervin"},{"sub":"TLE","t":"kervin"},{"sub":"TLE","t":"kervin"},{"sub":"TLE","t":"kervin"}]}]},{"id":10,"sectionId":10,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"flag","s":735,"e":750,"m":15},{"k":"sub","s":750,"e":790,"m":45,"c":[{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"},{"sub":"Science","t":"luyon"}]},{"k":"sub","s":790,"e":830,"m":45,"c":[{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"}]},{"k":"sub","s":830,"e":870,"m":45,"c":[{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"},{"sub":"MAPEH","t":"arbie"}]},{"k":"sub","s":870,"e":910,"m":45,"c":[{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"},{"sub":"Araling Panlipunan","t":"zandra"}]},{"k":"brk","s":910,"e":925,"m":0},{"k":"sub","s":925,"e":965,"m":45,"c":[{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"}]},{"k":"sub","s":965,"e":1005,"m":45,"c":[{"sub":"Values Education","t":"gil"},{"sub":"Values Education","t":"gil"},{"sub":"Values Education","t":"gil"},{"sub":"Values Education","t":"gil"},{"sub":"Values Education","t":"gil"}]},{"k":"sub","s":1005,"e":1045,"m":45,"c":[{"sub":"TLE","t":"kervin"},{"sub":"TLE","t":"kervin"},{"sub":"TLE","t":"kervin"},{"sub":"TLE","t":"kervin"},{"sub":"TLE","t":"kervin"}]},{"k":"sub","s":1045,"e":1085,"m":45,"c":[{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"}]}]},{"id":11,"sectionId":11,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"flag","s":735,"e":750,"m":15},{"k":"sub","s":750,"e":790,"m":45,"c":[{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"}]},{"k":"sub","s":790,"e":830,"m":45,"c":[{"sub":"MAPEH","t":"kristine"},{"sub":"MAPEH","t":"kristine"},{"sub":"MAPEH","t":"kristine"},{"sub":"MAPEH","t":"kristine"},{"sub":"MAPEH","t":"kristine"}]},{"k":"sub","s":830,"e":870,"m":45,"c":[{"sub":"Araling Panlipunan","t":"jeffrey"},{"sub":"Araling Panlipunan","t":"jeffrey"},{"sub":"Araling Panlipunan","t":"jeffrey"},{"sub":"Araling Panlipunan","t":"jeffrey"},{"sub":"Araling Panlipunan","t":"jeffrey"}]},{"k":"sub","s":870,"e":910,"m":45,"c":[{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"}]},{"k":"brk","s":910,"e":925,"m":0},{"k":"sub","s":925,"e":965,"m":45,"c":[{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"},{"sub":"Values Education","t":"leian"}]},{"k":"sub","s":965,"e":1005,"m":45,"c":[{"sub":"TLE","t":"jeffrey"},{"sub":"TLE","t":"jeffrey"},{"sub":"TLE","t":"jeffrey"},{"sub":"TLE","t":"jeffrey"},{"sub":"TLE","t":"jeffrey"}]},{"k":"sub","s":1005,"e":1045,"m":45,"c":[{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"},{"sub":"Math","t":"chua"}]},{"k":"sub","s":1045,"e":1085,"m":45,"c":[{"sub":"Science","t":"aldrin"},{"sub":"Science","t":"aldrin"},{"sub":"Science","t":"aldrin"},{"sub":"Science","t":"aldrin"},{"sub":"Science","t":"aldrin"}]}]},{"id":12,"sectionId":12,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"flag","s":735,"e":750,"m":15},{"k":"sub","s":750,"e":790,"m":45,"c":[{"sub":"MAPEH","t":"kristine"},{"sub":"MAPEH","t":"kristine"},{"sub":"MAPEH","t":"kristine"},{"sub":"MAPEH","t":"kristine"},{"sub":"MAPEH","t":"kristine"}]},{"k":"sub","s":790,"e":830,"m":45,"c":[{"sub":"Araling Panlipunan","t":"jeffrey"},{"sub":"Araling Panlipunan","t":"jeffrey"},{"sub":"Araling Panlipunan","t":"jeffrey"},{"sub":"Araling Panlipunan","t":"jeffrey"},{"sub":"Araling Panlipunan","t":"jeffrey"}]},{"k":"sub","s":830,"e":870,"m":45,"c":[{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"}]},{"k":"sub","s":870,"e":910,"m":45,"c":[{"sub":"Values Education","t":"margie"},{"sub":"Values Education","t":"margie"},{"sub":"Values Education","t":"margie"},{"sub":"Values Education","t":"margie"},{"sub":"Values Education","t":"margie"}]},{"k":"brk","s":910,"e":925,"m":0},{"k":"sub","s":925,"e":965,"m":45,"c":[{"sub":"TLE","t":"jeffrey"},{"sub":"TLE","t":"jeffrey"},{"sub":"TLE","t":"jeffrey"},{"sub":"TLE","t":"jeffrey"},{"sub":"TLE","t":"jeffrey"}]},{"k":"sub","s":965,"e":1005,"m":45,"c":[{"sub":"Math","t":"ruel"},{"sub":"Math","t":"ruel"},{"sub":"Math","t":"ruel"},{"sub":"Math","t":"ruel"},{"sub":"Math","t":"ruel"}]},{"k":"sub","s":1005,"e":1045,"m":45,"c":[{"sub":"Science","t":"aldrin"},{"sub":"Science","t":"aldrin"},{"sub":"Science","t":"aldrin"},{"sub":"Science","t":"aldrin"},{"sub":"Science","t":"aldrin"}]},{"k":"sub","s":1045,"e":1085,"m":45,"c":[{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"}]}]},{"id":13,"sectionId":13,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"flag","s":735,"e":750,"m":15},{"k":"sub","s":750,"e":790,"m":45,"c":[{"sub":"Araling Panlipunan","t":"jeffrey"},{"sub":"Araling Panlipunan","t":"jeffrey"},{"sub":"Araling Panlipunan","t":"jeffrey"},{"sub":"Araling Panlipunan","t":"jeffrey"},{"sub":"Araling Panlipunan","t":"jeffrey"}]},{"k":"sub","s":790,"e":830,"m":45,"c":[{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"},{"sub":"English","t":"rodante"}]},{"k":"sub","s":830,"e":870,"m":45,"c":[{"sub":"Values Education","t":"joenel"},{"sub":"Values Education","t":"joenel"},{"sub":"Values Education","t":"joenel"},{"sub":"Values Education","t":"joenel"},{"sub":"Values Education","t":"joenel"}]},{"k":"sub","s":870,"e":910,"m":45,"c":[{"sub":"TLE","t":"jeffrey"},{"sub":"TLE","t":"jeffrey"},{"sub":"TLE","t":"jeffrey"},{"sub":"TLE","t":"jeffrey"},{"sub":"TLE","t":"jeffrey"}]},{"k":"brk","s":910,"e":925,"m":0},{"k":"sub","s":925,"e":965,"m":45,"c":[{"sub":"Math","t":"ruel"},{"sub":"Math","t":"ruel"},{"sub":"Math","t":"ruel"},{"sub":"Math","t":"ruel"},{"sub":"Math","t":"ruel"}]},{"k":"sub","s":965,"e":1005,"m":45,"c":[{"sub":"Science","t":"aldrin"},{"sub":"Science","t":"aldrin"},{"sub":"Science","t":"aldrin"},{"sub":"Science","t":"aldrin"},{"sub":"Science","t":"aldrin"}]},{"k":"sub","s":1005,"e":1045,"m":45,"c":[{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"},{"sub":"Filipino","t":"abegail"}]},{"k":"sub","s":1045,"e":1085,"m":45,"c":[{"sub":"MAPEH","t":"jeffrey"},{"sub":"MAPEH","t":"jeffrey"},{"sub":"MAPEH","t":"jeffrey"},{"sub":"MAPEH","t":"jeffrey"},{"sub":"MAPEH","t":"jeffrey"}]}]},{"id":14,"sectionId":14,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"sub","s":360,"e":415,"m":60,"c":[{"sub":"KOM. PAN.","t":"averille"},{"sub":"KOM. PAN.","t":"averille"},{"sub":"KOM. PAN.","t":"averille"},{"sub":"KOM. PAN.","t":"averille"},{"sub":"PPG- HUMSS","t":"angelica"}]},{"k":"sub","s":415,"e":470,"m":60,"c":[{"sub":"GEN. MATH","t":"gil"},{"sub":"GEN. MATH","t":"gil"},{"sub":"GEN. MATH","t":"gil"},{"sub":"GEN. MATH","t":"gil"},{"sub":"PPG- HUMSS","t":"angelica"}]},{"k":"sub","s":470,"e":525,"m":60,"c":[{"sub":"EM. TECH","t":"gil"},{"sub":"EM. TECH","t":"gil"},{"sub":"EM. TECH","t":"gil"},{"sub":"EM. TECH","t":"gil"},{"sub":"PPG- HUMSS","t":"angelica"}]},{"k":"brk","s":525,"e":540,"m":0},{"k":"sub","s":540,"e":595,"m":60,"c":[{"sub":"UCSP","t":"joenel"},{"sub":"UCSP","t":"joenel"},{"sub":"UCSP","t":"joenel"},{"sub":"UCSP","t":"joenel"},{"sub":"PPG- HUMSS","t":"angelica"}]},{"k":"sub","s":595,"e":650,"m":60,"c":[{"sub":"ELSCI","t":"joshua"},{"sub":"ELSCI","t":"joshua"},{"sub":"ELSCI","t":"joshua"},{"sub":"ELSCI","t":"joshua"},{"sub":"PE.","t":"@adviser"}]},{"k":"sub","s":650,"e":705,"m":60,"c":[{"sub":"ORAL COM.","t":"olivia"},{"sub":"ORAL COM.","t":"olivia"},{"sub":"ORAL COM.","t":"olivia"},{"sub":"ORAL COM.","t":"olivia"},null]}]},{"id":15,"sectionId":15,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"sub","s":360,"e":415,"m":60,"c":[{"sub":"GEN. MATH","t":"gil"},{"sub":"GEN. MATH","t":"gil"},{"sub":"GEN. MATH","t":"gil"},{"sub":"GEN. MATH","t":"gil"},{"sub":"PRE-CAL - STEM11/ GAS12","t":"gil"}]},{"k":"sub","s":415,"e":470,"m":60,"c":[{"sub":"EM. TECH","t":"angelica"},{"sub":"EM. TECH","t":"angelica"},{"sub":"EM. TECH","t":"angelica"},{"sub":"EM. TECH","t":"angelica"},{"sub":"PRE-CAL - STEM11/ GAS12","t":"gil"}]},{"k":"sub","s":470,"e":525,"m":60,"c":[{"sub":"UCSP","t":"joenel"},{"sub":"UCSP","t":"joenel"},{"sub":"UCSP","t":"joenel"},{"sub":"UCSP","t":"joenel"},{"sub":"PRE-CAL - STEM11/ GAS12","t":"gil"}]},{"k":"brk","s":525,"e":540,"m":0},{"k":"sub","s":540,"e":595,"m":60,"c":[{"sub":"ELSCI","t":"joshua"},{"sub":"ELSCI","t":"joshua"},{"sub":"ELSCI","t":"joshua"},{"sub":"ELSCI","t":"joshua"},{"sub":"PRE-CAL - STEM11/ GAS12 IN 3 PLUS 1 CURRICULUM","t":"gil"}]},{"k":"sub","s":595,"e":650,"m":60,"c":[{"sub":"ORAL COM.","t":"olivia"},{"sub":"ORAL COM.","t":"olivia"},{"sub":"ORAL COM.","t":"olivia"},{"sub":"ORAL COM.","t":"olivia"},{"sub":"PE.","t":"@adviser"}]},{"k":"sub","s":650,"e":705,"m":60,"c":[{"sub":"KOM. PAN.","t":"averille"},{"sub":"KOM. PAN.","t":"averille"},{"sub":"KOM. PAN.","t":"averille"},{"sub":"KOM. PAN.","t":"averille"},null]}]},{"id":16,"sectionId":16,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"sub","s":360,"e":415,"m":60,"c":[{"sub":"EM. TECH","t":"angelica"},{"sub":"EM. TECH","t":"angelica"},{"sub":"EM. TECH","t":"angelica"},{"sub":"EM. TECH","t":"angelica"},null]},{"k":"sub","s":415,"e":470,"m":60,"c":[{"sub":"UCSP","t":"joenel"},{"sub":"UCSP","t":"joenel"},{"sub":"UCSP","t":"joenel"},{"sub":"UCSP","t":"joenel"},{"sub":"PE 1","t":"@adviser"}]},{"k":"sub","s":470,"e":525,"m":60,"c":[{"sub":"ELSCI","t":"joshua"},{"sub":"ELSCI","t":"joshua"},{"sub":"ELSCI","t":"joshua"},{"sub":"ELSCI","t":"joshua"},{"sub":"ORG. MAN- ABM/GAS IN 3 PLUS 1 CURRICULUM","t":"joenel"}]},{"k":"brk","s":525,"e":540,"m":0},{"k":"sub","s":540,"e":595,"m":60,"c":[{"sub":"ORAL COM.","t":"olivia"},{"sub":"ORAL COM.","t":"olivia"},{"sub":"ORAL COM.","t":"olivia"},{"sub":"ORAL COM.","t":"olivia"},{"sub":"ORG. MAN- ABM/GAS","t":"joenel"}]},{"k":"sub","s":595,"e":650,"m":60,"c":[{"sub":"KOM. PAN.","t":"averille"},{"sub":"KOM. PAN.","t":"averille"},{"sub":"KOM. PAN.","t":"averille"},{"sub":"KOM. PAN.","t":"averille"},{"sub":"ORG. MAN- ABM/GAS","t":"joenel"}]},{"k":"sub","s":650,"e":705,"m":60,"c":[{"sub":"GEN. MATH","t":"gil"},{"sub":"GEN. MATH","t":"gil"},{"sub":"GEN. MATH","t":"gil"},{"sub":"GEN. MATH","t":"gil"},{"sub":"ORG. MAN- ABM/GAS","t":"joenel"}]}]},{"id":17,"sectionId":17,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"sub","s":360,"e":415,"m":60,"c":[{"sub":"ELSCI","t":null},{"sub":"ELSCI","t":null},{"sub":"ELSCI","t":null},{"sub":"ELSCI","t":null},{"sub":"BARTENDING 1","t":"joenel"}]},{"k":"sub","s":415,"e":470,"m":60,"c":[{"sub":"ORAL COM.","t":"olivia"},{"sub":"ORAL COM.","t":"olivia"},{"sub":"ORAL COM.","t":"olivia"},{"sub":"ORAL COM.","t":"olivia"},{"sub":"BARTENDING 1","t":"joenel"}]},{"k":"sub","s":470,"e":525,"m":60,"c":[{"sub":"KOM. PAN.","t":"averille"},{"sub":"KOM. PAN.","t":"averille"},{"sub":"KOM. PAN.","t":"averille"},{"sub":"KOM. PAN.","t":"averille"},{"sub":"BARTENDING 1","t":"joenel"}]},{"k":"brk","s":525,"e":540,"m":0},{"k":"sub","s":540,"e":595,"m":60,"c":[{"sub":"GEN. MATH","t":"gil"},{"sub":"GEN. MATH","t":"gil"},{"sub":"GEN. MATH","t":"gil"},{"sub":"GEN. MATH","t":"gil"},{"sub":"BARTENDING 1 in 3 plus 1 curriculum","t":"joenel"}]},{"k":"sub","s":595,"e":650,"m":60,"c":[{"sub":"EM. TECH","t":"angelica"},{"sub":"EM. TECH","t":"angelica"},{"sub":"EM. TECH","t":"angelica"},{"sub":"EM. TECH","t":"angelica"},{"sub":"PE.","t":"@adviser"}]},{"k":"sub","s":650,"e":705,"m":60,"c":[{"sub":"UCSP","t":"joenel"},{"sub":"UCSP","t":"joenel"},{"sub":"UCSP","t":"joenel"},{"sub":"UCSP","t":"joenel"},null]}]},{"id":18,"sectionId":18,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"sub","s":360,"e":415,"m":60,"c":[{"sub":"UCSP","t":"joenel"},{"sub":"UCSP","t":"joenel"},{"sub":"UCSP","t":"joenel"},{"sub":"UCSP","t":"joenel"},{"sub":"CSS 1- ICT","t":"olivia"}]},{"k":"sub","s":415,"e":470,"m":60,"c":[{"sub":"ELSCI","t":"joshua"},{"sub":"ELSCI","t":"joshua"},{"sub":"ELSCI","t":"joshua"},{"sub":"ELSCI","t":"joshua"},{"sub":"CSS 1- ICT","t":"olivia"}]},{"k":"sub","s":470,"e":525,"m":60,"c":[{"sub":"ORAL COM.","t":"olivia"},{"sub":"ORAL COM.","t":"olivia"},{"sub":"ORAL COM.","t":"olivia"},{"sub":"ORAL COM.","t":"olivia"},{"sub":"CSS 1- ICT","t":"olivia"}]},{"k":"brk","s":525,"e":540,"m":0},{"k":"sub","s":540,"e":595,"m":60,"c":[{"sub":"KOM. PAN.","t":"averille"},{"sub":"KOM. PAN.","t":"averille"},{"sub":"KOM. PAN.","t":"averille"},{"sub":"KOM. PAN.","t":"averille"},{"sub":"CSS 1- ICT","t":"olivia"}]},{"k":"sub","s":595,"e":650,"m":60,"c":[{"sub":"GEN. MATH","t":"gil"},{"sub":"GEN. MATH","t":"gil"},{"sub":"GEN. MATH","t":"gil"},{"sub":"GEN. MATH","t":"gil"},{"sub":"PE.","t":"@adviser"}]},{"k":"sub","s":650,"e":705,"m":60,"c":[{"sub":"EM. TECH","t":"angelica"},{"sub":"EM. TECH","t":"angelica"},{"sub":"EM. TECH","t":"angelica"},{"sub":"EM. TECH","t":"angelica"},null]}]},{"id":19,"sectionId":19,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"sub","s":750,"e":805,"m":60,"c":[{"sub":"MIL","t":"olivia"},{"sub":"MIL","t":"olivia"},{"sub":"MIL","t":"olivia"},{"sub":"MIL","t":"olivia"},{"sub":"CREATIVE WRITING","t":"april"}]},{"k":"sub","s":805,"e":860,"m":60,"c":[{"sub":"PILING LARANG","t":"averille"},{"sub":"PILING LARANG","t":"averille"},{"sub":"PILING LARANG","t":"averille"},{"sub":"PILING LARANG","t":"averille"},{"sub":"CREATIVE WRITING","t":"april"}]},{"k":"sub","s":860,"e":915,"m":60,"c":[{"sub":"PRACTICAL RESEARCH 2","t":"leo"},{"sub":"PRACTICAL RESEARCH 2","t":"leo"},{"sub":"PRACTICAL RESEARCH 2","t":"leo"},{"sub":"PRACTICAL RESEARCH 2","t":"leo"},{"sub":"CREATIVE WRITING","t":"april"}]},{"k":"brk","s":915,"e":930,"m":0},{"k":"sub","s":930,"e":985,"m":60,"c":[{"sub":"CAPAR","t":"april"},{"sub":"CAPAR","t":"april"},{"sub":"CAPAR","t":"april"},{"sub":"CAPAR","t":"april"},{"sub":"DIASS","t":"april"}]},{"k":"sub","s":985,"e":1040,"m":60,"c":[{"sub":"INTRO TO PHILO.","t":"leo"},{"sub":"INTRO TO PHILO.","t":"leo"},{"sub":"INTRO TO PHILO.","t":"leo"},{"sub":"INTRO TO PHILO.","t":"leo"},{"sub":"DIASS","t":"april"}]},{"k":"sub","s":1040,"e":1095,"m":60,"c":[{"sub":"IWRB","t":"april"},{"sub":"IWRB","t":"april"},{"sub":"IWRB","t":"april"},{"sub":"(IWRB IN 3 PLUS 1 CURRICULUM )/PE 3 FACE TO FACE","t":"@adviser"},{"sub":"DIASS","t":"april"}]}]},{"id":20,"sectionId":20,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"sub","s":750,"e":805,"m":60,"c":[{"sub":"PILING LARANG","t":"averille"},{"sub":"PILING LARANG","t":"averille"},{"sub":"PILING LARANG","t":"averille"},{"sub":"PILING LARANG","t":"averille"},{"sub":"GEN, PHYSICS 1","t":"joshua"}]},{"k":"sub","s":805,"e":860,"m":60,"c":[{"sub":"PRACTICAL RESEARCH 2","t":"leo"},{"sub":"PRACTICAL RESEARCH 2","t":"leo"},{"sub":"PRACTICAL RESEARCH 2","t":"leo"},{"sub":"PRACTICAL RESEARCH 2","t":"leo"},{"sub":"GEN, PHYSICS 2","t":"joshua"}]},{"k":"sub","s":860,"e":915,"m":60,"c":[{"sub":"CAPAR","t":"april"},{"sub":"CAPAR","t":"april"},{"sub":"CAPAR","t":"april"},{"sub":"CAPAR","t":"april"},{"sub":"GEN, PHYSICS 3","t":"joshua"}]},{"k":"brk","s":915,"e":930,"m":0},{"k":"sub","s":930,"e":985,"m":60,"c":[{"sub":"INTRO TO PHILO.","t":"leo"},{"sub":"INTRO TO PHILO.","t":"leo"},{"sub":"INTRO TO PHILO.","t":"leo"},{"sub":"INTRO TO PHILO.","t":"leo"},{"sub":"GEN, CHEM. 1","t":"aldrin"}]},{"k":"sub","s":985,"e":1040,"m":60,"c":[{"sub":"MIL","t":"olivia"},{"sub":"MIL","t":"olivia"},{"sub":"MIL","t":"olivia"},{"sub":"MIL","t":"olivia"},{"sub":"GEN, CHEM. 1","t":"aldrin"}]},{"k":"sub","s":1040,"e":1095,"m":60,"c":[{"sub":"GEN. BIOLOGY 2","t":"aldrin"},{"sub":"GEN. BIOLOGY 2","t":"aldrin"},{"sub":"GEN. BIOLOGY 2","t":"aldrin"},{"sub":"(GEN. BIOLOGY 2 3 PLUS 1 CURRICULUM ) /PE FACE TO FACE","t":"@adviser"},{"sub":"GEN, CHEM. 2","t":"aldrin"}]}]},{"id":21,"sectionId":21,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"sub","s":750,"e":805,"m":60,"c":[{"sub":"PRACTICAL RESEARCH 2","t":"leo"},{"sub":"PRACTICAL RESEARCH 2","t":"leo"},{"sub":"PRACTICAL RESEARCH 2","t":"leo"},{"sub":"PRACTICAL RESEARCH 2","t":"leo"},{"sub":"BUS. MATH","t":"gil"}]},{"k":"sub","s":805,"e":860,"m":60,"c":[{"sub":"CAPAR","t":"april"},{"sub":"CAPAR","t":"april"},{"sub":"CAPAR","t":"april"},{"sub":"CAPAR","t":"april"},{"sub":"BUS. MATH","t":"gil"}]},{"k":"sub","s":860,"e":915,"m":60,"c":[{"sub":"INTRO TO PHILO.","t":"angelica"},{"sub":"INTRO TO PHILO.","t":"angelica"},{"sub":"INTRO TO PHILO.","t":"angelica"},{"sub":"INTRO TO PHILO.","t":"angelica"},{"sub":"BUS. MATH","t":"gil"}]},{"k":"brk","s":915,"e":930,"m":0},{"k":"sub","s":930,"e":985,"m":60,"c":[{"sub":"MIL","t":"olivia"},{"sub":"MIL","t":"olivia"},{"sub":"MIL","t":"olivia"},{"sub":"MIL","t":"olivia"},{"sub":"BUS. FINANCE","t":"gil"}]},{"k":"sub","s":985,"e":1040,"m":60,"c":[{"sub":"PILING LARANG","t":"averille"},{"sub":"PILING LARANG","t":"averille"},{"sub":"PILING LARANG","t":"averille"},{"sub":"PILING LARANG","t":"averille"},{"sub":"BUS. FINANCE","t":"gil"}]},{"k":"sub","s":1040,"e":1095,"m":60,"c":[{"sub":"FABM 2","t":"gil"},{"sub":"FABM 2","t":"gil"},{"sub":"FABM 2","t":"gil"},{"sub":"FABM 2 IN 3 PLUS 1 CURRICULUM/ PE 3 FACE TO FACE","t":"@adviser"},{"sub":"BUS. FINANCE","t":"gil"}]}]},{"id":22,"sectionId":22,"source":"imported","sy":"2026-2027","created":"Imported from Region IV-A harmonized schedule","rows":[{"k":"sub","s":750,"e":805,"m":60,"c":[{"sub":"CAPAR","t":"april"},{"sub":"CAPAR","t":"april"},{"sub":"CAPAR","t":"april"},{"sub":"CAPAR","t":"april"},{"sub":"CSS 4","t":"angelica"}]},{"k":"sub","s":805,"e":860,"m":60,"c":[{"sub":"INTRO TO PHILO.","t":"angelica"},{"sub":"INTRO TO PHILO.","t":"angelica"},{"sub":"INTRO TO PHILO.","t":"angelica"},{"sub":"INTRO TO PHILO.","t":"angelica"},{"sub":"CSS 4","t":"angelica"}]},{"k":"sub","s":860,"e":915,"m":60,"c":[{"sub":"MIL","t":"olivia"},{"sub":"MIL","t":"olivia"},{"sub":"MIL","t":"olivia"},{"sub":"MIL","t":"olivia"},{"sub":"CSS 4","t":"angelica"}]},{"k":"brk","s":915,"e":930,"m":0},{"k":"sub","s":930,"e":985,"m":60,"c":[{"sub":"PILING LARANG","t":"averille"},{"sub":"PILING LARANG","t":"averille"},{"sub":"PILING LARANG","t":"averille"},{"sub":"PILING LARANG","t":"averille"},{"sub":"CSS 5","t":"angelica"}]},{"k":"sub","s":985,"e":1040,"m":60,"c":[{"sub":"PRACTICAL RESEARCH 2","t":"aldrin"},{"sub":"PRACTICAL RESEARCH 2","t":"aldrin"},{"sub":"PRACTICAL RESEARCH 2","t":"aldrin"},{"sub":"PRACTICAL RESEARCH 2","t":"aldrin"},{"sub":"CSS 5","t":"angelica"}]},{"k":"sub","s":1040,"e":1095,"m":60,"c":[{"sub":"CSS 6","t":"angelica"},{"sub":"CSS 6","t":"angelica"},{"sub":"CSS 6","t":"angelica"},{"sub":"PE","t":null},{"sub":"CSS 5","t":"angelica"}]}]}]};
    const SY='2026–2027',SY_KEY='2026-2027';
    const JHS_SUBJECTS=['Araling Panlipunan','Math','Filipino','TLE','MAPEH','Science','English','Values Education'];
    const WEEKDAYS=['Monday','Tuesday','Wednesday','Thursday','Friday'];
    const DAYS=WEEKDAYS;
    /* Credited minutes follow the harmonized template: 45 per subject period, 15 per day for flag/RHGP, 60 per week for RHGP */
    const JHS_CREDIT={subject:45,flagDay:15,flagWeek:60};
    const BATCHES={
      morning:{label:'Morning batch',range:'6:15 AM – 11:50 AM',flag:[360,375],brk:[535,550],periods:[[375,415],[415,455],[455,495],[495,535],[550,590],[590,630],[630,670],[670,710]]},
      afternoon:{label:'Afternoon batch',range:'12:30 PM – 6:05 PM',flag:[735,750],brk:[910,925],periods:[[750,790],[790,830],[830,870],[870,910],[925,965],[965,1005],[1005,1045],[1045,1085]]}
    };
    const fmtT=m=>{const h=Math.floor(m/60),mm=m%60;return `${((h+11)%12)+1}:${String(mm).padStart(2,'0')}`};
    const fmtAP=m=>fmtT(m)+(m>=720?' PM':' AM');
    const fmtRange=(s,e)=>`${fmtT(s)}-${fmtT(e)}`;
    const esc=t=>String(t==null?'':t).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    const getTeachers=()=>DB.get('teachers')||[];
    const getSections=()=>DB.get('sections')||[];
    const getTimetables=()=>DB.get('timetables')||[];
    const teacherById=id=>getTeachers().find(t=>t.id===id);
    const sectionById=id=>getSections().find(s=>s.id===id);
    const secLabel=s=>s?`Grade ${s.grade} - ${s.name}`:'—';
    const tName=id=>{const t=teacherById(id);return t?t.name:'Unassigned'};
    const levelOf=g=>Number(g)>=11?'SHS':'JHS';
    function inMyBranch(x){const u=currentUser();return !u||u.branch==='All Branches'||x.branch===u.branch}
    const myTeachers=()=>getTeachers().filter(inMyBranch).sort((a,b)=>a.name.localeCompare(b.name));
    const mySections=()=>getSections().filter(inMyBranch).sort((a,b)=>a.grade-b.grade||a.name.localeCompare(b.name));
    const canManageSchool=()=>currentUser()?.role==='branch';
    const canEditSections=()=>['branch','registrar'].includes(currentUser()?.role);
    const subjLabel=(sub,sec)=>sec&&sec.level==='JHS'&&JHS_SUBJECTS.includes(sub)?`${sub} ${sec.grade}`:sub;

    /* ── seed + migration (runs once per browser) ── */
    function teacherSlug(n){return n.toLowerCase().replace(/^(sir|ms|mrs|mr|maam|ma'am|dr)\.?\s+/,'').replace(/[^a-z]+/g,'.').replace(/^\.+|\.+$/g,'')}
    /* the official portal login the school issues to staff and teachers: first.last@mtcgs.edu.ph, numbered if taken */
    function schoolEmail(name,users){
      const base=teacherSlug(String(name).normalize('NFD').replace(/[̀-ͯ]/g,''))||'staff';
      let e=base+'@mtcgs.edu.ph',k=2;while(users.some(u=>(u.email||'').toLowerCase()===e))e=base+(k++)+'@mtcgs.edu.ph';return e;
    }
    const defaultAvail=()=>({morning:Array(8).fill(true),afternoon:Array(8).fill(true)});
    function makeTeacherUser(t,users,password){
      const parts=t.name.trim().split(/\s+/);const fname=parts[0];const lname=parts.slice(1).join(' ')||'';
      const id=users.reduce((m,u)=>Math.max(m,Number(u.id)||0),0)+1;
      return{id,fname,lname,email:t.email,password:password||'password',role:'teacher',branch:t.branch,status:'active',initials:(fname[0]+(lname[0]||'')).toUpperCase(),teacherId:t.id};
    }
    function pickSection(grade,branch,strand){
      const studs=DB.get('students')||[];
      let opts=getSections().filter(s=>String(s.grade)===String(grade)&&s.branch===branch);
      if(levelOf(grade)==='SHS'&&strand){const key=String(strand).split(/[\s&/-]/)[0].toUpperCase();const m=opts.filter(s=>(s.strand||'').toUpperCase().includes(key));if(m.length)opts=m}
      return opts.sort((a,b)=>studs.filter(x=>x.sectionId===a.id).length-studs.filter(x=>x.sectionId===b.id).length)[0]||null;
    }
    function seedSchool(){
      if(DB.get('schoolVer')===1)return;
      const S=JSON.parse(JSON.stringify(SCHOOL_SEED));
      S.teachers.forEach(t=>{t.avail=defaultAvail();t.email=teacherSlug(t.name)+'@mtcgs.edu.ph'});
      DB.set('teachers',S.teachers);
      DB.set('sections',S.sections);
      DB.set('timetables',S.timetables.map(t=>({...t,branch:'Patnubay'})));
      autoAssignAdvisers();
      const users=(DB.get('users')||[]).filter(u=>u.role!=='teacher'||u.teacherId);  /* old demo teacher is replaced by the real faculty */
      S.teachers.forEach(t=>{if(!users.some(u=>u.teacherId===t.id))users.push(makeTeacherUser(t,users))});
      DB.set('users',users);
      DB.set('students',(DB.get('students')||[]).map(s=>{
        if(s.sectionId&&sectionById(s.sectionId))return s;
        const p=pickSection(s.grade,s.branch,s.strand);return p?{...s,sectionId:p.id,section:p.name}:s;
      }));
      const moved={'2025-05-22':['2026-06-16','2026-08-04'],'2025-05-21':['2026-10-13','2026-11-05']};
      DB.set('payments',(DB.get('payments')||[]).map((p,i)=>moved[p.date]?{...p,date:moved[p.date][i%2]}:p));
      DB.set('schoolVer',1);
    }

    /* ── every class meeting as {teacher,day,s,e,mins,label,sectionId,kind} ── */
    const allEntries=(exclude=[])=>getTimetables().filter(t=>!exclude.includes(t.sectionId)).flatMap(ttEntries);
    function findConflicts(entries){
      const by={};entries.forEach(e=>(by[e.teacher]=by[e.teacher]||[]).push(e));
      const out=[];
      Object.entries(by).forEach(([t,list])=>{
        for(let i=0;i<list.length;i++)for(let j=i+1;j<list.length;j++){
          const a=list[i],b=list[j];
          if(a.day===b.day&&a.s<b.e&&b.s<a.e&&a.sectionId!==b.sectionId)out.push({teacher:t,day:a.day,a,b});
        }
      });
      return out.sort((x,y)=>x.day-y.day||x.a.s-y.a.s);
    }
    function ttTotals(tt){
      let day=0,week=0;
      (tt.rows||[]).forEach(r=>{
        if(r.k==='flag'){day+=JHS_CREDIT.flagDay;week+=JHS_CREDIT.flagWeek}
        else if(r.k==='sub'){day+=r.m;week+=r.m*(r.c||[]).filter(c=>c&&c.sub).length}
      });
      return{day,week};
    }

    /* ── default homeroom advisers: someone who teaches the section, advises nothing else, and is free at flag/RHGP time ── */
    function autoAssignAdvisers(){
      const secs=getSections();const tts=getTimetables();
      const taken=new Set(secs.filter(s=>s.adviser).map(s=>s.adviser));
      const busy=allEntries();
      const flagFree=(tid,sec)=>{const tt=tts.find(t=>t.sectionId===sec.id);const f=tt&&tt.rows.find(r=>r.k==='flag');if(!f)return true;return !busy.some(e=>e.teacher===tid&&e.s<f.e&&f.s<e.e)};
      secs.forEach(sec=>{
        if(sec.adviser)return;
        const tt=tts.find(t=>t.sectionId===sec.id);
        const teaching=tt?ttEntries(tt).filter(e=>e.kind==='sub').map(e=>e.teacher):[];
        const order=[...new Set(teaching)].concat(getTeachers().filter(t=>t.branch===sec.branch).map(t=>t.id));
        const pick=order.find(id=>!taken.has(id)&&teacherById(id)&&flagFree(id,sec));
        if(pick){sec.adviser=pick;taken.add(pick);
          const f=tt&&tt.rows.find(r=>r.k==='flag');
          if(f)WEEKDAYS.forEach((d,i)=>busy.push({teacher:pick,day:i,s:f.s,e:f.e}));}
      });
      DB.set('sections',secs);
    }

    /* ═══════════════ JHS GENERATOR ═══════════════
       Each section takes the 8 JHS subjects once per day, in the same period Monday to Friday (as in the template).
       Search: constraint backtracking with "fewest options first", restarts, and preferred teachers tried first. */
    function rng(seed){let s=(seed>>>0)||1;return()=>{s^=s<<13;s^=s>>>17;s^=s<<5;return(s>>>0)/4294967296}}
    function shuffle(a,r){for(let i=a.length-1;i>0;i--){const j=Math.floor(r()*(i+1));[a[i],a[j]]=[a[j],a[i]]}return a}
    function generateJHS(targetIds,seed){
      const targets=targetIds.map(sectionById).filter(s=>s&&s.level==='JHS'&&BATCHES[s.batch]);
      if(!targets.length)return null;
      const fixed=allEntries(targets.map(s=>s.id));
      const pool=getTeachers().filter(t=>t.branch===targets[0].branch);
      const cells=[];targets.forEach(sec=>BATCHES[sec.batch].periods.forEach((p,pi)=>cells.push({sec,pi,s:p[0],e:p[1]})));
      /* static check per teacher x cell: availability + free all week against saved schedules (incl. SHS) */
      const staticOK={};
      pool.forEach(t=>{const mine=fixed.filter(e=>e.teacher===t.id);staticOK[t.id]=cells.map(c=>{const av=(t.avail&&t.avail[c.sec.batch])||[];return av[c.pi]!==false&&!mine.some(e=>e.s<c.e&&c.s<e.e)})});
      const qualified={};JHS_SUBJECTS.forEach(sub=>qualified[sub]=pool.filter(t=>(t.subjects||[]).includes(sub)));
      let best={size:-1,assign:null};const tries=[];
      for(let attempt=0;attempt<8;attempt++){
        const r=rng((seed||Date.now())+attempt*7919);
        const assign=new Map(),used={},runBusy=new Set();targets.forEach(s=>used[s.id]=new Set());
        const subjOrder={};targets.forEach(s=>subjOrder[s.id]=shuffle(JHS_SUBJECTS.slice(),r));
        const options=i=>{const c=cells[i];const out=[];const pref=c.sec.teachers||{};
          subjOrder[c.sec.id].forEach(sub=>{if(used[c.sec.id].has(sub))return;
            qualified[sub].forEach(t=>{if(staticOK[t.id][i]&&!runBusy.has(t.id+'|'+c.s))out.push({sub,t:t.id,pref:pref[sub]===t.id?1:0})})});
          return out};
        let steps=0;const LIMIT=20000;
        const dfs=()=>{
          if(++steps>LIMIT)return false;
          if(assign.size>best.size)best={size:assign.size,assign:new Map(assign)};
          let bi=-1,bo=null;
          for(let i=0;i<cells.length;i++){if(assign.has(i))continue;const o=options(i);if(!o.length)return false;if(!bo||o.length<bo.length){bi=i;bo=o;if(o.length===1)break}}
          if(bi<0)return true;
          const c=cells[bi];
          bo.sort((a,b)=>b.pref-a.pref);
          for(const o of bo){
            assign.set(bi,o);used[c.sec.id].add(o.sub);runBusy.add(o.t+'|'+c.s);
            if(dfs())return true;
            assign.delete(bi);used[c.sec.id].delete(o.sub);runBusy.delete(o.t+'|'+c.s);
            if(steps>LIMIT)return false;
          }
          return false};
        const ok=dfs();tries.push(steps);
        if(ok){best={size:cells.length,assign};break}
      }
      /* build rows; anything the search could not place is shown as an unassigned period with the reason */
      const results=targets.map(sec=>{
        const B=BATCHES[sec.batch];const placed={};const usedSub=new Set();
        cells.forEach((c,i)=>{if(c.sec.id!==sec.id)return;const a=best.assign&&best.assign.get(i);if(a){placed[c.pi]=a;usedSub.add(a.sub)}});
        const missing=JHS_SUBJECTS.filter(s=>!usedSub.has(s));
        const issues=[];
        const subRow=(pi)=>{const[s,e]=B.periods[pi];let a=placed[pi];let warn=false;
          if(!a){const sub=missing.shift();a={sub,t:null};warn=true;
            const why=qualified[sub].length?`every ${sub} teacher (${qualified[sub].map(t=>t.name).join(', ')}) is busy or unavailable at ${fmtRange(s,e)}`:`no teacher in this branch is set to teach ${sub}`;
            issues.push(`${secLabel(sec)}: ${subjLabel(sub,sec)} at ${fmtRange(s,e)} has no teacher — ${why}.`)}
          return{k:'sub',s,e,m:JHS_CREDIT.subject,c:WEEKDAYS.map(()=>({sub:a.sub,t:a.t})),warn}};
        const rows=[{k:'flag',s:B.flag[0],e:B.flag[1],m:JHS_CREDIT.flagDay},subRow(0),subRow(1),subRow(2),subRow(3),{k:'brk',s:B.brk[0],e:B.brk[1],m:0},subRow(4),subRow(5),subRow(6),subRow(7)];
        if(sec.adviser&&fixed.some(e=>e.teacher===sec.adviser&&e.s<B.flag[1]&&B.flag[0]<e.e))issues.push(`${secLabel(sec)}: adviser ${tName(sec.adviser)} has another class during flag ceremony/RHGP (${fmtRange(B.flag[0],B.flag[1])}).`);
        if(!sec.adviser)issues.push(`${secLabel(sec)}: no homeroom adviser yet. Set one in Sections.`);
        return{sectionId:sec.id,rows,issues};
      });
      return{results,solved:best.size===cells.length,cells:cells.length,placed:best.size,steps:tries.reduce((a,b)=>a+b,0)};
    }

    /* ═══════════════ RENDERING ═══════════════ */
    function teacherLoad(tid,entries){const mine=(entries||allEntries()).filter(e=>e.teacher===tid);return{week:mine.reduce((a,e)=>a+e.mins,0),classes:mine.filter(e=>e.kind==='sub').length,sections:[...new Set(mine.map(e=>e.sectionId))]}}
    function teacherScheduleHTML(tid){
      const t=teacherById(tid);if(!t)return'<div class="empty-state"><h3>Teacher not found</h3></div>';
      const ents=allEntries().filter(e=>e.teacher===tid);
      const confs=findConflicts(allEntries()).filter(c=>c.teacher===tid);
      const bad=new Set(confs.flatMap(c=>[c.a,c.b]));
      const adv=getSections().filter(s=>s.adviser===tid);
      const head=`<div class="ttx-head"><div><div class="ttx-title">${esc(t.name)}</div><div class="ttx-meta">${esc(t.spec||'Teacher')}${t.note?' · '+esc(t.note):''} · Advisory: ${adv.length?adv.map(s=>esc(secLabel(s))).join(', '):'none'} · S.Y. ${SY}</div></div></div>`;
      if(!ents.length)return head+'<div class="empty-state"><h3>No classes scheduled yet</h3><p>Classes appear here once a class program that includes this teacher is saved.</p></div>';
      const block=(name,list)=>{
        if(!list.length)return'';
        const slots=[...new Map(list.map(e=>[e.s+'-'+e.e,[e.s,e.e]])).values()].sort((a,b)=>a[0]-b[0]||a[1]-b[1]);
        const dayTot=WEEKDAYS.map((_,d)=>list.filter(e=>e.day===d).reduce((a,e)=>a+e.mins,0));
        const rows=slots.map(([s,e])=>{const here=list.filter(x=>x.s===s&&x.e===e);const mins=Math.max(...here.map(x=>x.mins));
          return`<tr><th scope="row" class="ttx-time">${fmtRange(s,e)}</th><td class="n">${mins}</td>${WEEKDAYS.map((_,d)=>{const c=here.filter(x=>x.day===d);
            if(!c.length)return'<td class="ttx-empty">—</td>';
            const isBad=c.some(x=>bad.has(x));
            return`<td class="${c[0].kind==='flag'?'ttx-flag':''}${isBad?' ttx-conf':''}"${isBad?' title="Overlaps another class"':''}>${c.map(x=>`<span class="ttx-sub">${esc(x.label)}</span><span class="ttx-t">${esc(secLabel(sectionById(x.sectionId)))}</span>`).join('')}</td>`}).join('')}<td class="n">${here.reduce((a,x)=>a+x.mins,0)}</td></tr>`}).join('');
        return`<h3 class="ttx-block">${name}</h3><div class="table-scroll"><table class="ttx"><caption class="sr-only">${name} schedule of ${esc(t.name)}</caption>
          <thead><tr><th scope="col">Time</th><th scope="col">No. of minutes</th>${WEEKDAYS.map(d=>`<th scope="col">${d}</th>`).join('')}<th scope="col">No. of minutes per week</th></tr></thead>
          <tbody>${rows}</tbody><tfoot><tr><th scope="row">Total minutes</th><td></td>${dayTot.map(x=>`<td class="n">${x}</td>`).join('')}<td class="n">${dayTot.reduce((a,b)=>a+b,0)}</td></tr></tfoot></table></div>`;
      };
      const wk=ents.reduce((a,e)=>a+e.mins,0);
      return`<div class="ttx-wrap">${head}
        ${confs.length?`<div class="alert-box alert-danger" style="margin:.5rem 0"><p>⚠ ${confs.length} overlapping class${confs.length>1?'es':''} in the saved schedules</p><small>${confs.slice(0,6).map(c=>`${WEEKDAYS[c.day]} ${fmtRange(c.a.s,c.a.e)} ${esc(c.a.label)} (${esc(secLabel(sectionById(c.a.sectionId)))}) overlaps ${fmtRange(c.b.s,c.b.e)} ${esc(c.b.label)} (${esc(secLabel(sectionById(c.b.sectionId)))})`).join('<br>')}</small></div>`:''}
        ${block('Morning',ents.filter(e=>e.s<720))}${block('Afternoon',ents.filter(e=>e.s>=720))}
        <p class="ttx-note">Total credited teaching load: <strong>${wk} minutes per week</strong> (${(wk/60).toFixed(2)} hours).</p></div>`;
    }
    function viewTeacherSchedule(tid){openView('Teacher schedule',teacherScheduleHTML(tid))}

    /* ═══════════════ AI TIMETABLE PAGE ═══════════════ */
    let _ttDraft=null;
    function runGenerate(scope){
      const jhs=mySections().filter(s=>s.level==='JHS');
      const ids=scope==='all'?jhs.map(s=>s.id):scope==='morning'||scope==='afternoon'?jhs.filter(s=>s.batch===scope).map(s=>s.id):[Number(String(scope).split(':')[1])];
      if(currentPage!=='timetable')navigate('timetable');
      const box=document.getElementById('tt-draft');if(box)box.innerHTML='<div class="card" style="margin-bottom:1rem"><div class="card-body"><div class="skel skel-line"></div><div class="skel skel-line"></div><p class="td-muted">Arranging classes and checking every teacher\'s time…</p></div></div>';
      setTimeout(()=>{
        const res=generateJHS(ids,Date.now());
        if(!res){if(box)box.innerHTML='';return}
        _ttDraft={scope,...res};
        renderTimetablePage();
        document.getElementById('tt-draft')?.scrollIntoView({behavior:'smooth',block:'start'});
        setTimeout(()=>{
          if(!_ttDraft)return;
          const n=_ttDraft.results.length;const miss=_ttDraft.cells-_ttDraft.placed;
          const msg=miss?`${miss} period${miss>1?'s':''} could not get a free teacher (shown in the preview).\n\nSave these ${n} class program${n>1?'s':''} anyway? You can fix them later by adjusting teacher availability or adding a teacher.`:`All ${n} class program${n>1?'s are':' is'} clash-free.\n\nSave ${n>1?'them':'it'} now? This replaces the current program${n>1?'s':''} for ${n>1?'these sections':'this section'}.`;
          if(confirm(msg))saveDraft();
        },200);
      },60);
    }
    function draftHTML(){
      const d=_ttDraft;const issues=d.results.flatMap(r=>r.issues||[]);
      if(d.fix){
        const miss=d.cells-d.placed;const advN=Object.keys(d.adv).length;
        const srcBadge=r=>r.source==='adjusted'?'<span class="badge bg-blue">periods or teacher changed</span>':'<span class="badge bg-gold">regenerated</span>';
        return`<div class="card fade-up" style="margin-bottom:1rem;border:2px solid var(--gold)">
        <div class="card-header"><div><div class="card-title">Overlap fix — preview, not saved yet</div><div class="card-sub">${d.results.length} program${d.results.length===1?'':'s'} changed${advN?` · ${advN} adviser${advN>1?'s':''} changed`:''}${d.widened?' · widened to the whole batch to place every period':''}</div></div>
          <div class="row-actions">${d.results.length||advN?`<button class="btn-primary btn-sm" onclick="saveDraft()">Save fix</button>`:''}<button class="btn-outline btn-sm" onclick="fixOverlaps()">Regenerate</button><button class="btn-outline btn-sm" onclick="_ttDraft=null;renderTimetablePage()">Discard</button></div></div>
        <div class="card-body">
          <div class="fix-stats"><div><span class="fix-num">${d.before}</span><span class="td-muted">overlaps now</span></div><div class="fix-arrow" aria-hidden="true">→</div><div><span class="fix-num ${d.after.length?'bad':'good'}">${d.after.length}</span><span class="td-muted">after this fix</span></div></div>
          ${miss?`<div class="alert-box alert-danger" style="margin:.75rem 0"><p>⚠ ${miss} period${miss>1?'s':''} without a teacher</p><small>${issues.filter(i=>i.includes('no teacher')).slice(0,8).map(esc).join('<br>')}</small></div>`:''}
          ${d.notes.length?`<div class="alert-box alert-info" style="margin:.75rem 0"><p>Senior High and homeroom changes</p><small>${d.notes.map(esc).join('<br>')}</small></div>`:''}
          ${d.after.length?`<div class="alert-box alert-warn" style="margin:.75rem 0"><p>Still overlapping — needs a manual change</p><small>${d.after.slice(0,8).map(c=>`<b>${esc(tName(c.teacher))}</b> — ${WEEKDAYS[c.day]}: ${esc(c.a.label)} (${esc(secLabel(sectionById(c.a.sectionId)))}, ${fmtRange(c.a.s,c.a.e)}) and ${esc(c.b.label)} (${esc(secLabel(sectionById(c.b.sectionId)))}, ${fmtRange(c.b.s,c.b.e)})`).join('<br>')}${d.after.length>8?`<br>…and ${d.after.length-8} more`:''}<br>No free period or other qualified teacher was found. Add a teacher who can take one of these subjects, or free up time in Teachers, then run the fix again.</small></div>`:'<div class="alert-box alert-success" style="margin:.75rem 0"><p>✓ No teacher will be booked in two classes at the same time</p></div>'}
          ${d.results.map(r=>`<details class="tt-draft-item"><summary>${esc(secLabel(sectionById(r.sectionId)))} ${srcBadge(r)}${r.rows.some(x=>x.warn)?' <span class="badge bg-red">needs a teacher</span>':''}</summary>${ttGridHTML({sectionId:r.sectionId,rows:r.rows,source:r.source})}</details>`).join('')}
        </div></div>`;
      }
      const miss=d.cells-d.placed;
      return`<div class="card fade-up" style="margin-bottom:1rem;border:2px solid var(--gold)">
        <div class="card-header"><div><div class="card-title">Generated preview — not saved yet</div><div class="card-sub">${d.results.length} section${d.results.length>1?'s':''} · ${d.placed} of ${d.cells} periods placed</div></div>
          <div class="row-actions"><button class="btn-primary btn-sm" onclick="saveDraft()">Save program${d.results.length>1?'s':''}</button><button class="btn-outline btn-sm" onclick="runGenerate(_ttDraft.scope)">Regenerate</button><button class="btn-outline btn-sm" onclick="_ttDraft=null;renderTimetablePage()">Discard</button></div></div>
        <div class="card-body">
          ${miss?`<div class="alert-box alert-danger" style="margin-bottom:.75rem"><p>⚠ ${miss} period${miss>1?'s':''} without a teacher</p><small>${issues.filter(i=>i.includes('no teacher')).slice(0,8).map(esc).join('<br>')}</small></div>`:'<div class="alert-box alert-success" style="margin-bottom:.75rem"><p>✓ Every period has a teacher and no one is double-booked</p></div>'}
          ${issues.filter(i=>!i.includes('no teacher')).length?`<div class="alert-box alert-warn" style="margin-bottom:.75rem"><p>Homeroom notes</p><small>${issues.filter(i=>!i.includes('no teacher')).map(esc).join('<br>')}</small></div>`:''}
          ${d.results.map(r=>`<details class="tt-draft-item"${d.results.length<=2?' open':''}><summary>${esc(secLabel(sectionById(r.sectionId)))}${r.rows.some(x=>x.warn)?' <span class="badge bg-red">needs a teacher</span>':''}</summary>${ttGridHTML({sectionId:r.sectionId,rows:r.rows,source:'generated'})}</details>`).join('')}
        </div></div>`;
    }
    function saveDraft(){
      if(!_ttDraft)return;
      const ids=_ttDraft.results.map(r=>r.sectionId);
      const fixed=allEntries(ids);const clashes=[];
      _ttDraft.results.forEach(res=>res.rows.forEach(r=>{if(r.k!=='sub')return;r.c.forEach((c,d)=>{if(!c||!c.t)return;const hit=fixed.find(x=>x.teacher===c.t&&x.day===d&&x.s<r.e&&r.s<x.e);if(hit)clashes.push(`${tName(c.t)} on ${WEEKDAYS[d]} ${fmtRange(r.s,r.e)}`)})}));
      if(clashes.length){alert(`Not saved. Saved schedules changed after this preview was made, so it would now clash:\n${[...new Set(clashes)].slice(0,5).join('\n')}\n\nGenerate again to get an up-to-date program.`);return}
      const keep=getTimetables().filter(t=>!ids.includes(t.sectionId));
      const stamp=now();
      const adv=_ttDraft.adv||{};
      if(_ttDraft.fix){const now_=branchConflicts(allEntries()).length;if(now_!==_ttDraft.before&&!confirm(`Saved programs changed after this preview was made (${now_} overlaps now, ${_ttDraft.before} before). Save anyway?`))return}
      Object.entries(adv).forEach(([sid,t])=>DB.update('sections',Number(sid),{adviser:t}));
      DB.set('timetables',keep.concat(_ttDraft.results.map(res=>{const sec=sectionById(res.sectionId);return{id:'tt-'+res.sectionId+'-'+Date.now(),sectionId:res.sectionId,branch:sec.branch,source:res.source||'generated',sy:SY_KEY,created:stamp,rows:res.rows.map(r=>{const{warn,...rest}=r;return rest})}})));
      if(_ttDraft.fix)auditLog('Schedule overlaps fixed','timetables',ids.join(','),`Overlaps ${_ttDraft.before} → ${_ttDraft.after.length}; changed: ${ids.map(i=>secLabel(sectionById(i))).concat(Object.keys(adv).map(i=>secLabel(sectionById(Number(i)))+' adviser')).join(', ')}`);
      else auditLog('Timetable saved','timetables',ids.join(','),`${ids.length} JHS class program${ids.length>1?'s':''} saved: ${ids.map(i=>secLabel(sectionById(i))).join(', ')}`);
      _ttDraft=null;navigate('timetable');
    }

    /* ═══════════════ FIX OVERLAPS ═══════════════
       Regenerates only what clashes, then shows a before/after preview to save.
       1) JHS sections in a clash are regenerated around every other saved program (widened to their whole batch if needed).
       2) A homeroom adviser who is busy at flag/RHGP time is swapped for a free teacher of that section.
       3) Clashes inside Senior High are repaired by swapping two periods of the same section on that day,
          or by giving the class to another free teacher who teaches that subject. Anything left is listed for a manual fix. */
    function previewEntries(results,adv){
      const secMap=new Map(getSections().map(s=>[s.id,adv&&adv[s.id]!==undefined?{...s,adviser:adv[s.id]}:s]));
      const ids=results.map(r=>r.sectionId);
      const tts=getTimetables().filter(t=>!ids.includes(t.sectionId)).concat(results.map(r=>({sectionId:r.sectionId,rows:r.rows})));
      return tts.flatMap(tt=>{const sec=secMap.get(tt.sectionId);if(!sec)return[];const out=[];
        (tt.rows||[]).forEach(r=>{
          if(r.k==='flag'){if(sec.adviser)WEEKDAYS.forEach((d,i)=>out.push({teacher:sec.adviser,day:i,s:r.s,e:r.e,mins:i===0?0:JHS_CREDIT.flagDay,label:i===0?'Flag Ceremony':'RHGP (homeroom)',sectionId:sec.id,kind:'flag'}));return}
          if(r.k!=='sub')return;
          (r.c||[]).forEach((c,i)=>{if(!c)return;const t=c.t==='@adviser'?sec.adviser:c.t;if(!t)return;out.push({teacher:t,day:i,s:r.s,e:r.e,mins:r.m,label:subjLabel(c.sub,sec),sectionId:sec.id,kind:'sub'})});
        });return out});
    }
    const branchConflicts=(entries)=>findConflicts(entries).filter(c=>inMyBranch(sectionById(c.a.sectionId)||{}));
    function shsTeacherFor(label){
      const norm=t=>String(t).toLowerCase().replace(/[^a-z0-9 ]+/g,' ').replace(/\s+/g,' ').trim();
      const L=norm(label);
      return t=>(t.shs||[]).some(s=>{const S=norm(s);return S&&(L.includes(S)||S.includes(L.split(' ').slice(0,2).join(' ')))});
    }
    function repairOverlaps(results,adv,notes){
      const work=id=>{let r=results.find(x=>x.sectionId===id);
        if(!r){const tt=getTimetables().find(t=>t.sectionId===id);if(!tt)return null;r={sectionId:id,rows:JSON.parse(JSON.stringify(tt.rows)),issues:[],source:'adjusted'};results.push(r)}
        return r};
      const count=()=>branchConflicts(previewEntries(results,adv)).length;
      const stuck=new Set();
      for(let pass=0;pass<80;pass++){
        const confs=branchConflicts(previewEntries(results,adv));
        const c=confs.find(k=>!stuck.has(k.teacher+'|'+k.day+'|'+k.a.s+'|'+k.b.s));
        if(!c)break;
        const base=confs.length;let fixed=false;
        for(const e of [c.a,c.b]){
          const sec=sectionById(e.sectionId);if(!sec)continue;
          /* homeroom adviser busy at flag/RHGP time → give homeroom to a free teacher of this section */
          if(e.kind==='flag'){
            const r=work(sec.id);const f=r&&r.rows.find(x=>x.k==='flag');if(!f)continue;
            const teaching=[...new Set(r.rows.filter(x=>x.k==='sub').flatMap(x=>x.c.filter(Boolean).map(cc=>cc.t)).filter(t=>t&&t!=='@adviser'))];
            const advising=new Set(getSections().map(s=>adv[s.id]!==undefined?adv[s.id]:s.adviser).filter(Boolean));
            const pool=teaching.concat(getTeachers().filter(t=>t.branch===sec.branch).map(t=>t.id)).filter((v,i,a)=>a.indexOf(v)===i&&!advising.has(v));
            const old=adv[sec.id]!==undefined?adv[sec.id]:sec.adviser;
            for(const cand of pool){adv[sec.id]=cand;if(count()<base){notes.push(`${secLabel(sec)}: homeroom adviser changed from ${tName(old)} to ${tName(cand)}, who is free at flag ceremony/RHGP.`);fixed=true;break}}
            if(fixed)break;adv[sec.id]=old;continue;
          }
          if(sec.level!=='SHS')continue;   /* JHS clashes are handled by regeneration */
          const r=work(sec.id);if(!r)continue;
          const ri=r.rows.findIndex(x=>x.k==='sub'&&x.s===e.s&&x.e===e.e);if(ri<0)continue;
          const d=e.day;const cell=r.rows[ri].c[d];if(!cell)continue;
          /* A) swap with another period of the same section on the same day */
          for(let rj=0;rj<r.rows.length&&!fixed;rj++){
            const o=r.rows[rj];if(rj===ri||o.k!=='sub'||(o.e-o.s)!==(e.e-e.s))continue;   /* swap, or move into an empty period */
            const a=r.rows[ri].c[d],b=o.c[d]||null;r.rows[ri].c[d]=b;o.c[d]=a;
            if(count()<base){notes.push(b?`${secLabel(sec)}, ${WEEKDAYS[d]}: ${a.sub} moved to ${fmtRange(o.s,o.e)} and ${b.sub} moved to ${fmtRange(r.rows[ri].s,r.rows[ri].e)}.`:`${secLabel(sec)}, ${WEEKDAYS[d]}: ${a.sub} moved from ${fmtRange(r.rows[ri].s,r.rows[ri].e)} to the free period ${fmtRange(o.s,o.e)}.`);r.source='adjusted';fixed=true}
            else{r.rows[ri].c[d]=a;o.c[d]=b}
          }
          if(fixed)break;
          /* B) another teacher who teaches this subject and is free then */
          const teaches=shsTeacherFor(cell.sub);const old=cell.t;
          for(const t of getTeachers().filter(t=>t.branch===sec.branch&&t.id!==e.teacher&&teaches(t))){
            cell.t=t.id;if(count()<base){notes.push(`${secLabel(sec)}, ${WEEKDAYS[d]} ${fmtRange(e.s,e.e)}: ${cell.sub} given to ${t.name} (was ${tName(e.teacher)}).`);r.source='adjusted';fixed=true;break}
          }
          if(fixed)break;cell.t=old;
        }
        if(!fixed)stuck.add(c.teacher+'|'+c.day+'|'+c.a.s+'|'+c.b.s);
      }
      /* drop untouched copies so only real changes are saved */
      for(let i=results.length-1;i>=0;i--){const r=results[i];if(r.source!=='adjusted'||r._keep)continue;
        const tt=getTimetables().find(t=>t.sectionId===r.sectionId);if(tt&&JSON.stringify(tt.rows)===JSON.stringify(r.rows))results.splice(i,1)}
    }
    function fixOverlaps(){
      const before=branchConflicts(allEntries());
      if(!before.length){alert('There are no overlapping classes to fix.');return}
      if(currentPage!=='timetable')navigate('timetable');
      const box=document.getElementById('tt-draft');if(box)box.innerHTML='<div class="card" style="margin-bottom:1rem"><div class="card-body"><div class="skel skel-line"></div><div class="skel skel-line"></div><p class="td-muted">Regenerating the sections that overlap and re-checking every teacher\'s time…</p></div></div>';
      setTimeout(()=>{
        const involved=[...new Set(before.flatMap(c=>[c.a.sectionId,c.b.sectionId]))].map(sectionById).filter(Boolean);
        const jhsIds=involved.filter(s=>s.level==='JHS').map(s=>s.id);
        let res=null,widened=false;
        if(jhsIds.length){
          res=generateJHS(jhsIds,Date.now());
          if(!res.solved){const b=new Set(jhsIds.map(i=>sectionById(i).batch));
            const wide=mySections().filter(s=>s.level==='JHS'&&b.has(s.batch)).map(s=>s.id);
            const r2=generateJHS(wide,Date.now()+1);if(r2&&(r2.solved||r2.placed>res.placed)){res=r2;widened=true}}
        }
        const results=res?res.results.map(r=>({...r,source:'generated'})):[];
        const adv={};const notes=[];
        repairOverlaps(results,adv,notes);
        const after=branchConflicts(previewEntries(results,adv));
        _ttDraft={scope:'fix',fix:true,results,adv,notes,widened,before:before.length,after,cells:res?res.cells:0,placed:res?res.placed:0,regenerated:res?res.results.length:0};
        renderTimetablePage();
        document.getElementById('tt-draft')?.scrollIntoView({behavior:'smooth',block:'start'});
        setTimeout(()=>{
          if(!_ttDraft||!_ttDraft.fix)return;
          const d=_ttDraft;const n=d.results.length+Object.keys(d.adv).length;
          if(!n){alert(`None of the ${d.before} overlaps can be fixed automatically. They are listed on the page with what to change by hand.`);return}
          const miss=d.cells-d.placed;
          if(confirm(`Overlapping classes: ${d.before} now → ${d.after.length} after this fix.\n\n${d.results.length} class program${d.results.length===1?'':'s'} will change${Object.keys(d.adv).length?` and ${Object.keys(d.adv).length} homeroom adviser${Object.keys(d.adv).length>1?'s':''}`:''}.${miss?`\n${miss} period${miss>1?'s':''} still need a teacher.`:''}${d.after.length?`\n${d.after.length} overlap${d.after.length>1?'s':''} need a manual change (listed on the page).`:''}\n\nSave the fix now?`))saveDraft();
        },200);
      },60);
    }

    /* ═══════════════ TEACHER: my schedule + dashboard ═══════════════ */
    const myTeacherId=()=>currentUser()?.teacherId;
    function renderMySchedule(){
      const tid=myTeacherId();
      const adv=getSections().filter(s=>s.adviser===tid);
      document.getElementById('main-content').innerHTML=`
      <div class="card fade-up" style="margin-bottom:1rem"><div class="card-header"><div class="card-title">My teaching schedule</div><button class="btn-outline btn-sm" onclick="viewTeacherSchedule('${tid}')">Open printable view</button></div><div class="card-body">${tid?teacherScheduleHTML(tid):'<div class="empty-state"><h3>This account is not linked to a teacher record</h3><p>Ask the Branch Head to add you in Teachers.</p></div>'}</div></div>
      ${adv.map(s=>{const tt=getTimetables().find(t=>t.sectionId===s.id);return`<div class="card fade-up d2" style="margin-bottom:1rem"><div class="card-header"><div class="card-title">My advisory class</div><button class="btn-outline btn-sm" onclick="viewSectionTT(${s.id})">Open printable view</button></div><div class="card-body">${tt?ttGridHTML(tt,{conflicts:findConflicts(allEntries())}):'<p class="td-muted">No class program saved yet.</p>'}</div></div>`}).join('')}`;
    }
    function mySectionIds(){const tid=myTeacherId();return[...new Set(allEntries().filter(e=>e.teacher===tid).map(e=>e.sectionId).concat(getSections().filter(s=>s.adviser===tid).map(s=>s.id)))]}
    function renderTeacherDashboard(){
      const tid=myTeacherId();const t=teacherById(tid);
      const ents=allEntries().filter(e=>e.teacher===tid);
      const d=new Date();const wd=d.getDay()-1;const mins=d.getHours()*60+d.getMinutes();
      const today=wd>=0&&wd<5?ents.filter(e=>e.day===wd).sort((a,b)=>a.s-b.s):[];
      const adv=getSections().filter(s=>s.adviser===tid);
      const ids=mySectionIds();const studs=(DB.get('students')||[]).filter(s=>ids.includes(s.sectionId));
      const load=teacherLoad(tid,ents);
      document.getElementById('main-content').innerHTML=`
      <div class="stats-grid fade-up">
        <div class="stat-card sc-gold"><div class="stat-icon si-gold">${ic('calendar')}</div><div class="stat-label">Classes today</div><div class="stat-val">${today.filter(e=>e.kind==='sub').length}</div><div class="stat-change sc-neutral">${wd>=0&&wd<5?WEEKDAYS[wd]:'No classes on weekends'}</div></div>
        <div class="stat-card sc-navy"><div class="stat-icon si-navy">${ic('activity')}</div><div class="stat-label">Teaching load</div><div class="stat-val">${load.week}</div><div class="stat-change sc-neutral">credited minutes per week</div></div>
        <div class="stat-card sc-green"><div class="stat-icon si-green">${ic('users')}</div><div class="stat-label">Advisory class</div><div class="stat-val" style="font-size:17px">${adv.length?esc(adv.map(s=>secLabel(s)).join(', ')):'None'}</div></div>
        <div class="stat-card sc-red"><div class="stat-icon si-red">${ic('list')}</div><div class="stat-label">Sections handled</div><div class="stat-val">${load.sections.length}</div></div>
      </div>
      <div class="grid-2 fade-up d2">
        <div class="card"><div class="card-header"><div class="card-title">Today's classes</div><button class="btn-outline btn-sm" onclick="navigate('timetable')">Full schedule</button></div>
          <div class="card-body">${!t?'<p class="td-muted">This account is not linked to a teacher record.</p>':today.length?`<ul class="today-list">${today.map(e=>{const live=mins>=e.s&&mins<e.e;const past=mins>=e.e;return`<li class="${live?'is-now':past?'is-past':''}"><span class="today-time">${fmtAP(e.s)} – ${fmtAP(e.e)}</span><span><strong>${esc(e.label)}</strong><br><span class="td-muted">${esc(secLabel(sectionById(e.sectionId)))}</span></span>${live?'<span class="badge bg-gold">Now</span>':''}</li>`}).join('')}</ul>`:'<div class="empty-state"><h3>No classes today</h3><p>Your weekly schedule is under My Timetable.</p></div>'}</div></div>
        <div class="card"><div class="card-header"><div class="card-title">Students in my classes</div><span class="badge bg-navy">${studs.length}</span></div>
          <div class="card-body">${studs.length?`<table class="data-table"><thead><tr><th scope="col">Name</th><th scope="col">Section</th><th scope="col">Account</th></tr></thead><tbody>${studs.map(s=>`<tr><td class="td-bold">${esc(s.lname)}, ${esc(s.fname)}</td><td>${esc(secLabel(sectionById(s.sectionId)))}</td><td>${statusBadge(s.balance)}</td></tr>`).join('')}</tbody></table>`:'<p class="td-muted">No enrolled students in your sections yet.</p>'}</div></div>
      </div>`;
    }

    /* ═══════════════ TEACHERS (Branch Head) ═══════════════ */
    function availGrid(t){
      const av=(t&&t.avail)||defaultAvail();
      return['morning','afternoon'].map(b=>`<fieldset class="avail-set"><legend>${BATCHES[b].label} <span class="td-muted">(${BATCHES[b].range})</span></legend><div class="avail-grid">${BATCHES[b].periods.map((p,i)=>`<label><input type="checkbox" data-b="${b}" data-p="${i}" ${av[b][i]!==false?'checked':''}> P${i+1} ${fmtRange(p[0],p[1])}</label>`).join('')}</div></fieldset>`).join('');
    }
    function openTeacherForm(tid){
      const t=tid?teacherById(tid):null;
      openForm(t?'Edit teacher':'Add teacher',`
        <div class="form-row"><div class="form-group"><label class="form-label" for="tf-name">Name as shown on schedules</label><input class="form-input" id="tf-name" value="${esc(t?t.name:'')}" placeholder="e.g. Ms. Maria Santos" autocomplete="off" data-rule="name" maxlength="60"></div>
        <div class="form-group"><label class="form-label" for="tf-spec">Profession / specialization</label><input class="form-input" id="tf-spec" value="${esc(t?t.spec:'')}" placeholder="e.g. Math teacher"></div></div>
        <div class="form-row"><div class="form-group"><label class="form-label" for="tf-pemail">Personal email (optional, for contact)</label><input class="form-input" type="email" id="tf-pemail" maxlength="80" value="${esc(t?((DB.get('users')||[]).find(u=>u.teacherId===t.id)||{}).personalEmail||'':'')}" placeholder="e.g. maria.santos@gmail.com"></div>
        <div class="form-group"><span class="form-label">School email (portal login)</span><div class="form-input locked-field">${t?esc(t.email||'—'):'Issued by the school when you save'}</div></div></div>
        <fieldset class="avail-set"><legend>Junior High subjects this teacher can teach</legend><div class="avail-grid">${JHS_SUBJECTS.map(s=>`<label><input type="checkbox" class="tf-sub" value="${esc(s)}" ${t&&(t.subjects||[]).includes(s)?'checked':''}> ${esc(s)}</label>`).join('')}</div></fieldset>
        <div class="form-group"><label class="form-label" for="tf-shs">Senior High subjects (separate with commas)</label><input class="form-input" id="tf-shs" value="${esc(t?(t.shs||[]).join(', '):'')}" placeholder="e.g. General Mathematics, Business Math"></div>
        <div class="form-group"><label class="form-label" for="tf-note">Other role (optional)</label><input class="form-input" id="tf-note" value="${esc(t?t.note:'')}" placeholder="e.g. Sports coordinator"></div>
        <p class="form-label" style="margin-top:.5rem">Availability — untick periods this teacher cannot take</p>${availGrid(t)}
        <div id="tf-msg" role="alert"></div>`,
        [['Cancel','btn-outline',"closeModal('modal-form')"],[t?'Save changes':'Add teacher','btn-primary',`saveTeacher(${t?`'${t.id}'`:'null'})`]]);
    }
    async function saveTeacher(tid){
      const v=id=>document.getElementById(id).value.trim();
      const name=v('tf-name').replace(/\s+/g,' '),spec=v('tf-spec'),pemail=v('tf-pemail').toLowerCase();
      const subjects=[...document.querySelectorAll('.tf-sub:checked')].map(x=>x.value);
      const shs=v('tf-shs').split(',').map(s=>s.trim()).filter(Boolean);
      const msg=document.getElementById('tf-msg');
      if(!NAME_OK(name)){msg.innerHTML='<div class="alert-box alert-danger"><p>Enter the teacher\'s name using letters only (spaces, hyphens and periods are allowed).</p></div>';document.getElementById('tf-name').focus();return}
      if(pemail&&(!EMAIL_OK(pemail)||/@mtcgs\.edu\.ph$/.test(pemail))){msg.innerHTML='<div class="alert-box alert-danger"><p>Enter a valid personal email, not an @mtcgs.edu.ph address, or leave it blank.</p></div>';document.getElementById('tf-pemail').focus();return}
      const linked=tid&&(DB.get('users')||[]).find(u=>u.teacherId===tid&&u.status!=='deleted');
      if(emailInUse(pemail,{userId:linked&&linked.id})){msg.innerHTML='<div class="alert-box alert-danger"><p>This personal email already belongs to another account or a pending registration.</p></div>';document.getElementById('tf-pemail').focus();return}
      if(!subjects.length&&!shs.length){msg.innerHTML='<div class="alert-box alert-danger"><p>Choose at least one subject so the teacher can be scheduled.</p></div>';return}
      const avail=defaultAvail();document.querySelectorAll('#modal-form [data-b]').forEach(x=>avail[x.dataset.b][+x.dataset.p]=x.checked);
      const list=getTeachers();const branch=currentUser().branch==='All Branches'?'Patnubay':currentUser().branch;
      if(list.some(x=>x.name.toLowerCase()===name.toLowerCase()&&x.id!==tid&&x.branch===branch)){msg.innerHTML='<div class="alert-box alert-danger"><p>A teacher with this name already exists in this branch.</p></div>';return}
      const dept=(subjects.length?['JHS']:[]).concat(shs.length?['SHS']:[]);
      if(tid){
        DB.update('teachers',tid,{name,spec,subjects,shs,dept,avail,note:v('tf-note')});
        DB.set('users',(DB.get('users')||[]).map(u=>u.teacherId===tid&&u.status!=='deleted'?{...u,personalEmail:pemail}:u));
        auditLog('Teacher updated','teachers',tid,`${name}: ${[...subjects,...shs].join(', ')}`);
        closeModal('modal-form');navigate('teachers');return;
      }
      const id='t'+Date.now().toString(36);
      const users=DB.get('users')||[];const email=schoolEmail(name,users);
      const t={id,name,spec,subjects,shs,dept,avail,note:v('tf-note'),branch,email};
      DB.push('teachers',t);
      const pw=SEC.randomPassword();const h=await SEC.hash(pw);
      const tu=makeTeacherUser(t,users);delete tu.password;tu.pwHash=h.hash;tu.pwSalt=h.salt;tu.mustChange=true;tu.pwSetAt=tu.createdAt=new Date().toISOString();tu.personalEmail=pemail;
      DB.push('users',tu);
      auditLog('Teacher added','teachers',id,`${name} (${spec||'teacher'}) — ${[...subjects,...shs].join(', ')}`);
      openForm('Teacher added',`<div class="alert-box alert-success"><p>✓ ${esc(name)} was added to ${esc(branch)}</p></div>
        <p style="margin:.75rem 0 .25rem">Give these sign-in details to the teacher${pemail?` (personal email on file: ${esc(pemail)})`:''}. They can change the password in My Profile.</p>
        <div class="sum-row"><span class="sum-label">School email (portal login)</span><span class="sum-val mono">${esc(email)}</span></div>
        <div class="sum-row"><span class="sum-label">Temporary password</span><span class="sum-val">${pw}</span></div>
        <p class="td-muted" style="font-size:12px;margin-top:.5rem">This password is shown only once and is not stored in readable form. The teacher must set a new password at first sign-in.</p>`,[['Done','btn-primary',"closeModal('modal-form');navigate('teachers')"]]);
    }
    function removeTeacher(tid){
      const t=teacherById(tid);if(!t)return;
      const ld=teacherLoad(tid);const adv=getSections().filter(s=>s.adviser===tid);
      if(!confirm(`Remove ${t.name}?${ld.classes?`\n\nThey have ${ld.classes} class meetings a week. Those periods will show "No teacher yet" until you regenerate or reassign.`:''}${adv.length?`\nThey advise ${adv.map(secLabel).join(', ')}; that section will need a new adviser.`:''}\n\nTheir sign-in will be deactivated.`))return;
      DB.set('timetables',getTimetables().map(tt=>({...tt,rows:tt.rows.map(r=>r.k==='sub'?{...r,c:r.c.map(c=>c&&c.t===tid?{...c,t:null}:c)}:r)})));
      DB.set('sections',getSections().map(s=>s.adviser===tid?{...s,adviser:null}:s));
      DB.set('sections',getSections().map(s=>{if(!s.teachers)return s;const m={...s.teachers};Object.keys(m).forEach(k=>{if(m[k]===tid)delete m[k]});return{...s,teachers:m}}));
      DB.delete('teachers',tid);
      DB.set('users',(DB.get('users')||[]).map(u=>u.teacherId===tid?{...u,status:'inactive'}:u));
      auditLog('Teacher removed','teachers',tid,t.name);
      navigate('teachers');
    }

    /* ═══════════════ SECTIONS ═══════════════ */
    function openSectionForm(sid,renameOnly){
      const s=sid?sectionById(sid):null;
      if(renameOnly){
        openForm('Rename section',`<div class="form-group"><label class="form-label" for="sec-name">New name for Grade ${s.grade} - ${esc(s.name)}</label><input class="form-input" id="sec-name" value="${esc(s.name)}" maxlength="40" autocomplete="off"></div><div id="sec-msg" role="alert"></div>`,
          [['Cancel','btn-outline',"closeModal('modal-form')"],['Rename','btn-primary',`saveSection(${sid},true)`]]);return;
      }
      const tlist=myTeachers();const g=s?s.grade:7;
      const adviserOpts=`<option value="">— Not set —</option>${tlist.map(t=>{const other=getSections().find(x=>x.adviser===t.id&&x.id!==sid);return`<option value="${t.id}" ${s&&s.adviser===t.id?'selected':''}>${esc(t.name)}${other?` (advises ${esc(secLabel(other))})`:''}</option>`}).join('')}`;
      openForm(s?'Edit section':'Add section',`
        <div class="form-row"><div class="form-group"><label class="form-label" for="sec-grade">Grade</label><select class="form-input" id="sec-grade" onchange="document.getElementById('sec-shs').hidden=this.value<11;document.getElementById('sec-jhs').hidden=this.value>=11">${[7,8,9,10,11,12].map(x=>`<option ${x==g?'selected':''}>${x}</option>`).join('')}</select></div>
        <div class="form-group"><label class="form-label" for="sec-name">Section name</label><input class="form-input" id="sec-name" value="${esc(s?s.name:'')}" maxlength="40" placeholder="e.g. Einstein"></div></div>
        <div class="form-row"><div class="form-group"><label class="form-label" for="sec-batch">Batch</label><select class="form-input" id="sec-batch"><option value="morning" ${!s||s.batch==='morning'?'selected':''}>Morning (6:00 AM start)</option><option value="afternoon" ${s&&s.batch==='afternoon'?'selected':''}>Afternoon (12:15 PM start)</option></select></div>
        <div class="form-group"><label class="form-label" for="sec-adviser">Homeroom adviser</label><select class="form-input" id="sec-adviser">${adviserOpts}</select></div></div>
        <div id="sec-shs" ${g<11?'hidden':''}><div class="form-group"><label class="form-label" for="sec-strand">Strand</label><input class="form-input" id="sec-strand" value="${esc(s&&s.strand||'')}" placeholder="e.g. STEM"></div></div>
        <div id="sec-jhs" ${g>=11?'hidden':''}><fieldset class="avail-set"><legend>Preferred subject teachers (the AI tries these first)</legend><div class="form-grid-2">${JHS_SUBJECTS.map(sub=>`<div class="form-group" style="margin:0"><label class="form-label" for="sec-t-${sub.replace(/\s/g,'')}">${esc(sub)}</label><select class="form-input" id="sec-t-${sub.replace(/\s/g,'')}" data-sub="${esc(sub)}"><option value="">Any qualified teacher</option>${tlist.filter(t=>(t.subjects||[]).includes(sub)).map(t=>`<option value="${t.id}" ${s&&s.teachers&&s.teachers[sub]===t.id?'selected':''}>${esc(t.name)}</option>`).join('')}</select></div>`).join('')}</div></fieldset></div>
        <div id="sec-msg" role="alert"></div>`,
        [['Cancel','btn-outline',"closeModal('modal-form')"],[s?'Save changes':'Add section','btn-primary',`saveSection(${sid||'null'})`]]);
    }
    function saveSection(sid,renameOnly){
      const msg=document.getElementById('sec-msg');const fail=t=>{msg.innerHTML=`<div class="alert-box alert-danger"><p>${t}</p></div>`};
      const name=document.getElementById('sec-name').value.trim().replace(/\s+/g,' ');
      const s=sid?sectionById(sid):null;
      const grade=renameOnly?s.grade:Number(document.getElementById('sec-grade').value);
      const branch=s?s.branch:(currentUser().branch==='All Branches'?'Patnubay':currentUser().branch);
      if(!name)return fail('Enter a section name.');
      if(getSections().some(x=>x.id!==sid&&x.branch===branch&&x.grade===grade&&x.name.toLowerCase()===name.toLowerCase()))return fail(`Grade ${grade} already has a section named ${esc(name)}.`);
      if(renameOnly){
        const old=s.name;DB.update('sections',sid,{name});
        DB.set('students',(DB.get('students')||[]).map(x=>x.sectionId===sid?{...x,section:name}:x));
        auditLog('Section renamed','sections',sid,`Grade ${grade}: ${old} → ${name}`);
        closeModal('modal-form');navigate(currentPage);return;
      }
      const adviser=document.getElementById('sec-adviser').value||null;
      const batch=document.getElementById('sec-batch').value;
      const teachers={};document.querySelectorAll('#modal-form [data-sub]').forEach(x=>{if(x.value)teachers[x.dataset.sub]=x.value});
      const level=levelOf(grade);
      if(adviser){const other=getSections().find(x=>x.adviser===adviser&&x.id!==sid);
        if(other&&!confirm(`${tName(adviser)} already advises ${secLabel(other)}. Move them to this section? ${secLabel(other)} will need a new adviser.`))return;
        if(other)DB.update('sections',other.id,{adviser:null});}
      const data={name,grade,level,batch,adviser,strand:level==='SHS'?document.getElementById('sec-strand').value.trim():undefined,teachers:level==='JHS'?teachers:undefined};
      if(s){
        const batchChanged=s.batch!==batch&&getTimetables().some(t=>t.sectionId===sid);
        DB.update('sections',sid,data);
        DB.set('students',(DB.get('students')||[]).map(x=>x.sectionId===sid?{...x,section:name}:x));
        if(batchChanged){DB.set('timetables',getTimetables().filter(t=>t.sectionId!==sid))}
        auditLog('Section updated','sections',sid,`${secLabel({grade,name})}${batchChanged?' (batch changed — program cleared, regenerate it)':''}`);
      } else {
        const id=getSections().reduce((m,x)=>Math.max(m,x.id),0)+1;
        DB.push('sections',{id,branch,...data});
        auditLog('Section added','sections',id,secLabel({grade,name}));
      }
      closeModal('modal-form');navigate(currentPage);
    }
    function sectionOptions(grade,selected,branch){
      const list=getSections().filter(s=>String(s.grade)===String(grade)&&(!branch||s.branch===branch));
      return list.length?list.map(s=>`<option value="${s.id}" ${String(selected)===String(s.id)?'selected':''}>${esc(s.name)}${s.strand?' ('+esc(s.strand)+')':''}</option>`).join(''):'<option value="">No sections for this grade yet</option>';
    }

    /* ═══════════════ generic form modal ═══════════════ */
    function openForm(title,body,buttons){
      document.getElementById('form-title').textContent=title;
      document.getElementById('form-body').innerHTML=body;
      document.getElementById('form-foot').innerHTML=buttons.map(([l,c,a])=>`<button type="button" class="${c}" onclick="${a}">${l}</button>`).join('');
      if(!document.getElementById('modal-form').classList.contains('open'))openModal('modal-form');
      else setTimeout(()=>{const f=document.querySelector('#modal-form input,#modal-form select,#modal-form button');f&&f.focus()},30);
    }

    /* ═══════════════ REAL-TIME REFRESH ═══════════════
       Any data change (this tab or another tab of this browser) redraws the open page without losing filters. */
    const LIVE_PAGES=new Set(['dashboard','collections','receivables','receipts','soa','vouchers','discounts','daily-cash','aging','audit','multi-branch','students','teachers','sections','timetable','requirements','user-mgmt']);
    let _liveTimer=null,_livePending=false,_lastNav=0;
    function onDataChange(){clearTimeout(_liveTimer);_liveTimer=setTimeout(liveRefresh,250)}
    function liveRefresh(force){
      if(!currentUser()||!currentPage)return;
      loadNotifications();updatePendingBadge();
      if(!force&&Date.now()-_lastNav<700){clearTimeout(_liveTimer);_liveTimer=setTimeout(liveRefresh,750-(Date.now()-_lastNav));return} /* page is still opening: retry right after */
      if(!LIVE_PAGES.has(currentPage))return;
      if(currentPage==='timetable'&&_ttDraft)return; /* never wipe an unsaved preview */
      const a=document.activeElement;
      if(document.querySelector('.modal-overlay.open')||(a&&a.closest&&a.closest('#main-content')&&a.matches('input,select,textarea'))){_livePending=true;return}
      _livePending=false;
      const keep=[...document.querySelectorAll('#main-content input[id],#main-content select[id]')].map(el=>[el.id,el.value]);
      const y=window.scrollY;
      const fn=PAGES[currentPage];if(!fn)return;
      fn();
      keep.forEach(([id,v])=>{const el=document.getElementById(id);if(el&&el.value!==v){el.value=v;el.dispatchEvent(new Event(el.tagName==='SELECT'?'change':'input',{bubbles:true}))}});
      window.scrollTo(0,y);a11yPass();stampLive();
    }
    function stampLive(){const p=document.getElementById('live-pill');if(p){p.title='Updated '+new Date().toLocaleTimeString('en-PH');p.classList.remove('pulse');void p.offsetWidth;p.classList.add('pulse')}}
    window.addEventListener('storage',e=>{if(e.key&&e.key.startsWith('mtcgs_'))onDataChange()});
    document.addEventListener('focusout',()=>{if(_livePending)setTimeout(()=>{if(_livePending)liveRefresh(true)},400)});
    setInterval(()=>{if(currentUser()&&currentPage==='dashboard')liveRefresh(true)},30000);

    /* ── MISC ACTIONS ── */
    let _chartMode='monthly';
    /* ── Charts (inline SVG). Colours checked with the dataviz palette validator against white:
       purple vs gold separate under every colour-vision type; the aging ramp runs light → dark with age. ── */
    const CH_COL={collected:'#7A3FAE',outstanding:'#B8871F',cash:'#B8871F',gcash:'#7A3FAE',bank:'#2d7a4f',single:'#7A3FAE',aging:['#e8928c','#d0625b','#b23a34','#8a2222']};
    const kPeso=v=>v>=1e6?'₱'+ +(v/1e6).toFixed(1)+'M':v>=1000?'₱'+ +(v/1000).toFixed(v>=1e4?0:1)+'k':'₱'+Math.round(v);
    const niceMax=v=>{const p=Math.pow(10,Math.floor(Math.log10(v)));return[1,2,2.5,5,10].map(m=>m*p).find(n=>n>=v)};
    const barPath=(x,y,w,base)=>{const r=Math.min(4,w/2,base-y);return`M${x},${base}V${y+r}Q${x},${y} ${x+r},${y}H${x+w-r}Q${x+w},${y} ${x+w},${y+r}V${base}Z`};
    const chartLegend=series=>series.length<2?'':`<div class="chart-legend">${series.map(s=>`<span><i style="background:${s.color}"></i>${esc(s.name)}</span>`).join('')}</div>`;
    function chartTable(cap,head,rows){return`<details class="chart-table"><summary>Show as table</summary><div class="table-scroll"><table class="data-table"><caption class="sr-only">${esc(cap)}</caption><thead><tr>${head.map((h,i)=>`<th scope="col"${i?' class="n"':''}>${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows.map(r=>`<tr>${r.map((c,i)=>i?`<td class="n">${c}</td>`:`<th scope="row">${esc(c)}</th>`).join('')}</tr>`).join('')}</tbody></table></div></details>`}
    /* groups: [{label,vals:[number|null…],color?,tip?}], one bar per series, 2px apart; null = no data yet (future month) */
    function barsSVG(groups,series,label){
      const W=600,H=210,L=50,B=26,T=10,pw=W-L-6,ph=H-B-T,base=T+ph,n=series.length;
      const max=niceMax(Math.max(1000,...groups.flatMap(g=>g.vals.map(v=>v||0))));
      const gw=pw/groups.length,bw=Math.min(n>1?22:44,(gw*.72-2*(n-1))/n),gx=(gw-(bw*n+2*(n-1)))/2,y=v=>base-v/max*ph;
      const grid=[0,.5,1].map(f=>`<line x1="${L}" x2="${W-6}" y1="${y(max*f)}" y2="${y(max*f)}" stroke="rgba(62,21,104,${f?.1:.35})"/><text x="${L-6}" y="${y(max*f)+4}" text-anchor="end" font-size="11">${kPeso(max*f)}</text>`).join('');
      const bars=groups.map((g,i)=>g.vals.map((v,j)=>!v?'':`<path class="mark" fill="${g.color||series[j].color}" d="${barPath(L+i*gw+gx+j*(bw+2),y(v),bw,base)}"><title>${esc(g.label)} · ${esc(series[j].name)}: ${peso(v)}${g.tip?' · '+esc(g.tip):''}</title></path>`).join('')+`<text x="${L+i*gw+gw/2}" y="${H-8}" text-anchor="middle" font-size="11">${esc(g.label)}</text>`).join('');
      return`${chartLegend(series)}<svg class="chart-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(label)}. The figures are also listed in a table.">${grid}${bars}</svg>`;
    }
    function donutSVG(parts,label){
      const tot=parts.reduce((t,p)=>t+p.v,0),r=52,C=2*Math.PI*r,live=parts.filter(p=>p.v>0);let off=0;
      const segs=!tot?`<circle r="${r}" cx="70" cy="70" fill="none" style="stroke:var(--cream-mid)" stroke-width="22"/>`:live.map(p=>{const len=p.v/tot*C,s=`<circle class="mark" r="${r}" cx="70" cy="70" fill="none" stroke="${p.color}" stroke-width="22" stroke-dasharray="${Math.max(.5,len-(live.length>1?2:0))} ${C}" stroke-dashoffset="${-off}" transform="rotate(-90 70 70)"><title>${esc(p.name)}: ${peso(p.v)} (${Math.round(p.v/tot*100)}%)</title></circle>`;off+=len;return s}).join('');
      return`<svg viewBox="0 0 140 140" role="img" aria-label="${esc(label)}: ${parts.map(p=>`${p.name} ${peso(p.v)}`).join(', ')}">${segs}<text x="70" y="66" text-anchor="middle" font-size="10" style="fill:var(--text-3)">Total</text><text x="70" y="83" text-anchor="middle" font-size="15" font-weight="700" style="fill:var(--navy)">${kPeso(tot)}</text></svg>`;
    }
    /* chs: {cash|gcash|bank:{amount,count}} as cashTotals() returns */
    function channelDonut(chs,label){
      const parts=[['cash','Cash'],['gcash','GCash'],['bank','Bank transfer']].map(([k,name])=>({name,v:chs[k].amount,c:chs[k].count,color:CH_COL[k]})),tot=parts.reduce((t,p)=>t+p.v,0);
      return`<div class="donut-wrap">${donutSVG(parts,label)}<div>${parts.map(p=>`<div class="breakdown-item"><div class="bd-dot" style="background:${p.color}"></div><div class="bd-label">${p.name} · ${p.c} payment${p.c===1?'':'s'}</div><div class="bd-val">${peso(p.v)}</div><div class="bd-pct">${tot?Math.round(p.v/tot*100):0}%</div></div>`).join('')}</div></div>`;
    }
    /* Per S.Y. month: verified collections, and what families still owed at month end (current fees; enrolled students only) */
    function collectionSeries(){
      const st=getStudents().filter(inMyBranch),pays=(DB.get('payments')||[]).filter(inMyBranch).filter(countedPay),refs=getRefunds().filter(r=>r.status==='released');
      const byS={},rbS={};pays.forEach(p=>(byS[p.studentId]=byS[p.studentId]||[]).push(p));refs.forEach(r=>(rbS[r.studentId]=rbS[r.studentId]||[]).push(r));
      const nets=st.map(s=>({id:s.id,net:ledger(s,[],[]).net,from:(s.enrolledAt||'').slice(0,10)}));
      const y0=Number(SY_KEY.slice(0,4)),names=['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'],nowKey=localDate().slice(0,7);
      return Array.from({length:12},(_,i)=>{const m=(5+i)%12,key=`${y0+(5+i>=12?1:0)}-${String(m+1).padStart(2,'0')}`,end=key+'-31';
        if(key>nowKey)return{label:names[m],key,collected:null,outstanding:null};
        const collected=pays.filter(p=>p.date.startsWith(key)).reduce((t,p)=>t+p.amount,0);
        const outstanding=nets.filter(x=>!x.from||x.from<=end).reduce((t,x)=>{const paid=(byS[x.id]||[]).filter(p=>p.date<=end).reduce((a,p)=>a+p.amount,0),rf=(rbS[x.id]||[]).filter(r=>(r.releaseDate||'')<=end).reduce((a,r)=>a+r.amount,0);return t+Math.max(0,x.net-(paid-rf))},0);
        return{label:names[m],key,collected,outstanding};
      });
    }
    function collectionsChart(){
      const M=collectionSeries(),q=_chartMode==='quarterly';
      /* self-check: this month's outstanding must equal the Outstanding Receivables tile (stored balances); a mismatch logs to the console */
      const cur=M.find(m=>m.key===localDate().slice(0,7)),tile=getStudents().filter(inMyBranch).reduce((t,s)=>t+Math.max(0,s.balance||0),0);
      if(cur)console.assert(Math.abs(cur.outstanding-tile)<0.01,`Collections chart: ${cur.label} outstanding ${cur.outstanding} ≠ receivables tile ${tile}`);
      const G=q?[0,1,2,3].map(i=>{const seen=M.slice(i*3,i*3+3).filter(m=>m.collected!=null);return{label:['Jun–Aug','Sep–Nov','Dec–Feb','Mar–May'][i],vals:seen.length?[seen.reduce((t,m)=>t+m.collected,0),seen[seen.length-1].outstanding]:[null,null]}}):M.map(m=>({label:m.label,vals:[m.collected,m.outstanding]}));
      const show=v=>v==null?'—':peso(v);
      return barsSVG(G,[{name:'Collected',color:CH_COL.collected},{name:'Outstanding at period end',color:CH_COL.outstanding}],`Collected versus outstanding receivables by ${q?'quarter':'month'}, S.Y. ${SY}`)
        +chartTable(`Collected and outstanding by ${q?'quarter':'month'}`,[q?'Quarter':'Month','Collected','Outstanding'],G.map(g=>[g.label,show(g.vals[0]),show(g.vals[1])]))
        +'<p class="field-hint">Outstanding = what families still owed at the end of each period, at current fees. Months still to come stay empty.</p>';
    }
    /* Two panels, never one dual-axis chart: head count and collection rate have different scales */
    function gradeStrandHTML(){
      const st=getStudents().filter(inMyBranch);if(!st.length)return'<p class="td-muted">No students yet.</p>';
      const byS={},rbS={};(DB.get('payments')||[]).forEach(p=>(byS[p.studentId]=byS[p.studentId]||[]).push(p));getRefunds().forEach(r=>(rbS[r.studentId]=rbS[r.studentId]||[]).push(r));
      const roll=(keys,kf,lab)=>keys.map(k=>{const g=st.filter(s=>kf(s)===k);let net=0,got=0;g.forEach(s=>{const L=ledger(s,byS[s.id]||[],rbS[s.id]||[]);net+=L.net;got+=L.paid-L.refunded});return{label:lab(k),n:g.length,got,net,rate:net?Math.min(100,Math.round(got/net*100)):0}}).filter(r=>r.n);
      const grades=roll(['7','8','9','10','11','12'],s=>String(s.grade),k=>'Grade '+k);
      const strands=roll([...new Set(st.map(s=>s.strand).filter(x=>x&&x!=='JHS'))].sort(),s=>s.strand,k=>k);
      const bars=(rows,val,txt,tip)=>`<div class="hbar-grid">${rows.map(r=>`<div>${esc(r.label)}</div><div class="hbar-track" title="${esc(tip(r))}"><div class="hbar-fill" style="width:${val(r)}%;background:${CH_COL.single}"></div><span class="hbar-val">${txt(r)}</span></div>`).join('')}</div>`;
      const panel=(title,rows)=>{const mx=Math.max(1,...rows.map(r=>r.n));return`<h3 class="hbar-title">${title}</h3><div class="hbar-panels">
        <div><div class="td-muted" style="font-size:12.5px;margin-bottom:.35rem">Students enrolled</div>${bars(rows,r=>r.n/mx*100,r=>r.n,r=>`${r.label}: ${r.n} students`)}</div>
        <div><div class="td-muted" style="font-size:12.5px;margin-bottom:.35rem">Collected, % of net fees</div>${bars(rows,r=>r.rate,r=>r.rate+'%',r=>`${r.label}: ${peso(r.got)} of ${peso(r.net)}`)}</div></div>`};
      return panel('By grade level',grades)+(strands.length?'<div style="height:1rem"></div>'+panel('By SHS strand',strands):'')
        +chartTable('Enrollment and collection by grade and strand',['Group','Students','Collected','Net fees','Rate'],grades.concat(strands).map(r=>[r.label,r.n,peso(r.got),peso(r.net),r.rate+'%']));
    }
    function exportCSV(){
      const students=DB.get('students')||[];
      downloadCSV('MTCGS_Students.csv',[['LRN','Name','Grade','Section','Strand','Balance','Voucher']].concat(students.map(s=>[s.lrn,`${s.lname}, ${s.fname}`,s.grade,s.section,s.strand,s.balance,s.voucher||''])));
    }
    function forgotPassword(){
      openForm('Forgot your password?','<p>For your security, passwords are reset by the school, not by email.</p><p style="margin-top:.5rem">Ask your Branch Head to reset it from <strong>User Management</strong>. They will give you a temporary password that you can change in <strong>My Profile</strong>.</p>',[['OK','btn-primary',"closeModal('modal-form')"]]);
    }
    function loadPendingUsers(){
      const pending=myPendingUsers();
      const body=document.getElementById('modal-users-body');if(!body)return;
      if(!pending.length){body.innerHTML='<div style="padding:1rem;text-align:center;color:var(--text-3)">No pending registrations.</div>';return}
      /* 3 columns so Approve/Reject stay in view in a narrow window; .dt stacks the rows as cards on phones */
      body.innerHTML=`<div class="dt"><table class="data-table"><thead><tr><th>Request</th><th>Branch</th><th>Action</th></tr></thead>
      <tbody>${pending.map(u=>`<tr><td data-label="Request"><div><div class="td-bold">${esc(u.fname)} ${esc(u.lname)} <span class="badge bg-navy">${esc(ROLE_LABELS[u.role]||u.role)}</span></div><div class="td-muted" style="overflow-wrap:anywhere">${esc(u.email)}</div><div class="td-muted">Requested ${esc(u.ts)}</div></div></td>
      <td data-label="Branch"><select class="form-input input-compact pending-branch" aria-label="Branch for ${esc(u.fname)} ${esc(u.lname)}" onchange="movePendingUser(${u.id},this.value)">${branchNames().map(b=>`<option ${b===u.branch?'selected':''}>${esc(b)}</option>`).join('')}</select></td>
      <td><div class="row-actions"><button class="btn-primary btn-sm" onclick="approveUser(${u.id})">Approve</button><button class="btn-danger btn-sm" onclick="rejectUser(${u.id})">Reject</button></div></td></tr>`).join('')}</tbody></table></div>`;
    }
    const branchNames=()=>[...new Set((DB.get('users')||[]).map(u=>u.branch).filter(b=>b&&b!=='All Branches'))].sort();
    /* a request filed under the wrong branch is handed to that branch's Branch Head */
    function movePendingUser(pid,branch){
      const u=myPendingUsers().find(x=>x.id===pid);
      if(u&&branch!==u.branch&&confirm(`Send ${u.fname} ${u.lname}'s request to the ${branch} Branch Head?`)){
        DB.tx(()=>{DB.update('pending_users',pid,{branch});auditLog('Registration moved','pending_users',pid,`${u.fname} ${u.lname} (${ROLE_LABELS[u.role]||u.role}) moved from ${u.branch} to ${branch}`)});
        notifyBranchHead(branch,`New registration request: ${u.fname} ${u.lname} (${ROLE_LABELS[u.role]||u.role}), sent from ${u.branch}`);
        toast(`Sent to the ${branch} Branch Head.`);
      }
      loadPendingUsers();
    }
    function rejectUser(pid){if(!myPendingUsers().some(x=>x.id===pid)||!confirm('Reject this registration request?'))return;DB.delete('pending_users',pid);loadPendingUsers()}

    /* ═══════════════ FINANCE LEDGER ═══════════════
       A student's balance is never typed in. It is always:
         gross fees − discount − APPROVED voucher − verified payments + refunds already released
       Negative means the school owes the family money: that excess becomes one refund record. */
    const FEES={JHS:{tuition:38000,misc:3500},SHS:{tuition:45000,misc:3500}};
    const VOUCHER_AMT={ESC:18500,SHS:22400};
    const VOUCHER_GROUNDS=['Public School Completer','ESC Grantee Certificate','QVR / Qualified Voucher Recipient','SHS Voucher Program Certificate'];
    const DISCOUNT_AMT={none:0,sibling:5000,alumni:3000,employee:6000,honor:2000};
    const feesFor=g=>({...FEES[levelOf(g)]});
    const getStudents=()=>DB.get('students')||[];
    const studentById=id=>getStudents().find(s=>s.id===id);
    const getRefunds=()=>DB.get('refunds')||[];
    function ledger(s,pays,refunds){
      pays=pays||(DB.get('payments')||[]).filter(p=>p.studentId===s.id);
      refunds=refunds||getRefunds().filter(r=>r.studentId===s.id);
      const fees=s.fees||feesFor(s.grade);
      const gross=fees.tuition+fees.misc;
      const discount=Math.min(gross,DISCOUNT_AMT[s.discount||'none']||0);
      const vAmt=s.voucher?(s.voucherAmt||VOUCHER_AMT[s.voucher]||0):0;
      const voucher=s.voucherStatus==='approved'?Math.min(vAmt,gross-discount):0;
      const net=Math.max(0,gross-discount-voucher);
      const paid=pays.filter(countedPay).reduce((t,p)=>t+p.amount,0);
      const pendingPay=pays.filter(p=>p.status==='pending').reduce((t,p)=>t+p.amount,0);
      const refunded=refunds.filter(r=>r.status==='released').reduce((t,r)=>t+r.amount,0);
      const raw=net-(paid-refunded);
      return{fees,gross,discount,voucher,voucherPending:s.voucher&&s.voucherStatus==='pending'?vAmt:0,net,paid,pendingPay,refunded,balance:Math.max(0,raw),excess:Math.max(0,-raw)};
    }
    /* Stores the derived numbers and keeps exactly one open refund record in step with the excess */
    function recomputeStudent(sid,reason){
      const s=studentById(sid);if(!s)return null;
      const L=ledger(s);
      DB.update('students',sid,{balance:L.balance,excess:L.excess,netFee:L.net});
      const open=getRefunds().find(r=>r.studentId===sid&&r.status==='eligible');
      if(L.excess>0){
        if(!open){
          const r={id:DB.nextId('refunds'),studentId:sid,studentName:`${s.lname}, ${s.fname}`,guardianId:s.guardianId||null,amount:L.excess,status:'eligible',reason:reason||'Payments exceed the adjusted fees',createdAt:new Date().toISOString(),createdBy:currentUser()?`${currentUser().fname} ${currentUser().lname}`:'System',history:[]};
          DB.push('refunds',r);
          auditLog('Refund eligibility recorded','refunds',r.id,`${s.fname} ${s.lname}: excess payment ${peso(L.excess)} (${r.reason})`);
        }else if(open.amount!==L.excess){
          DB.update('refunds',open.id,{amount:L.excess,history:(open.history||[]).concat({at:new Date().toISOString(),from:open.amount,to:L.excess,reason:reason||''})});
          auditLog('Refund amount updated','refunds',open.id,`${s.fname} ${s.lname}: ${peso(open.amount)} → ${peso(L.excess)}`);
        }
      }else if(open){
        DB.update('refunds',open.id,{status:'cancelled',cancelledAt:new Date().toISOString(),cancelReason:reason||'No longer in excess'});
        auditLog('Refund eligibility cancelled','refunds',open.id,`${s.fname} ${s.lname}: no excess payment remains`);
      }
      return L;
    }
    function recordAdjustment(s,kind,before,after,note){
      DB.push('fee_adjustments',{id:DB.nextId('fee_adjustments'),studentId:s.id,studentName:`${s.lname}, ${s.fname}`,kind,before,after,note:note||'',by:currentUser()?`${currentUser().fname} ${currentUser().lname}`:'System',at:new Date().toISOString()});
    }
    const pStatus=p=>p.status==='void'?'void':p.status==='pending'?'pending':'verified';
    const statusKey=s=>s.excess>0?'excess':s.balance<=0?'paid':s.balance>10000?'overdue':'pending';
    function acctBadge(s){const k=statusKey(s);return k==='excess'?'<span class="badge bg-blue">Excess payment</span>':statusBadge(s.balance)}

    /* ── Vouchers: the Branch Head approves; approval recalculates fees and can create a refund ── */
    function approveVoucher(sid){
      if(currentUser().role!=='branch'){toast('Only the Branch Head can approve vouchers.','error');return}
      const s=studentById(sid);if(!s||!s.voucher)return;
      const before=ledger(s);
      const vAmt=s.voucherAmt||VOUCHER_AMT[s.voucher];
      if(!confirm(`Approve the ${s.voucher} voucher (${peso(vAmt)}) for ${s.fname} ${s.lname}?\nGround: ${s.voucherGround||'not recorded'}${s.voucherProof?' (proof on file)':' (no proof on file)'}\n\nTuition due goes from ${peso(before.net)} to ${peso(Math.max(0,before.net-vAmt))}.${before.paid-before.refunded>Math.max(0,before.net-vAmt)?`\nPayments so far (${peso(before.paid-before.refunded)}) will be more than the new fees, so the difference becomes a refund the guardian can claim.`:''}`))return;
      try{DB.tx(()=>{
        DB.update('students',sid,{voucherStatus:'approved',voucherAmt:vAmt,voucherApprovedBy:`${currentUser().fname} ${currentUser().lname}`,voucherApprovedAt:new Date().toISOString()});
        const after=recomputeStudent(sid,`${s.voucher} voucher approved after payment`);
        recordAdjustment(s,'Voucher approved',{net:before.net,balance:before.balance,excess:before.excess},{net:after.net,balance:after.balance,excess:after.excess},`${s.voucher} voucher ${peso(vAmt)}`);
        auditLog('Voucher approved','students',sid,`${s.voucher} voucher (${peso(vAmt)}) approved for ${s.fname} ${s.lname}; fees ${peso(before.net)} → ${peso(after.net)}${after.excess?`; excess ${peso(after.excess)} refundable`:''}`);
        if(after.excess)toast(`Approved. ${s.fname} has an excess payment of ${peso(after.excess)}; the guardian will see a refund reminder.`);else toast(`Voucher approved. New balance: ${peso(after.balance)}.`);
      })}catch(e){toast('Approval failed and nothing was changed: '+e.message,'error')}
      if(currentPage)navigate(currentPage);
    }
    function rejectVoucher(sid){
      if(currentUser().role!=='branch')return;
      const s=studentById(sid);if(!s)return;
      const why=prompt(`Reason for rejecting the ${s.voucher} voucher of ${s.fname} ${s.lname}:`,'Documents incomplete');if(why===null)return;
      DB.tx(()=>{const before=ledger(s);DB.update('students',sid,{voucherStatus:'rejected',voucherRejectReason:why});const after=recomputeStudent(sid,'Voucher rejected');
        recordAdjustment(s,'Voucher rejected',{net:before.net,balance:before.balance},{net:after.net,balance:after.balance},why);
        auditLog('Voucher rejected','students',sid,`${s.voucher} voucher rejected for ${s.fname} ${s.lname}: ${why}`)});
      navigate(currentPage);
    }
    const verifyVoucher=approveVoucher;
    function assignVoucher(sid){
      const s=studentById(sid);if(!s)return;const type=levelOf(s.grade)==='SHS'?'SHS':'ESC';
      openForm('Voucher application',`<p>${esc(s.fname)} ${esc(s.lname)} is in Grade ${s.grade}, so the applicable voucher is the <strong>${type==='SHS'?'SHS Government Voucher':'ESC grant'}</strong> worth ${peso(VOUCHER_AMT[type])}.</p><p class="td-muted" style="margin-top:.5rem">It is recorded as pending. Fees change only after the Branch Head approves it.</p>
        <div class="form-group" style="margin-top:.85rem"><label class="form-label req" for="vg-ground">Eligibility ground</label><select class="form-input" id="vg-ground" required><option value="">Select ground…</option>${VOUCHER_GROUNDS.map(g=>`<option>${esc(g)}</option>`).join('')}</select></div>
        <div class="form-group"><label class="form-label req" for="vg-proof">Proof / certificate</label><input class="form-input" type="file" id="vg-proof" required accept=".jpg,.jpeg,.png,.webp,.pdf,image/jpeg,image/png,image/webp,application/pdf" aria-describedby="vg-hint"><div class="field-hint" id="vg-hint">JPG, PNG, WEBP or PDF up to 5 MB.</div></div>`,
        [['Cancel','btn-outline',"closeModal('modal-form')"],['Record application','btn-primary',`doAssignVoucher(${sid},'${type}')`]]);
    }
    async function doAssignVoucher(sid,type){
      const g=document.getElementById('vg-ground')?.value,f=document.getElementById('vg-proof')?.files[0];
      if(!VOUCHER_GROUNDS.includes(g)){toast('Choose the eligibility ground for the voucher.','error');return}
      if(!f){toast('Upload the proof or certificate for the voucher.','error');return}
      let proof;try{proof=await storeUpload(f,{studentId:sid,req:'voucher-proof'})}catch(err){toast(err.message,'error');return}
      const old=studentById(sid)?.voucherProof;if(old&&old.id)FILES.del(old.id).catch(()=>{});
      DB.update('students',sid,{voucher:type,voucherAmt:VOUCHER_AMT[type],voucherStatus:'pending',voucherGround:g,voucherProof:proof,voucherAppliedAt:new Date().toISOString()});recomputeStudent(sid);
      auditLog('Voucher application recorded','students',sid,`${type} voucher (${g}) pending Branch Head approval`);
      closeModal('modal-form');toast('Voucher application recorded as pending.');navigate(currentPage||'vouchers');
    }
    function releaseRefund(rid){
      if(!['finance','branch'].includes(currentUser().role)){toast('Only Finance or the Branch Head can release refunds.','error');return}
      const r=getRefunds().find(x=>x.id===rid);if(!r||r.status!=='eligible')return;
      openForm('Release refund',`<p>Release <strong>${peso(r.amount)}</strong> to the guardian of ${esc(r.studentName)}?</p>
        <div class="form-group" style="margin-top:.75rem"><label class="form-label" for="rf-ch">Paid out by</label><select class="form-input" id="rf-ch"><option value="cash">Cash</option><option value="gcash">GCash</option><option value="bank">Bank transfer</option></select></div>
        <div class="form-group"><label class="form-label" for="rf-ref">Reference / acknowledgement no.</label><input class="form-input" id="rf-ref" maxlength="40"></div>`,
        [['Cancel','btn-outline',"closeModal('modal-form')"],['Confirm release','btn-primary',`doReleaseRefund(${rid})`]]);
    }
    function doReleaseRefund(rid){
      const r=getRefunds().find(x=>x.id===rid);if(!r||r.status!=='eligible')return;
      const ch=document.getElementById('rf-ch').value,ref=document.getElementById('rf-ref').value.trim();
      if(ch!=='cash'&&ref.length<4){toast('Enter the GCash or bank reference number.','error');return}
      DB.tx(()=>{DB.update('refunds',rid,{status:'released',releasedAt:new Date().toISOString(),releaseDate:localDate(),channel:ch,ref,releasedBy:`${currentUser().fname} ${currentUser().lname}`,branch:(studentById(r.studentId)||{}).branch});
        recomputeStudent(r.studentId,'Refund released');
        auditLog('Refund released','refunds',rid,`${peso(r.amount)} refunded for ${r.studentName} via ${CHANNEL_LABEL[ch]}`)});
      closeModal('modal-form');toast('Refund recorded as released.');navigate(currentPage);
    }

    /* ── Payments ── */
    /* true when a GCash / bank reference number is already on a payment of any student */
    function refLogged(ref){return (DB.get('payments')||[]).some(p=>p.ref&&p.ref.toLowerCase()===ref.toLowerCase())}
    /* shared by the payment dialog (payment-form.js) and the enrollment wizard */
    /* verifiedBy: set when a payment processor already confirmed the money (GCash QR via PayMongo) */
    function postPayment({sid,amount,channel,type,notes,ref,verifiedBy}){
      const s=studentById(sid);
      const prior=(DB.get('payments')||[]).filter(p=>p.studentId===sid&&p.status!=='void');
      const status=channel==='cash'||verifiedBy?'verified':'pending';
      const orNum=`${new Date().getFullYear()}-${String(DB.nextId('payments')).padStart(5,'0')}`;
      const payment={id:DB.nextId('payments'),studentId:sid,studentName:`${s.lname}, ${s.fname}`,amount,channel,type,orNum,date:localDate(),ts:new Date().toISOString(),notes:notes||'',ref:channel==='cash'?'':ref,status,branch:s.branch,byId:currentUser().id,by:`${currentUser().fname} ${currentUser().lname}`,firstEnrollment:prior.length===0,...(verifiedBy?{verifiedBy,verifiedAt:new Date().toISOString()}:{})};
      DB.tx(()=>{DB.push('payments',payment);recomputeStudent(sid,'Payment exceeds fees');
        auditLog('Payment posted','payments',payment.id,`OR ${orNum} - ${peso(amount)} (${CHANNEL_LABEL[channel]}) - ${s.fname} ${s.lname}`)});
      return payment.id;
    }
    function verifyPayment(pid){
      if(!['finance','branch'].includes(currentUser().role))return;
      const p=(DB.get('payments')||[]).find(x=>x.id===pid);if(!p||p.status!=='pending'||p.byId===currentUser().id)return;
      if(!confirm(`Confirm that ${peso(p.amount)} (${CHANNEL_LABEL[p.channel]}, ref ${p.ref}) was received?`))return;
      DB.tx(()=>{DB.update('payments',pid,{status:'verified',verifiedBy:`${currentUser().fname} ${currentUser().lname}`,verifiedAt:new Date().toISOString()});
        recomputeStudent(p.studentId,'Payment exceeds fees');
        auditLog('Payment verified','payments',pid,`${peso(p.amount)} ref ${p.ref} verified by ${currentUser().fname} ${currentUser().lname}`)});
      toast('Payment verified.');navigate(currentPage);
    }
    function voidOR(pid){
      const p=(DB.get('payments')||[]).find(x=>x.id===pid);if(!p||p.status==='void')return;
      if(!confirm(`Void OR #${p.orNum} for ${peso(p.amount)}?${countedPay(p)?' The amount will be added back to the student\'s balance.':''} This is logged in the audit trail and cannot be undone.`))return;
      DB.tx(()=>{DB.update('payments',pid,{status:'void',voidedBy:`${currentUser().fname} ${currentUser().lname}`,voidedAt:new Date().toISOString()});
        recomputeStudent(p.studentId,'Payment voided');
        auditLog('OR voided','payments',pid,`OR #${p.orNum} (${peso(p.amount)}, ${p.studentName}) voided by ${currentUser().fname} ${currentUser().lname}`)});
      toast('Receipt voided.');if(currentPage)navigate(currentPage);
    }
    function exportPayments(){
      const rows=[['OR #','Student','Amount','Channel','Reference','Status','Type','Date','Recorded by']].concat((DB.get('payments')||[]).filter(inMyBranch).map(p=>[p.orNum,p.studentName,p.amount,CHANNEL_LABEL[p.channel],p.ref||'',pStatus(p),p.type,p.date,p.by]));
      downloadCSV('mtcgs-collections.csv',rows);auditLog('Report downloaded','payments',0,'Collections CSV');
    }

    /* ── Receipts ── */
    function pesoWords(n){
      const o=['','one','two','three','four','five','six','seven','eight','nine','ten','eleven','twelve','thirteen','fourteen','fifteen','sixteen','seventeen','eighteen','nineteen'];
      const t=['','','twenty','thirty','forty','fifty','sixty','seventy','eighty','ninety'];
      const h=x=>x<20?o[x]:x<100?t[Math.floor(x/10)]+(x%10?'-'+o[x%10]:''):o[Math.floor(x/100)]+' hundred'+(x%100?' '+h(x%100):'');
      const w=x=>x===0?'zero':[[1e6,'million'],[1e3,'thousand'],[1,'']].reduce((acc,[d,l])=>{const q=Math.floor(x/d)%1000;return q?acc+(acc?' ':'')+h(q)+(l?' '+l:''):acc},'');
      const whole=Math.floor(n),c=Math.round((n-whole)*100);
      const s=w(whole)+' pesos'+(c?' and '+w(c)+' centavos':'')+' only';return s.charAt(0).toUpperCase()+s.slice(1);
    }
    const isFirstEnrollmentReceipt=p=>!!p.firstEnrollment&&p.status!=='void';
    function receiptHTML(p){
      const s=studentById(p.studentId)||{};const sec=sectionById(s.sectionId);const g=s.guardianId?(DB.get('users')||[]).find(u=>u.id===s.guardianId):null;
      return docHead('OFFICIAL RECEIPT',`OR No. <strong>${esc(p.orNum)}</strong><br>Date: ${esc(p.date)}`)+`
        <div class="kv"><div><span>Received from</span><strong>${esc(g?g.fname+' '+g.lname:p.studentName)}</strong></div><div><span>Student</span><strong>${esc(p.studentName)}</strong></div>
        <div><span>LRN</span><span>${esc(s.lrn||'')}</span></div><div><span>Grade / section</span><span>${s.grade?`Grade ${s.grade}${sec?' - '+esc(sec.name):''}`:''}</span></div></div>
        <table><thead><tr><th>Particulars</th><th class="n">Amount</th></tr></thead><tbody>
          <tr><td>${esc({tuition:'Tuition fee',misc:'Miscellaneous fees',enrollment:'Upon-enrollment fee'}[p.type]||p.type)}${p.notes?` — ${esc(p.notes)}`:''}</td><td class="n">${peso(p.amount)}</td></tr>
          <tr class="tot"><td>TOTAL AMOUNT RECEIVED</td><td class="n">${peso(p.amount)}</td></tr></tbody></table>
        <p style="margin:2pt 0 8pt"><em>${esc(pesoWords(p.amount))}</em></p>
        <div class="kv"><div><span>Payment channel</span><span>${esc(CHANNEL_LABEL[p.channel]||p.channel)}</span></div><div><span>Reference no.</span><span>${esc(p.ref||'—')}</span></div>
        <div><span>Status</span><span>${p.status==='void'?'VOIDED':p.status==='pending'?'Pending verification':'Verified'}</span></div><div><span>Balance after this payment</span><span>${peso(s.balance||0)}</span></div></div>
        <div class="sig"><div>${esc(p.by)}<br>Cashier / authorized representative</div><div>Received by (payor)</div></div>
        <p class="note">This receipt is computer-generated by the MTCGS system. Keep it for your records.</p>`;
    }
    function showOR(pid){
      const p=(DB.get('payments')||[]).find(x=>x.id===pid);if(!p)return;
      document.getElementById('or-content').innerHTML=`<div class="receipt-screen${isFirstEnrollmentReceipt(p)?' has-wm':''}">${isFirstEnrollmentReceipt(p)?'<div class="screen-wm" aria-hidden="true">ENROLLED</div>':''}${receiptHTML(p)}</div>`;
      document.getElementById('or-print').onclick=()=>printReceipt(pid);
      openModal('modal-or');
    }
    function printReceipt(pid){
      const p=(DB.get('payments')||[]).find(x=>x.id===pid);if(!p)return;
      printDoc(`OR ${p.orNum}`,receiptHTML(p),{watermark:isFirstEnrollmentReceipt(p)?'ENROLLED':null});
      auditLog('Receipt printed','payments',pid,`OR #${p.orNum}`);
    }
    function soaPeriods(){const y=Number(SY_KEY.slice(0,4)),d=(yy,m)=>`${yy}-${String(m).padStart(2,'0')}-01`;
      return[['sy',`Whole school year (S.Y. ${SY})`,'',''],['q1','1st quarter · June–August',d(y,6),d(y,9)],['q2','2nd quarter · September–November',d(y,9),d(y,12)],['q3','3rd quarter · December–February',d(y,12),d(y+1,3)],['q4','4th quarter · March–May',d(y+1,3),d(y+1,6)]]}
    const longDate=x=>new Date(x+(String(x).length===10?'T00:00:00':'')).toLocaleDateString('en-PH',{year:'numeric',month:'long',day:'numeric'});
    /* o: {period, due, remarks} from the SOA generator; the balance is always the whole-year position as of today */
    function soaHTML(s,o={}){
      const P=soaPeriods().find(p=>p[0]===o.period)||soaPeriods()[0],inP=p=>!P[2]||(p.date>=P[2]&&p.date<P[3]);
      const L=ledger(s);const sec=sectionById(s.sectionId);const pays=(DB.get('payments')||[]).filter(p=>p.studentId===s.id).filter(inP);const refs=getRefunds().filter(r=>r.studentId===s.id&&r.status!=='cancelled');
      return docHead('STATEMENT OF ACCOUNT',`As of ${esc(longDate(new Date().toISOString()))}<br>${esc(P[1])}${o.due?`<br>Due ${esc(longDate(o.due))}`:''}`)+`
        <div class="kv"><div><span>Student</span><strong>${esc(s.lname)}, ${esc(s.fname)}</strong></div><div><span>LRN</span><span>${esc(s.lrn)}</span></div>
        <div><span>Grade / section</span><span>Grade ${s.grade}${sec?' - '+esc(sec.name):''}</span></div><div><span>Strand</span><span>${esc(s.strand||'JHS')}</span></div></div>
        <h2>Assessment</h2><table><tbody>
          <tr><td>Tuition fee</td><td class="n">${peso(L.fees.tuition)}</td></tr><tr><td>Miscellaneous fees</td><td class="n">${peso(L.fees.misc)}</td></tr>
          <tr class="tot"><td>Total tuition and fees</td><td class="n">${peso(L.gross)}</td></tr>
          ${L.discount?`<tr><td>Less: ${esc(DISCOUNT_LABEL[s.discount])} discount</td><td class="n">(${peso(L.discount)})</td></tr>`:''}
          ${L.voucher?`<tr><td>Less: ${esc(s.voucher)} voucher (approved)</td><td class="n">(${peso(L.voucher)})</td></tr>`:''}
          <tr class="tot"><td>Net amount due</td><td class="n">${peso(L.net)}</td></tr></tbody></table>
        ${L.voucherPending?`<p class="note">A ${esc(s.voucher)} voucher of ${peso(L.voucherPending)} is pending approval and is not yet deducted.</p>`:''}
        <h2>Payment history${P[2]?' · '+esc(P[1]):''}</h2><table><thead><tr><th>Date</th><th>OR no.</th><th>Channel</th><th>Reference</th><th>Status</th><th class="n">Amount</th></tr></thead><tbody>
          ${pays.map(p=>`<tr><td>${esc(p.date)}</td><td>${esc(p.orNum)}</td><td>${esc(CHANNEL_LABEL[p.channel])}</td><td>${esc(p.ref||'—')}</td><td>${p.status==='void'?'Voided':p.status==='pending'?'Pending':'Verified'}</td><td class="n">${p.status==='void'?'—':peso(p.amount)}</td></tr>`).join('')||`<tr><td colspan="6">No payments ${P[2]?'in this period':'yet'}.</td></tr>`}
          <tr class="tot"><td colspan="5">${P[2]?'Verified payments in this period':'Total verified payments'}</td><td class="n">${peso(P[2]?pays.filter(countedPay).reduce((t,p)=>t+p.amount,0):L.paid)}</td></tr></tbody></table>
        ${refs.length?`<h2>Refunds</h2><table><tbody>${refs.map(r=>`<tr><td>${r.status==='released'?'Released '+esc(r.releaseDate||''):'Eligible for refund'}</td><td class="n">${peso(r.amount)}</td></tr>`).join('')}</tbody></table>`:''}
        <table><tbody>${P[2]?`<tr><td>Total verified payments for the school year</td><td class="n">${peso(L.paid)}</td></tr>`:''}<tr class="tot"><td>${L.excess?'EXCESS PAYMENT (refundable)':'BALANCE DUE AS OF TODAY'}</td><td class="n">${peso(L.excess||L.balance)}</td></tr>${o.due&&L.balance?`<tr><td>Please pay on or before</td><td class="n">${esc(longDate(o.due))}</td></tr>`:''}</tbody></table>
        ${o.remarks?`<h2>Remarks</h2><p>${esc(o.remarks)}</p>`:''}
        <h2>How to pay</h2><ul class="note">
          <li>Cash: pay at the ${esc(s.branch||'school')} finance office and keep the official receipt (OR).</li>
          <li>GCash or bank transfer: use only the school accounts posted at the finance office. Put the student's name and LRN (${esc(s.lrn)}) in the message, then give the reference number to Finance.</li>
          <li>Online payments appear on this statement once Finance verifies them.</li></ul>
        <div class="sig"><div>Prepared by: ${esc(currentUser()?currentUser().fname+' '+currentUser().lname:'')}</div><div>Received by (parent / guardian)</div></div>`;
    }
    function printSOA(sid){const s=studentById(sid);if(!s)return;printDoc(`SOA ${s.lname}`,soaHTML(s));auditLog('SOA printed','students',sid,`${s.fname} ${s.lname}`)}
    function openSOAGenerator(sid){
      /* roles without the Statement of Accounts page (teachers) may only see the student whose record they opened */
      const st=allowedPages(currentUser().role).has('soa')?getStudents().filter(inMyBranch).sort((a,b)=>a.lname.localeCompare(b.lname)||a.fname.localeCompare(b.fname)):[studentById(sid)].filter(Boolean);
      if(!st.length){toast('There are no students to bill yet.','error');return}
      openForm('Generate statement of account',`<div class="soa-gen" oninput="soaPreview()" onchange="soaPreview()"><div>
        <div class="form-group"><label class="form-label" for="soa-stu">Student</label><select class="form-input" id="soa-stu">${st.map(s=>`<option value="${s.id}" ${s.id===sid?'selected':''}>${esc(s.lname)}, ${esc(s.fname)} · ${esc(s.lrn)}</option>`).join('')}</select></div>
        <div class="form-group"><label class="form-label" for="soa-sy">School year</label><select class="form-input" id="soa-sy"><option>${SY}</option></select></div>
        <div class="form-group"><label class="form-label" for="soa-period">Billing period</label><select class="form-input" id="soa-period">${soaPeriods().map(p=>`<option value="${p[0]}">${esc(p[1])}</option>`).join('')}</select></div>
        <div class="form-group"><label class="form-label" for="soa-due">Due date (optional)</label><input class="form-input" type="date" id="soa-due" min="${localDate()}"></div>
        <div class="form-group"><label class="form-label" for="soa-rem">Remarks (optional)</label><textarea class="form-input" id="soa-rem" rows="3" maxlength="300"></textarea></div>
      </div><div class="soa-preview receipt-screen" id="soa-prev" role="region" aria-label="Statement preview"></div></div>`,
        [['Cancel','btn-outline',"closeModal('modal-form')"],['Download SOA','btn-outline','soaOut(true)'],['Print / Save as PDF','btn-primary','soaOut(false)']]);
      soaPreview();
    }
    const soaOpts=()=>({sid:Number(document.getElementById('soa-stu')?.value),period:document.getElementById('soa-period')?.value,due:document.getElementById('soa-due')?.value||'',remarks:(document.getElementById('soa-rem')?.value||'').trim()});
    function soaPreview(){const o=soaOpts(),s=studentById(o.sid),el=document.getElementById('soa-prev');if(el&&s)el.innerHTML=soaHTML(s,o)}
    function soaOut(download){
      const o=soaOpts(),s=studentById(o.sid);if(!s)return;
      if(o.due&&o.due<localDate()){toast('The due date cannot be in the past.','error');return}
      const html=soaHTML(s,o),name=`SOA_${s.lname}_${s.lrn}`.replace(/[^\w-]+/g,'_');
      if(download){const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${esc(name)}</title><style>${PRINT_CSS}</style></head><body><div class="doc">${html}</div></body></html>`],{type:'text/html'}));a.download=name+'.html';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000)}
      else printDoc(name,html);
      auditLog(download?'SOA downloaded':'SOA printed','students',s.id,`${s.fname} ${s.lname} · ${(soaPeriods().find(p=>p[0]===o.period)||[])[1]||''}`);
    }

    /* ── Student record ── */
    const canRemoveStudents=()=>['registrar','branch'].includes(currentUser()?.role);
    function openStudentDetail(sid){
      const s=studentById(sid);if(!s)return;const L=ledger(s);const sec=sectionById(s.sectionId);
      const g=s.guardianId?(DB.get('users')||[]).find(u=>u.id===s.guardianId):null;
      const kids=g?getStudents().filter(x=>x.guardianId===g.id&&x.id!==s.id):[];
      const sPay=(DB.get('payments')||[]).filter(p=>p.studentId===sid);
      const ro=isRO();
      document.getElementById('modal-student-title').textContent=`${s.lname}, ${s.fname}`;
      document.getElementById('modal-student-save').style.display='none';
      document.getElementById('modal-student-body').innerHTML=`
      <div class="chips" style="margin-bottom:.75rem">${gradeChip(s.grade)} ${sectionChip(sec)} ${chip('strand',strandKey(s.strand),s.strand||'JHS')} ${voucherChip(s.voucher,s.voucherStatus)} ${s.discount&&s.discount!=='none'?discountChip(s.discount):''} ${acctBadge(s)}</div>
      <div class="grid-eq" style="margin-bottom:1rem">
        <div>
          <div class="sum-row"><span class="sum-label">LRN</span><span class="sum-val">${esc(s.lrn)} <span class="td-muted">(locked)</span></span></div>
          <div class="sum-row"><span class="sum-label">Branch</span><span class="sum-val">${esc(s.branch)}</span></div>
          <div class="sum-row"><span class="sum-label">Guardian</span><span class="sum-val">${g?`${esc(g.fname)} ${esc(g.lname)}<br><span class="td-muted">login: ${esc(g.username||g.email)}</span>`:'<span class="td-muted">No guardian account</span>'}</span></div>
          ${kids.length?`<div class="sum-row"><span class="sum-label">Siblings (same guardian)</span><span class="sum-val">${kids.map(k=>esc(k.fname+' '+k.lname)).join(', ')}</span></div>`:''}
        </div>
        <div>
          <div class="sum-row"><span class="sum-label">Total tuition &amp; fees</span><span class="sum-val">${peso(L.gross)}</span></div>
          ${L.discount?`<div class="sum-row"><span class="sum-label">Discount</span><span class="sum-val">− ${peso(L.discount)}</span></div>`:''}
          ${L.voucher?`<div class="sum-row"><span class="sum-label">Approved voucher</span><span class="sum-val">− ${peso(L.voucher)}</span></div>`:''}
          ${L.voucherPending?`<div class="sum-row"><span class="sum-label">Voucher pending</span><span class="sum-val td-muted">${peso(L.voucherPending)} (not yet deducted)</span></div>`:''}
          <div class="sum-row"><span class="sum-label">Payments (verified)</span><span class="sum-val" style="color:var(--green)">${peso(L.paid)}</span></div>
          ${L.refunded?`<div class="sum-row"><span class="sum-label">Refunded</span><span class="sum-val">${peso(L.refunded)}</span></div>`:''}
          <div class="sum-row"><span>${L.excess?'Excess payment (refundable)':'Outstanding balance'}</span><span style="color:${L.excess?'var(--blue,#1E40AF)':'var(--red)'}">${peso(L.excess||L.balance)}</span></div>
        </div>
      </div>
      <div style="font-weight:600;font-size:13px;margin-bottom:.5rem;color:var(--navy)">Payment history</div>
      ${sPay.length===0?`<div class="td-muted">No payments recorded yet.</div>`:`<div class="table-scroll"><table class="data-table"><thead><tr><th>OR #</th><th>Amount</th><th>Channel</th><th>Status</th><th>Date</th><th></th></tr></thead>
        <tbody>${sPay.map(p=>`<tr><td class="td-bold">${esc(p.orNum)}</td><td>${peso(p.amount)}</td><td>${channelChip(p.channel)}</td><td>${chip('pstatus',pStatus(p),pStatus(p))}</td><td class="td-muted">${esc(p.date)}</td><td><button class="btn-icon" onclick="closeModal('modal-student');showOR(${p.id})" title="View receipt" aria-label="View receipt ${esc(p.orNum)}">${ic('printer')}</button></td></tr>`).join('')}</tbody></table></div>`}
      <div class="row-actions" style="margin-top:.85rem">
        ${!ro?`<button class="btn-primary btn-sm" onclick="closeModal('modal-student');openPayment(${s.id})">Record payment</button>`:''}
        ${!ro&&ledger(s).balance>0?`<button class="btn-outline btn-sm" onclick="closeModal('modal-student');GcashQr.open(${s.id})">GCash QR</button>`:''}
        <button class="btn-outline btn-sm" onclick="closeModal('modal-student');openSOAGenerator(${s.id})">Generate SOA</button>
        ${!ro&&currentUser().role!=='finance'?`<button class="btn-outline btn-sm" onclick="closeModal('modal-student');openStudentForm(${s.id})">Edit record</button>`:''}
        ${canRemoveStudents()?`<button class="btn-danger btn-sm" onclick="closeModal('modal-student');removeStudent(${s.id})">Remove student</button>`:''}
      </div>`;
      openModal('modal-student');
    }
    function openStudentForm(sid){
      const s=sid?studentById(sid):null;
      if(!s){navigate('enroll');return}   /* new students go through the enrollment wizard (LRN, guardian account, fees) */
      document.getElementById('modal-student-title').textContent='Edit Student Record';
      document.getElementById('modal-student-save').style.display='';
      document.getElementById('modal-student-save').textContent='Save Changes';
      document.getElementById('modal-student-save').onclick=()=>submitStudentForm(sid);
      document.getElementById('modal-student-body').innerHTML=`
      <div class="form-row">
        <div class="form-group"><label class="form-label" for="sf-fname">First name</label><input class="form-input" id="sf-fname" data-rule="name" maxlength="50" value="${esc(s.fname)}"/></div>
        <div class="form-group"><label class="form-label" for="sf-lname">Last name</label><input class="form-input" id="sf-lname" data-rule="name" maxlength="50" value="${esc(s.lname)}"/></div>
      </div>
      <div class="form-row">
        <div class="form-group"><span class="form-label">LRN</span><div class="form-input locked-field" aria-label="LRN ${esc(s.lrn)}, cannot be changed">${esc(s.lrn)} <span class="td-muted">· assigned, cannot be changed</span></div></div>
        <div class="form-group"><label class="form-label" for="sf-grade">Grade</label>
          <select class="form-input" id="sf-grade" onchange="document.getElementById('sf-section').innerHTML=sectionOptions(this.value,'','${esc(s.branch)}')">${[7,8,9,10,11,12].map(g=>`<option ${s.grade==g?'selected':''}>${g}</option>`).join('')}</select></div>
      </div>
      <div class="form-row">
        <div class="form-group"><label class="form-label" for="sf-strand">Strand</label>
          <select class="form-input" id="sf-strand">${['JHS','STEM','ABM','HUMSS','TVL','Arts & Design'].map(st=>`<option ${s.strand===st?'selected':''}>${st}</option>`).join('')}</select></div>
        <div class="form-group"><label class="form-label" for="sf-section">Section</label><select class="form-input" id="sf-section">${sectionOptions(s.grade,s.sectionId,s.branch)}</select></div>
      </div>
      <div class="form-row">
        <div class="form-group"><label class="form-label" for="sf-discount">Discount</label><select class="form-input" id="sf-discount">${Object.keys(DISCOUNT_AMT).map(k=>`<option value="${k}" ${(s.discount||'none')===k?'selected':''}>${DISCOUNT_LABEL[k]}${DISCOUNT_AMT[k]?' ('+peso(DISCOUNT_AMT[k])+')':''}</option>`).join('')}</select></div>
        <div class="form-group"><span class="form-label">Balance</span><div class="form-input locked-field">${peso(s.balance)} <span class="td-muted">· calculated from fees and payments</span></div></div>
      </div>`;
      openModal('modal-student');
    }
    function submitStudentForm(sid){
      const s=studentById(sid);if(!s)return;
      const fname=document.getElementById('sf-fname').value.trim(),lname=document.getElementById('sf-lname').value.trim();
      const grade=document.getElementById('sf-grade').value,strand=document.getElementById('sf-strand').value,discount=document.getElementById('sf-discount').value;
      const secObj=sectionById(Number(document.getElementById('sf-section').value));
      if(!NAME_OK(fname)||!NAME_OK(lname)){toast('Enter the student\'s first and last name using letters only (spaces, hyphens and periods are allowed).','error');return}
      if(discount==='sibling'&&!(s.guardianId&&getStudents().some(x=>x.guardianId===s.guardianId&&x.id!==sid))){toast('A sibling discount needs a sibling linked to the same guardian account. Link the siblings first.','error');return}
      DB.tx(()=>{
        const gradeChanged=String(grade)!==String(s.grade);
        DB.update('students',sid,{fname,lname,grade,strand,discount,sectionId:secObj?secObj.id:null,section:secObj?secObj.name:'',...(gradeChanged?{fees:feesFor(grade)}:{})});
        recomputeStudent(sid,'Record updated');
        auditLog('Student updated','students',sid,`${fname} ${lname}`);
      });
      closeModal('modal-student');toast('Student record saved.');navigate(currentPage||'students');
    }

    /* ═══════════════ FINANCE PAGES (search · filters · pagination) ═══════════════ */
    const GRADE_OPTS=[7,8,9,10,11,12].map(g=>[g,'Grade '+g]);
    const sectionOpts=()=>mySections().map(s=>[s.id,`G${s.grade} - ${s.name}`]);
    const stuName=s=>`<div class="stu-cell"><div class="stu-av">${esc(initials(s.fname+' '+s.lname))}</div><div><div class="td-bold">${esc(s.lname)}, ${esc(s.fname)}</div><div class="td-muted">${esc(s.lrn)}</div></div></div>`;
    const stuSearch=s=>`${s.lname} ${s.fname} ${s.lrn} ${s.section||''}`;
    const isRO=()=>['parent','teacher'].includes(currentUser().role);
    const STATUS_OPTS=[['overdue','Overdue'],['pending','Pending'],['paid','Fully paid'],['excess','Excess payment']];
    const statFilter={k:'status',label:'Status',opts:STATUS_OPTS,get:s=>statusKey(s)};
    const gradeFilter={k:'grade',label:'Grade',opts:GRADE_OPTS,get:s=>s.grade};
    const sectionFilter=()=>({k:'section',label:'Section',opts:sectionOpts(),get:s=>s.sectionId});
    const monthOpts=list=>[...new Set(list.map(p=>(p.date||'').slice(0,7)).filter(Boolean))].sort().reverse().map(m=>[m,new Date(m+'-01T00:00').toLocaleDateString('en-PH',{month:'long',year:'numeric'})]);

    function renderCollections(){
      const pays=(DB.get('payments')||[]).filter(inMyBranch).slice().reverse();
      const ok=pays.filter(countedPay);const sum=a=>a.reduce((t,p)=>t+p.amount,0);
      document.getElementById('main-content').innerHTML=`
      <div class="stats-grid fade-up">
        <div class="stat-card sc-gold"><div class="stat-icon si-gold">${ic('dollar')}</div><div class="stat-label">Total collected (verified)</div><div class="stat-val">${peso(sum(ok))}</div></div>
        <div class="stat-card sc-navy"><div class="stat-icon si-navy">${ic('briefcase')}</div><div class="stat-label">Cash</div><div class="stat-val">${peso(sum(ok.filter(p=>p.channel==='cash')))}</div></div>
        <div class="stat-card sc-green"><div class="stat-icon si-green">${ic('activity')}</div><div class="stat-label">GCash</div><div class="stat-val">${peso(sum(ok.filter(p=>p.channel==='gcash')))}</div></div>
        <div class="stat-card sc-blue"><div class="stat-icon si-blue">${ic('trending-up')}</div><div class="stat-label">Bank transfer</div><div class="stat-val">${peso(sum(ok.filter(p=>p.channel==='bank')))}</div><div class="stat-change sc-neutral">${pays.filter(p=>p.status==='pending').length} awaiting verification</div></div>
      </div>
      <div class="card fade-up d2"><div class="card-header"><div class="card-title">Payments</div>
        <div class="row-actions">${['finance','branch'].includes(currentUser().role)?`<button class="btn-primary btn-sm" onclick="openPaymentModal()">+ Record payment</button>`:''}<button class="btn-outline btn-sm" onclick="dtExport('pay','mtcgs-payments.csv')">Export shown (CSV)</button></div></div>
      <div class="card-body">${dataTable('pay',{rows:pays,caption:'Payments',placeholder:'Search OR #, student, reference…',
        search:p=>`${p.orNum} ${p.studentName} ${p.ref||''} ${p.by}`,
        filters:[{k:'channel',label:'Channel',opts:[['cash','Cash'],['gcash','GCash'],['bank','Bank transfer']],get:p=>p.channel},
          {k:'status',label:'Status',opts:[['verified','Verified'],['pending','Pending'],['void','Voided']],get:pStatus},
          {k:'type',label:'Type',opts:[['tuition','Tuition'],['misc','Miscellaneous'],['enrollment','Upon enrollment']],get:p=>p.type},
          {k:'month',label:'Month',opts:monthOpts(pays),get:p=>(p.date||'').slice(0,7)}],
        cols:[{h:'OR #',v:p=>`<span class="td-bold">${esc(p.orNum)}</span>`},{h:'Date',v:p=>esc(p.date)},{h:'Student',v:p=>esc(p.studentName)},
          {h:'Amount',cls:'n',v:p=>`<span style="font-weight:600;${p.status==='void'?'text-decoration:line-through;color:var(--text-3)':''}">${peso(p.amount)}</span>`},
          {h:'Channel',v:p=>channelChip(p.channel)},{h:'Reference',v:p=>`<span class="td-muted">${esc(p.ref||'—')}</span>`},{h:'Status',v:p=>chip('pstatus',pStatus(p),{verified:'Verified',pending:'Pending',void:'Voided'}[pStatus(p)])},
          {h:'Recorded by',v:p=>`<span class="td-muted">${esc(p.by)}</span>`},
          {h:'<span class="sr-only">Actions</span>',label:false,v:p=>`<div class="row-actions"><button class="btn-icon" onclick="showOR(${p.id})" title="View receipt" aria-label="View receipt ${esc(p.orNum)}">${ic('printer')}</button>${p.status==='pending'&&['finance','branch'].includes(currentUser().role)&&p.byId!==currentUser().id?`<button class="btn-gold btn-sm" onclick="verifyPayment(${p.id})">Verify</button>`:''}</div>`}],
        csv:{h:['OR #','Date','Student','Amount','Channel','Reference','Status','Recorded by'],v:p=>[p.orNum,p.date,p.studentName,p.amount,CHANNEL_LABEL[p.channel],p.ref||'',pStatus(p),p.by]}})}</div></div>`;
    }
    function renderReceivables(){
      const all=getStudents().filter(inMyBranch);const wb=all.filter(s=>s.balance>0).sort((a,b)=>b.balance-a.balance);
      document.getElementById('main-content').innerHTML=`
      <div class="stats-grid fade-up">
        <div class="stat-card sc-red"><div class="stat-icon si-red">${ic('alert-triangle')}</div><div class="stat-label">Total receivables</div><div class="stat-val">${peso(wb.reduce((t,s)=>t+s.balance,0))}</div></div>
        <div class="stat-card sc-navy"><div class="stat-icon si-navy">${ic('users')}</div><div class="stat-label">Accounts with balance</div><div class="stat-val">${wb.length}</div></div>
        <div class="stat-card sc-red"><div class="stat-icon si-red">${ic('alert-triangle')}</div><div class="stat-label">Overdue (over ₱10k)</div><div class="stat-val">${wb.filter(s=>s.balance>10000).length}</div></div>
        <div class="stat-card sc-green"><div class="stat-icon si-green">${ic('check-circle')}</div><div class="stat-label">Fully paid</div><div class="stat-val">${all.length-wb.length}</div></div>
      </div>
      <div class="card fade-up d2"><div class="card-header"><div class="card-title">Receivables by student</div><button class="btn-outline btn-sm" onclick="dtExport('rec','mtcgs-receivables.csv')">Export shown (CSV)</button></div>
      <div class="card-body">${dataTable('rec',{rows:wb,caption:'Students with a balance',placeholder:'Search name, LRN…',search:stuSearch,
        filters:[gradeFilter,sectionFilter(),{k:'status',label:'Status',opts:[['overdue','Overdue'],['pending','Pending']],get:statusKey},{k:'voucher',label:'Voucher',opts:[['ESC','ESC'],['SHS','SHS'],['none','None']],get:s=>s.voucher||'none'}],
        rowAttr:s=>`onclick="openStudentDetail(${s.id})" tabindex="0"`,
        cols:[{h:'Student',v:stuName},{h:'Grade',v:s=>gradeChip(s.grade)},{h:'Section',v:s=>sectionChip(sectionById(s.sectionId))},{h:'Net fees',cls:'n',v:s=>peso(s.netFee||ledger(s).net)},
          {h:'Balance',cls:'n',v:s=>`<strong style="color:${s.balance>10000?'var(--red)':'var(--warn)'}">${peso(s.balance)}</strong>`},{h:'Voucher',v:s=>voucherChip(s.voucher,s.voucherStatus)},{h:'Status',v:acctBadge},
          {h:'<span class="sr-only">Actions</span>',label:false,v:s=>isRO()?'':`<button class="btn-primary btn-sm" onclick="event.stopPropagation();openPayment(${s.id})">Record payment</button>`}],
        csv:{h:['Student','LRN','Grade','Section','Balance','Voucher','Status'],v:s=>[`${s.lname}, ${s.fname}`,s.lrn,s.grade,s.section||'',s.balance,s.voucher||'',statusKey(s)]}})}</div></div>`;
    }
    function renderReceipts(){
      const pays=(DB.get('payments')||[]).filter(inMyBranch).slice().reverse();const canVoid=['finance','branch'].includes(currentUser().role);
      document.getElementById('main-content').innerHTML=`
      <div class="card fade-up"><div class="card-header"><div><div class="card-title">Official receipts register</div><div class="card-sub">${pays.length} receipts · first-enrollment receipts print with an ENROLLED watermark</div></div>
        ${canVoid?`<button class="btn-primary btn-sm" onclick="openPaymentModal()">+ Issue OR</button>`:''}</div>
      <div class="card-body">${dataTable('ors',{rows:pays,caption:'Official receipts',placeholder:'Search OR #, student…',search:p=>`${p.orNum} ${p.studentName} ${p.by}`,
        filters:[{k:'channel',label:'Channel',opts:[['cash','Cash'],['gcash','GCash'],['bank','Bank transfer']],get:p=>p.channel},{k:'status',label:'Status',opts:[['verified','Verified'],['pending','Pending'],['void','Voided']],get:pStatus},{k:'month',label:'Month',opts:monthOpts(pays),get:p=>(p.date||'').slice(0,7)}],
        cols:[{h:'OR number',v:p=>`<span class="td-bold">${esc(p.orNum)}</span>${isFirstEnrollmentReceipt(p)?' <span class="tg c1">Enrollment</span>':''}`},{h:'Student',v:p=>esc(p.studentName)},
          {h:'Amount',cls:'n',v:p=>`<span style="${p.status==='void'?'text-decoration:line-through;color:var(--text-3)':'font-weight:600'}">${peso(p.amount)}</span>`},{h:'Channel',v:p=>channelChip(p.channel)},{h:'Status',v:p=>chip('pstatus',pStatus(p),{verified:'Verified',pending:'Pending',void:'Voided'}[pStatus(p)])},
          {h:'Date',v:p=>esc(p.date)},{h:'Issued by',v:p=>`<span class="td-muted">${esc(p.by)}</span>`},
          {h:'<span class="sr-only">Actions</span>',label:false,v:p=>`<div class="row-actions"><button class="btn-icon" onclick="showOR(${p.id})" title="View" aria-label="View receipt ${esc(p.orNum)}">${ic('eye')}</button><button class="btn-icon" onclick="printReceipt(${p.id})" title="Print" aria-label="Print receipt ${esc(p.orNum)}">${ic('printer')}</button>${canVoid&&p.status!=='void'?`<button class="btn-icon" style="color:var(--red)" onclick="voidOR(${p.id})" title="Void OR" aria-label="Void receipt ${esc(p.orNum)}">${ic('trash')}</button>`:''}</div>`}]})}</div></div>`;
    }
    function renderSOA(){
      const st=getStudents().filter(inMyBranch).sort((a,b)=>a.lname.localeCompare(b.lname));
      document.getElementById('main-content').innerHTML=`
      <div class="card fade-up"><div class="card-header"><div class="card-title">Statement of accounts</div><div class="row-actions"><button class="btn-primary btn-sm" onclick="openSOAGenerator()">Generate SOA</button><button class="btn-outline btn-sm" onclick="dtExport('soa','mtcgs-soa.csv')">Export shown (CSV)</button></div></div>
      <div class="card-body">${dataTable('soa',{rows:st,caption:'Statements of account',placeholder:'Search name, LRN…',search:stuSearch,
        filters:[gradeFilter,sectionFilter(),statFilter,{k:'discount',label:'Discount',opts:Object.keys(DISCOUNT_AMT).map(k=>[k,DISCOUNT_LABEL[k]]),get:s=>s.discount||'none'},{k:'vstatus',label:'Voucher',opts:[['approved','Approved'],['pending','Pending'],['rejected','Rejected'],['none','No voucher']],get:s=>s.voucher?s.voucherStatus||'pending':'none'}],
        rowAttr:s=>`onclick="openStudentDetail(${s.id})" tabindex="0"`,
        cols:[{h:'Student',v:stuName},{h:'Grade',v:s=>gradeChip(s.grade)},{h:'Section',v:s=>sectionChip(sectionById(s.sectionId))},
          {h:'Tuition &amp; fees',cls:'n',v:s=>peso(ledger(s).gross)},{h:'Discount',v:s=>s.discount&&s.discount!=='none'?discountChip(s.discount):'<span class="td-muted">—</span>'},{h:'Voucher',v:s=>voucherChip(s.voucher,s.voucherStatus)},
          {h:'Paid',cls:'n',v:s=>peso(ledger(s).paid)},{h:'Balance',cls:'n',v:s=>s.excess?`<span style="color:var(--blue,#1E40AF);font-weight:600">+${peso(s.excess)}</span>`:`<strong>${peso(s.balance)}</strong>`},{h:'Status',v:acctBadge},
          {h:'<span class="sr-only">Statement</span>',label:false,v:s=>`<button class="btn-icon" onclick="event.stopPropagation();openSOAGenerator(${s.id})" title="Generate SOA" aria-label="Generate statement of ${esc(s.fname)} ${esc(s.lname)}">${ic('printer')}</button>`}],
        csv:{h:['Student','LRN','Grade','Section','Gross fees','Discount','Approved voucher','Paid','Balance','Excess'],v:s=>{const L=ledger(s);return[`${s.lname}, ${s.fname}`,s.lrn,s.grade,s.section||'',L.gross,L.discount,L.voucher,L.paid,L.balance,L.excess]}}})}</div></div>`;
    }
    function renderVouchers(){
      const st=getStudents().filter(inMyBranch);const isBH=currentUser().role==='branch';
      const withV=st.filter(s=>s.voucher);const approved=withV.filter(s=>s.voucherStatus==='approved');
      const refunds=getRefunds().filter(r=>inMyBranch(studentById(r.studentId)||{branch:r.branch}));
      const adj=(DB.get('fee_adjustments')||[]).slice().reverse();
      document.getElementById('main-content').innerHTML=`
      <div class="stats-grid fade-up">
        <div class="stat-card sc-blue"><div class="stat-icon si-blue">${ic('tag')}</div><div class="stat-label">ESC (JHS)</div><div class="stat-val">${withV.filter(s=>s.voucher==='ESC').length}</div><div class="stat-change sc-neutral">₱18,500 per year</div></div>
        <div class="stat-card sc-gold"><div class="stat-icon si-gold">${ic('tag')}</div><div class="stat-label">SHS voucher</div><div class="stat-val">${withV.filter(s=>s.voucher==='SHS').length}</div><div class="stat-change sc-neutral">₱22,400 per year</div></div>
        <div class="stat-card sc-red"><div class="stat-icon si-red">${ic('alert-triangle')}</div><div class="stat-label">Awaiting approval</div><div class="stat-val">${withV.filter(s=>s.voucherStatus==='pending').length}</div></div>
        <div class="stat-card sc-green"><div class="stat-icon si-green">${ic('dollar')}</div><div class="stat-label">Approved subsidy</div><div class="stat-val">${peso(approved.reduce((t,s)=>t+ledger(s).voucher,0))}</div></div>
      </div>
      <div class="card fade-up d2" style="margin-bottom:1rem"><div class="card-header"><div><div class="card-title">Voucher registry</div><div class="card-sub">Approval by the Branch Head recalculates the student's fees automatically</div></div>${isBH?'<span class="badge bg-gold">You approve vouchers</span>':''}</div>
      <div class="card-body">${dataTable('vou',{rows:st.sort((a,b)=>(a.voucherStatus==='pending'?0:1)-(b.voucherStatus==='pending'?0:1)||a.lname.localeCompare(b.lname)),caption:'Voucher registry',placeholder:'Search name, LRN…',search:stuSearch,
        filters:[{k:'type',label:'Voucher',opts:[['ESC','ESC'],['SHS','SHS'],['none','None']],get:s=>s.voucher||'none'},{k:'vst',label:'Status',opts:[['pending','Pending'],['approved','Approved'],['rejected','Rejected']],get:s=>s.voucher?s.voucherStatus||'pending':'none'},gradeFilter,sectionFilter()],
        cols:[{h:'Student',v:stuName},{h:'Grade',v:s=>gradeChip(s.grade)},{h:'Voucher',v:s=>voucherChip(s.voucher)},{h:'Amount',cls:'n',v:s=>s.voucher?peso(s.voucherAmt||VOUCHER_AMT[s.voucher]):'—'},
          {h:'Ground & proof',v:s=>s.voucher?`${s.voucherGround?esc(s.voucherGround):'<span class="td-muted">Not recorded</span>'}${s.voucherProof?`<div style="margin-top:.3rem"><button class="btn-outline btn-sm" onclick="openStoredFile('${s.voucherProof.id}')" aria-label="Preview voucher proof of ${esc(s.fname)} ${esc(s.lname)}">${ic('eye')} Preview proof</button></div>`:'<div class="td-muted">No proof on file</div>'}`:'<span class="td-muted">—</span>'},
          {h:'Status',v:s=>s.voucher?chip('vstatus',s.voucherStatus||'pending',{approved:'Approved',pending:'Pending',rejected:'Rejected'}[s.voucherStatus||'pending']):'<span class="td-muted">—</span>'},
          {h:'Net fees',cls:'n',v:s=>peso(ledger(s).net)},{h:'Approved by',v:s=>s.voucherApprovedBy?`<span class="td-muted">${esc(s.voucherApprovedBy)}<br>${esc((s.voucherApprovedAt||'').slice(0,10))}</span>`:'<span class="td-muted">—</span>'},
          {h:'<span class="sr-only">Actions</span>',label:false,v:s=>!s.voucher?(isRO()?'':`<button class="btn-outline btn-sm" onclick="assignVoucher(${s.id})">Record application</button>`):s.voucherStatus==='pending'||!s.voucherStatus?(isBH?`<div class="row-actions"><button class="btn-gold btn-sm" onclick="approveVoucher(${s.id})">Approve</button><button class="btn-outline btn-sm" onclick="rejectVoucher(${s.id})">Reject</button></div>`:'<span class="td-muted">Awaiting Branch Head</span>'):''}]})}</div></div>
      <div class="card fade-up d3" style="margin-bottom:1rem"><div class="card-header"><div><div class="card-title">Refunds</div><div class="card-sub">Created automatically when payments exceed adjusted fees</div></div></div>
      <div class="card-body">${dataTable('ref',{rows:refunds.slice().reverse(),caption:'Refund records',placeholder:'Search student…',search:r=>r.studentName,empty:'No refunds yet. One appears here when a family has paid more than the fees after an adjustment.',
        filters:[{k:'st',label:'Status',opts:[['eligible','Eligible (to claim)'],['released','Released'],['cancelled','Cancelled']],get:r=>r.status}],
        cols:[{h:'Student',v:r=>esc(r.studentName)},{h:'Amount',cls:'n',v:r=>`<strong>${peso(r.amount)}</strong>`},{h:'Status',v:r=>chip('refst',r.status,{eligible:'Eligible to claim',released:'Released',cancelled:'Cancelled'}[r.status])},
          {h:'Reason',v:r=>`<span class="td-muted">${esc(r.reason||'')}</span>`},{h:'Recorded',v:r=>`<span class="td-muted">${esc((r.createdAt||'').slice(0,10))}</span>`},
          {h:'Released',v:r=>r.status==='released'?`<span class="td-muted">${esc(r.releaseDate)} · ${esc(CHANNEL_LABEL[r.channel]||'')}<br>${esc(r.releasedBy||'')}</span>`:'—'},
          {h:'<span class="sr-only">Actions</span>',label:false,v:r=>r.status==='eligible'&&['finance','branch'].includes(currentUser().role)?`<button class="btn-primary btn-sm" onclick="releaseRefund(${r.id})">Release refund</button>`:''}]})}</div></div>
      <div class="card fade-up d4"><div class="card-header"><div><div class="card-title">Fee adjustment log</div><div class="card-sub">Every voucher decision and the fee change it caused</div></div></div>
      <div class="card-body">${dataTable('adj',{rows:adj,caption:'Fee adjustments',placeholder:'Search student…',search:a=>a.studentName+' '+a.kind,empty:'No adjustments yet.',
        cols:[{h:'When',v:a=>`<span class="td-muted">${esc(new Date(a.at).toLocaleString('en-PH',{dateStyle:'medium',timeStyle:'short'}))}</span>`},{h:'Student',v:a=>esc(a.studentName)},{h:'Change',v:a=>chip('acat',a.kind.includes('approved')?'Voucher':'Removal',a.kind)},
          {h:'Fees before → after',cls:'n',v:a=>`${peso(a.before.net)} → <strong>${peso(a.after.net)}</strong>`},{h:'Result',v:a=>a.after.excess?`<span class="tg c4">Excess ${peso(a.after.excess)}</span>`:`Balance ${peso(a.after.balance)}`},{h:'By',v:a=>`<span class="td-muted">${esc(a.by)}</span>`}]})}</div></div>`;
    }
    function renderDiscounts(){
      const st=getStudents().filter(inMyBranch).filter(s=>s.discount&&s.discount!=='none');
      const users=DB.get('users')||[];
      document.getElementById('main-content').innerHTML=`
      <div class="card fade-up" style="margin-bottom:1rem"><div class="card-header"><div class="card-title">Discount policy</div><span class="badge bg-gold">S.Y. ${SY}</span></div>
        <div class="card-body"><div class="grid-3" style="margin-bottom:.75rem">${Object.entries(DISCOUNT_AMT).filter(([k])=>k!=='none').map(([k,v])=>`<div class="voucher-row"><div class="vou-label">${discountChip(k)}</div><div><div class="vou-amt">${peso(v)}</div><div class="vou-sub">${st.filter(s=>s.discount===k).length} student(s)</div></div></div>`).join('')}</div>
        <div class="alert-box alert-info"><p>One discount per student. Sibling discounts require the siblings to be linked to the same guardian account.</p></div></div></div>
      <div class="card fade-up d2"><div class="card-header"><div class="card-title">Students with discounts</div><button class="btn-outline btn-sm" onclick="dtExport('disc','mtcgs-discounts.csv')">Export shown (CSV)</button></div>
      <div class="card-body">${dataTable('disc',{rows:st,caption:'Students with discounts',placeholder:'Search name, LRN…',search:stuSearch,
        filters:[{k:'type',label:'Discount',opts:Object.keys(DISCOUNT_AMT).filter(k=>k!=='none').map(k=>[k,DISCOUNT_LABEL[k]]),get:s=>s.discount},gradeFilter,sectionFilter(),statFilter],
        rowAttr:s=>`onclick="openStudentDetail(${s.id})" tabindex="0"`,
        cols:[{h:'Student',v:stuName},{h:'Grade',v:s=>gradeChip(s.grade)},{h:'Section',v:s=>sectionChip(sectionById(s.sectionId))},{h:'Discount',v:s=>discountChip(s.discount)},{h:'Savings',cls:'n',v:s=>`<span style="color:var(--green);font-weight:600">${peso(DISCOUNT_AMT[s.discount]||0)}</span>`},
          {h:'Linked siblings',v:s=>{const sib=s.guardianId?getStudents().filter(x=>x.guardianId===s.guardianId&&x.id!==s.id):[];return sib.length?sib.map(x=>esc(x.fname+' '+x.lname)).join('<br>'):'<span class="td-muted">—</span>'}},
          {h:'Guardian',v:s=>{const g=users.find(u=>u.id===s.guardianId);return g?esc(g.fname+' '+g.lname):'<span class="td-muted">—</span>'}},{h:'Status',v:acctBadge}],
        csv:{h:['Student','LRN','Grade','Section','Discount','Savings'],v:s=>[`${s.lname}, ${s.fname}`,s.lrn,s.grade,s.section||'',DISCOUNT_LABEL[s.discount],DISCOUNT_AMT[s.discount]]}})}</div></div>`;
    }

    /* ═══════════════ ACCOUNTS: login, guardians, passwords, access ═══════════════ */
    const safeUser=u=>{if(!u)return u;const{pwHash,pwSalt,password,...r}=u;return r};
    const fullName=u=>`${u.fname} ${u.lname}`.trim();
    /* Pages each role may open: the menu items of the role plus My Profile. Everything else is refused. */
    const allowedPages=role=>new Set((ROLE_NAV[role]||[]).flatMap(s=>s.items.map(i=>i.id)).concat('profile'));
    const LOCK_AFTER=5,LOCK_MIN=5;


    const NAME_OK=v=>/^[A-Za-zÀ-ÖØ-öø-ÿ\s.\-]+$/.test(v)&&/[A-Za-zÀ-ÖØ-öø-ÿ]/.test(v);
    const EMAIL_OK=v=>/^[^\s@<>()]+@[^\s@<>()]+\.[A-Za-z]{2,}$/.test(v);
    const PHONE_OK=v=>/^09\d{9}$/.test(v);
    async function doLogin(){
      const id=document.getElementById('l-email').value.trim().toLowerCase();
      const pwd=document.getElementById('l-pwd').value;
      const btn=document.getElementById('l-btn');const err=document.getElementById('l-pwd-err');
      document.querySelectorAll('.form-error').forEach(e=>e.classList.remove('show'));
      if(!id){document.getElementById('l-email-err').classList.add('show');return}
      if(!pwd){err.textContent='Please enter your password';err.classList.add('show');return}
      if(btn.classList.contains('loading'))return;
      btn.textContent='Signing in…';btn.classList.add('loading');
      const fail=msg=>{btn.textContent='Sign in to System';btn.classList.remove('loading');err.textContent=msg;err.classList.add('show')};
      try{
        await (_secReady||Promise.resolve());
        const users=DB.get('users')||[];
        const u=users.find(x=>(x.email||'').toLowerCase()===id||(x.username||'').toLowerCase()===id);
        if(u&&u.lockUntil&&Date.now()<u.lockUntil)return fail(`Too many wrong passwords. Try again after ${new Date(u.lockUntil).toLocaleTimeString('en-PH',{hour:'numeric',minute:'2-digit'})}, or ask the school to reset it.`);
        if(u&&u.status==='active'&&!u.pwHash)return fail('This account has no password yet. Ask the school office to issue a temporary password.');
        const ok=u&&u.status==='active'&&await SEC.verify(pwd,u);
        if(!ok){
          if(u){const n=(u.failed||0)+1;DB.update('users',u.id,n>=LOCK_AFTER?{failed:0,lockUntil:Date.now()+LOCK_MIN*60000}:{failed:n});if(n>=LOCK_AFTER)auditLog('Account locked','users',u.id,`${fullName(u)}: ${LOCK_AFTER} wrong passwords`)}
          return fail('Invalid username/email or password');
        }
        DB.update('users',u.id,{failed:0,lockUntil:null,lastLogin:new Date().toISOString()});
        SESSION.user=safeUser({...u,lastLogin:new Date().toISOString()});
        auditLog('User signed in','users',u.id,`${fullName(u)} (${ROLE_LABELS[u.role]||u.role})`);
        btn.textContent='Sign in to System';btn.classList.remove('loading');
        if(u.mustChange)showForcedPasswordChange();else showLoginLoading(SESSION.user);
      }catch(e){fail(e.message||'Sign-in failed')}
    }
    /* First sign-in with a temporary password: nothing else opens until a new password is set */
    function showForcedPasswordChange(){
      const u=currentUser();
      openForm('Set your own password',`<p>Welcome, ${esc(u.fname)}. You signed in with a temporary password. Choose your own password to continue.</p>
        <div class="form-group" style="margin-top:.75rem"><label class="form-label" for="fc-p1">New password</label><input type="password" class="form-input" id="fc-p1" autocomplete="new-password" aria-describedby="fc-rules" maxlength="15"></div>
        <div class="form-group"><label class="form-label" for="fc-p2">Confirm new password</label><input type="password" class="form-input" id="fc-p2" autocomplete="new-password" maxlength="15"></div>
        <p class="td-muted" id="fc-rules">8–15 characters, with an uppercase letter, a lowercase letter and a number.</p><div id="fc-msg" role="alert"></div>`,
        [['Sign out','btn-outline','cancelForcedChange()'],['Save and continue','btn-primary','submitForcedChange()']]);
      document.getElementById('modal-form').dataset.locked='1';pwToggles();
    }
    function cancelForcedChange(){document.getElementById('modal-form').dataset.locked='';closeModal('modal-form');performLogout(true)}
    async function submitForcedChange(){
      const p1=document.getElementById('fc-p1').value,p2=document.getElementById('fc-p2').value,msg=document.getElementById('fc-msg');
      const bad=t=>{msg.innerHTML=`<div class="alert-box alert-danger"><p>${t}</p></div>`};
      if(!SEC.strong(p1))return bad(SEC.RULE);
      if(p1!==p2)return bad('The two passwords do not match.');
      const me=(DB.get('users')||[]).find(x=>x.id===currentUser().id);
      if(await SEC.verify(p1,me))return bad('Choose a password different from the temporary one.');
      await SEC.setPassword(me.id,p1,false);
      SESSION.user={...currentUser(),mustChange:false};
      auditLog('Password changed','users',me.id,`${fullName(me)} replaced the temporary password`);
      document.getElementById('modal-form').dataset.locked='';closeModal('modal-form');
      toast('Password saved.');showLoginLoading(currentUser());
    }
    /* one staff account per email: an email on a staff account or a pending request can't be used again.
       Deleting an account frees its emails, so staff who left can register again when they come back.
       Guardian accounts don't count: a teacher may also be a parent at the school. */
    function emailInUse(email,{pendingId,userId}={}){
      const e=String(email||'').trim().toLowerCase();if(!e)return false;
      return(DB.get('users')||[]).some(u=>u.id!==userId&&u.role!=='parent'&&[u.email,u.personalEmail].some(x=>(x||'').toLowerCase()===e))
        ||(DB.get('pending_users')||[]).some(p=>p.id!==pendingId&&(p.email||'').toLowerCase()===e);
    }
    async function doRegister(){
      const errEl=document.getElementById('r-err');const show=t=>{errEl.textContent=t;errEl.style.display='block';errEl.classList.add('show')};
      if(!document.getElementById('r-consent')?.checked)return show('Please tick the box to confirm you have read the Privacy Policy and Terms.');
      const v=id=>document.getElementById(id).value.trim();
      const fname=v('r-fname'),lname=v('r-lname'),email=v('r-email').toLowerCase(),role=v('r-role'),branch=v('r-branch'),pwd=document.getElementById('r-pwd').value,pwd2=document.getElementById('r-pwd2').value;
      errEl.style.display='none';
      if(!fname||!lname||!email||!role||!branch||!pwd)return show('Please fill in all fields');
      if(!NAME_OK(fname)||!NAME_OK(lname))return show('Names may contain letters, spaces, hyphens and periods only.');
      if(!EMAIL_OK(email))return show('Enter a valid personal email address.');
      if(/@mtcgs\.edu\.ph$/.test(email))return show('Use your own personal email. The school issues your @mtcgs.edu.ph email after approval.');
      if(!ROLE_LABELS[role]||role==='parent')return show('Choose a staff role.');
      if(!SEC.strong(pwd))return show(SEC.RULE);
      if(pwd!==pwd2)return show('Passwords do not match');
      if(emailInUse(email))return show('This email already has an account or a request waiting for approval. If you worked here before, ask your Branch Head to delete your old account first.');
      const btn=document.getElementById('r-btn');btn.textContent='Submitting…';btn.classList.add('loading');
      const h=await SEC.hash(pwd);
      DB.push('pending_users',{id:DB.nextId('pending_users'),fname,lname,email,role,branch,pwHash:h.hash,pwSalt:h.salt,ts:new Date().toISOString().slice(0,10)});
      notifyBranchHead(branch,`New registration request: ${fname} ${lname} (${ROLE_LABELS[role]||role})`);
      btn.textContent='Submit Registration Request';btn.classList.remove('loading');
      toast(`Registration submitted. ${fname}, the ${branch} Branch Head will review your request.`);
      showScreen('login-screen');
    }
    /* Approval issues the official school email used to sign in; the personal email from the request is kept for contact */
    function approveUser(pid){
      const u=myPendingUsers().find(x=>x.id===pid);if(!u)return;
      if(emailInUse(u.email,{pendingId:pid})){toast(`${u.email} already belongs to an account. Reject this request, or delete the old account first.`,'error');return}
      const login=schoolEmail(u.fname+' '+u.lname,DB.get('users')||[]);
      const personal=/@mtcgs\.edu\.ph$/i.test(u.email||'')?'':(u.email||'');
      const uid=DB.nextId('users');
      DB.tx(()=>{DB.push('users',{id:uid,fname:u.fname,lname:u.lname,email:login,personalEmail:personal,pwHash:u.pwHash,pwSalt:u.pwSalt,role:LEGACY_ROLE[u.role]||u.role,branch:u.branch,status:'active',initials:(u.fname[0]+u.lname[0]).toUpperCase(),createdAt:new Date().toISOString()});
        DB.delete('pending_users',pid);auditLog('User approved','users',pid,`${u.fname} ${u.lname} (${ROLE_LABELS[u.role]||u.role}) approved; school email ${login} issued`)});
      loadPendingUsers();closeModal('modal-users');
      openForm('Account approved',`<div class="alert-box alert-success"><p>✓ ${esc(u.fname)} ${esc(u.lname)} can now sign in</p></div>
        <div class="sum-row"><span class="sum-label">School email (portal login)</span><span class="sum-val mono">${esc(login)}</span></div>
        ${personal?`<div class="sum-row"><span class="sum-label">Personal email on file</span><span class="sum-val">${esc(personal)}</span></div><div id="welcome-mail" aria-live="polite" style="margin-top:.6rem"></div>`
          :`<p class="td-muted" style="margin-top:.6rem">No personal email on file: give ${esc(u.fname)} the school email yourself. They sign in with it and the password they chose when registering.</p>`}`,
        [['Done','btn-primary',"closeModal('modal-form');navigate('user-mgmt')"]]);
      if(personal)sendWelcomeEmail(uid);
    }
    /* The portal server emails the approval letter (school email + a short welcome). If it can't, the letter is offered to send by hand. */
    async function sendWelcomeEmail(uid){
      const box=()=>document.getElementById('welcome-mail');
      const u=(DB.get('users')||[]).find(x=>x.id===uid);if(!u||!u.personalEmail||!box())return;
      if(u.welcomeSentAt){box().innerHTML=`<div class="alert-box alert-success"><p>✓ Welcome letter already sent to ${esc(u.personalEmail)}</p></div>`;return}
      box().innerHTML=`<div class="alert-box alert-info"><p>Sending the welcome letter to ${esc(u.personalEmail)}…</p></div>`;
      let r;
      try{
        const res=await fetch('/api/mail/welcome',{method:'POST',headers:{'Content-Type':'application/json'},
          body:JSON.stringify({to:u.personalEmail,name:fullName(u),schoolEmail:u.email,role:ROLE_LABELS[u.role]||u.role,branch:u.branch,approvedBy:fullName(currentUser())})});
        r=await res.json().catch(()=>({}));if(!res.ok)r={sent:false,error:r.error||`The portal server answered ${res.status}.`};
      }catch{r={sent:false,error:location.protocol==='file:'?'This page was opened as a file, so it cannot reach the portal server. Open it with start.bat.':'The portal server is not running. Start it with start.bat.'}}
      if(r.sent){DB.update('users',uid,{welcomeSentAt:new Date().toISOString()});auditLog('Welcome email sent','users',uid,`Approval letter with ${u.email} sent to ${u.personalEmail}`)}
      const el=box();if(!el)return;
      window.__welcome=r.text?r:null;
      el.innerHTML=r.sent?`<div class="alert-box alert-success"><p>✓ Welcome letter sent to ${esc(u.personalEmail)}</p></div>`
        :`<div class="alert-box alert-warn"><p>The welcome letter was not sent. ${esc(r.error||'')}</p></div>
        <div class="row-actions" style="margin-top:.5rem">${r.text?`<a class="btn-outline btn-sm" style="text-decoration:none" href="${esc(`mailto:${encodeURIComponent(r.to)}?subject=${encodeURIComponent(r.subject)}&body=${encodeURIComponent(r.text)}`)}">Open in email app</a><button type="button" class="btn-outline btn-sm" onclick="copyWelcomeLetter()">Copy letter</button>`:''}<button type="button" class="btn-outline btn-sm" onclick="sendWelcomeEmail(${uid})">Try again</button></div>`;
    }
    function copyWelcomeLetter(){const m=window.__welcome;if(m)navigator.clipboard.writeText(m.text).then(()=>toast(`Letter copied. Paste it into an email to ${m.to}.`),()=>toast('Could not copy. Use "Open in email app" instead.','error'))}

    /* ── Log out: always confirmed; unsaved enrollment drafts are cleared only after the user confirms ── */
    function doLogout(){
      const u=currentUser();if(!u)return;
      const draft=DB.get('enroll_draft_'+u.id);
      openForm('Log out?',`<p>Are you sure you want to log out of MTCGS?</p>${draft?`<div class="alert-box alert-warn" style="margin-top:.75rem"><p>Your enrollment draft for ${esc((draft.data['en-fname']||'')+' '+(draft.data['en-lname']||'')).trim()||'a new student'} will be cleared.</p></div>`:''}`,
        [['Cancel','btn-outline',"closeModal('modal-form')"],['Confirm Logout','btn-danger','closeModal(\'modal-form\');performLogout()']]);
    }
    function performLogout(silent){
      const u=currentUser();
      if(u){if(!silent)auditLog('User signed out','users',u.id,fullName(u));DB.set('enroll_draft_'+u.id,null);localStorage.removeItem('mtcgs_enroll_draft_'+u.id)}
      SESSION.user=null;enrollData={};enrollStep=1;_ttDraft=null;_ttEdit=null;currentPage='';
      document.getElementById('app-screen').style.display='none';
      document.getElementById('login-loading-overlay')?.classList.remove('show');
      document.body.classList.remove('sb-open');
      showScreen('login-screen');
      const b=document.getElementById('l-btn');b.textContent='Sign in to System';b.classList.remove('loading');
      document.getElementById('l-email').value='';document.getElementById('l-pwd').value='';
    }

    /* ── Guardian accounts ── */
    const guardianUsername=(lname,lrn)=>String(lname).normalize('NFD').replace(/[̀-ͯ]/g,'').toLowerCase().replace(/[^a-z]/g,'')+String(lrn);
    const guardianStudents=gid=>getStudents().filter(s=>s.guardianId===gid);
    const getGuardians=()=>(DB.get('users')||[]).filter(u=>u.role==='parent');
    function splitName(full,fallbackLast){const p=String(full||'').trim().split(/\s+/).filter(Boolean);if(!p.length)return{fname:'Guardian',lname:fallbackLast||''};if(p.length===1)return{fname:p[0],lname:fallbackLast||''};return{fname:p.slice(0,-1).join(' '),lname:p[p.length-1]}}
    /* Builds the record only; the caller saves it inside its own transaction. Password hash is prepared beforehand (async). */
    function guardianRecord({name,relationship,contact,email,studentLname,lrn,branch},hash,users){
      const n=splitName(name,studentLname);let username=guardianUsername(studentLname,lrn);
      let k=2;while(users.some(u=>(u.username||'')===username))username=guardianUsername(studentLname,lrn)+'-'+k++;
      const id=users.reduce((m,u)=>Math.max(m,Number(u.id)||0),0)+1;
      return{id,role:'parent',fname:n.fname,lname:n.lname,username,email:'',personalEmail:email||'',relationship:relationship||'',contact:contact||'',branch,status:'active',initials:(n.fname[0]+(n.lname[0]||'')).toUpperCase(),pwHash:hash.hash,pwSalt:hash.salt,mustChange:true,createdAt:new Date().toISOString()};
    }
    function credentialsHTML(list){
      return list.map(c=>`<div class="cred-card"><div class="cred-title">${esc(c.title)}</div>
        <div class="sum-row"><span class="sum-label">Username</span><span class="sum-val mono">${esc(c.username)}</span></div>
        <div class="sum-row"><span class="sum-label">Temporary password</span><span class="sum-val mono">${esc(c.password)}</span></div></div>`).join('')+
        `<p class="td-muted" style="margin-top:.5rem">Shown only once and never stored in readable form. The guardian must choose a new password at first sign-in.</p>`;
    }
    function printCredentials(list){
      printDoc('Guardian account',docHead('GUARDIAN ACCOUNT','Confidential')+list.map(c=>`<h2>${esc(c.title)}</h2><div class="kv"><div><span>Website</span><span>${esc(location.origin&&location.origin!=='null'?location.origin:'MTCGS portal')}</span></div><div><span>Username</span><strong>${esc(c.username)}</strong></div><div><span>Temporary password</span><strong>${esc(c.password)}</strong></div><div><span>Linked student(s)</span><span>${esc(c.students||'')}</span></div></div>`).join('')+'<p class="note">Sign in with the username and temporary password, then choose your own password. Keep this slip private.</p>');
    }
    async function resetUserPassword(uid){
      const u=(DB.get('users')||[]).find(x=>x.id===uid);if(!u)return;
      if(!confirm(`Issue a new temporary password for ${fullName(u)}? Their current password stops working and they must choose a new one at next sign-in.`))return;
      const pw=SEC.randomPassword();await SEC.setPassword(uid,pw,true);DB.update('users',uid,{failed:0,lockUntil:null});
      auditLog('Password reset','users',uid,`Temporary password issued for ${fullName(u)} by ${fullName(currentUser())}`);
      const c=[{title:fullName(u)+(u.role==='parent'?' (guardian)':''),username:u.username||u.email,password:pw,students:u.role==='parent'?guardianStudents(u.id).map(s=>s.fname+' '+s.lname).join(', '):''}];
      window.__lastCreds=c;
      openForm('Temporary password',credentialsHTML(c),[['Print slip','btn-outline','printCredentials(window.__lastCreds)'],['Done','btn-primary',"window.__lastCreds=null;closeModal('modal-form');navigate(currentPage)"]]);
    }
    async function changePassword(){
      const cur=document.getElementById('cur-pwd')?.value,p1=document.getElementById('new-pwd')?.value,p2=document.getElementById('new-pwd2')?.value;
      const me=(DB.get('users')||[]).find(u=>u.id===currentUser().id);
      if(!(await SEC.verify(cur||'',me))){toast('Your current password is incorrect.','error');return}
      if(!SEC.strong(p1)){toast(SEC.RULE,'error');return}
      if(p1!==p2){toast('The new passwords do not match.','error');return}
      await SEC.setPassword(me.id,p1,false);
      ['cur-pwd','new-pwd','new-pwd2'].forEach(id=>{const el=document.getElementById(id);if(el)el.value=''});
      auditLog('Password changed','users',me.id,`${fullName(me)} changed password`);
      toast('Password updated.');
    }
    function deactivateUser(uid){
      const u=(DB.get('users')||[]).find(x=>x.id===uid);if(!u)return;
      if(u.role==='parent'&&guardianStudents(uid).length&&!confirm(`${fullName(u)} is the guardian of ${guardianStudents(uid).map(s=>s.fname+' '+s.lname).join(', ')}. They will not be able to sign in. Continue?`))return;
      if(!confirm(`Deactivate ${fullName(u)}?`))return;
      DB.update('users',uid,{status:'inactive'});auditLog('User deactivated','users',uid,`${fullName(u)} deactivated by ${fullName(currentUser())}`);navigate('user-mgmt');
    }
    /* for staff who left: the record stays for history but can never sign in, and its emails are freed for a comeback */
    const deletable=(me,u)=>u.status==='inactive'&&u.role!=='parent'&&u.id!==me.id&&(me.branch==='All Branches'||u.branch===me.branch);
    function deleteUser(uid){
      const me=currentUser();const u=(DB.get('users')||[]).find(x=>x.id===uid);
      if(!u||me.role!=='branch'||!deletable(me,u))return;
      if(!confirm(`Delete ${fullName(u)}'s account? This can't be undone.\n\n${u.email}${u.personalEmail?` and ${u.personalEmail}`:''} become free, so ${u.fname} can register again if they come back. Their past activity stays in the audit trail.`))return;
      DB.tx(()=>{DB.update('users',uid,{status:'deleted',deletedAt:new Date().toISOString(),formerEmail:u.email,formerPersonalEmail:u.personalEmail||'',email:'',personalEmail:'',pwHash:null,pwSalt:null});
        auditLog('User deleted','users',uid,`${fullName(u)} (${u.email}) deleted by ${fullName(me)}; emails freed`)});
      toast(`${fullName(u)}'s account was deleted.`);navigate('user-mgmt');
    }
    function reactivateUser(uid){const u=(DB.get('users')||[]).find(x=>x.id===uid);if(!u)return;DB.update('users',uid,{status:'active'});auditLog('User reactivated','users',uid,`${fullName(u)} reactivated by ${fullName(currentUser())}`);navigate('user-mgmt')}
    const userStatus=u=>u.status!=='active'?'inactive':u.lockUntil&&Date.now()<u.lockUntil?'locked':!u.pwHash?'no-password':u.mustChange?'must-change':'active';
    const USTATUS={active:'Active',inactive:'Inactive',locked:'Locked',['no-password']:'Needs password',['must-change']:'Temporary password'};

    function renderUserMgmt(){
      const me=currentUser();
      const users=(DB.get('users')||[]).filter(u=>u.status!=='deleted'&&(me.branch==='All Branches'||u.branch===me.branch||u.branch==='All Branches'));
      const pending=myPendingUsers();
      const can=me.role==='branch';
      document.getElementById('main-content').innerHTML=`
      ${pending.length?`<div class="alert-box alert-warn fade-up" style="margin-bottom:1rem"><p>⚠ ${pending.length} registration${pending.length>1?'s':''} awaiting approval</p>${can?`<small><button class="link-btn" onclick="openModal('modal-users');loadPendingUsers()">Review now</button></small>`:''}</div>`:''}
      <div class="stats-grid fade-up">
        <div class="stat-card sc-navy"><div class="stat-label">Staff &amp; teachers</div><div class="stat-val">${users.filter(u=>u.role!=='parent').length}</div></div>
        <div class="stat-card sc-gold"><div class="stat-label">Guardian accounts</div><div class="stat-val">${users.filter(u=>u.role==='parent').length}</div></div>
        <div class="stat-card sc-red"><div class="stat-label">Need attention</div><div class="stat-val">${users.filter(u=>['locked','no-password'].includes(userStatus(u))).length}</div><div class="stat-change sc-neutral">locked or without password</div></div>
        <div class="stat-card sc-green"><div class="stat-label">Inactive</div><div class="stat-val">${users.filter(u=>u.status!=='active').length}</div></div>
      </div>
      <div class="card fade-up d2"><div class="card-header"><div class="card-title">User accounts</div>${can&&pending.length?`<button class="btn-primary btn-sm" onclick="openModal('modal-users');loadPendingUsers()">Review pending (${pending.length})</button>`:''}</div>
      <div class="card-body">${dataTable('usr',{rows:users.map(u=>({...safeUser(u),_st:userStatus(u)})),caption:'User accounts',placeholder:'Search name, username or email…',
        search:u=>`${u.fname} ${u.lname} ${u.username||''} ${u.email||''} ${u.personalEmail||''}`,
        filters:[{k:'role',label:'Role',opts:Object.entries(ROLE_LABELS).map(([k,l])=>[k,l==='Parent / Student'?'Guardian':l]),get:u=>u.role},
          {k:'status',label:'Status',opts:Object.entries(USTATUS),get:u=>u._st},
          ...(me.branch==='All Branches'?[{k:'branch',label:'Branch',opts:[['Patnubay','Patnubay'],['Noveleta','Noveleta'],['All Branches','All branches']],get:u=>u.branch}]:[])],
        cols:[{h:'Name',v:u=>`<div class="stu-cell"><div class="stu-av">${esc(u.initials||initials(fullName(u)))}</div><div><div class="td-bold">${esc(fullName(u))}</div>${u.role==='parent'?`<div class="td-muted">${guardianStudents(u.id).map(s=>esc(s.fname+' '+s.lname)).join(', ')||'no linked student'}</div>`:''}</div></div>`},
          {h:'Portal login',v:u=>`<span class="mono">${esc(u.username||u.email)}</span>`},{h:'Personal email',v:u=>u.personalEmail?esc(u.personalEmail):'<span class="td-muted">—</span>'},{h:'Role',v:u=>roleChip(u.role)},{h:'Branch',v:u=>`<span class="td-muted">${esc(u.branch)}</span>`},
          {h:'Status',v:u=>chip('ustatus',u._st,USTATUS[u._st])},{h:'Last sign-in',v:u=>`<span class="td-muted">${u.lastLogin?esc(new Date(u.lastLogin).toLocaleString('en-PH',{dateStyle:'medium',timeStyle:'short'})):'—'}</span>`},
          {h:'<span class="sr-only">Actions</span>',label:false,v:u=>can&&u.id!==me.id?`<div class="row-actions">${u.status==='active'?`<button class="btn-outline btn-sm" onclick="resetUserPassword(${u.id})">Reset password</button><button class="btn-danger btn-sm" onclick="deactivateUser(${u.id})">Deactivate</button>`:`<button class="btn-outline btn-sm" onclick="reactivateUser(${u.id})">Reactivate</button>${deletable(me,u)?`<button class="btn-danger btn-sm" onclick="deleteUser(${u.id})">Delete</button>`:''}`}</div>`:''}]})}</div></div>`;
    }

    /* ── Guardian dashboard: one card per child, money explained line by line; no notifications ── */
    function renderParentDashboard(){
      const u=currentUser();const kids=guardianStudents(u.id);
      const refunds=getRefunds();
      document.getElementById('main-content').innerHTML=!kids.length?'<div class="empty-state"><h3>No student linked yet</h3><p>Ask the school office to link your account to your child.</p></div>':`
      <div class="guardian-head fade-up"><div><div class="g-hello">Hello, ${esc(u.fname)}</div><div class="td-muted">${kids.length} student${kids.length>1?'s':''} linked to your account · S.Y. ${SY}</div></div>
        <div class="g-total"><span class="td-muted">Total balance due</span><strong>${peso(kids.reduce((t,s)=>t+s.balance,0))}</strong></div></div>
      ${kids.map(s=>{const L=ledger(s);const sec=sectionById(s.sectionId);const ref=refunds.filter(r=>r.studentId===s.id);const open=ref.find(r=>r.status==='eligible');
        const pays=(DB.get('payments')||[]).filter(p=>p.studentId===s.id).slice().reverse();
        return`<section class="card g-card fade-up d2" aria-labelledby="g-${s.id}">
        <div class="card-header"><div><h2 class="card-title" id="g-${s.id}">${esc(s.fname)} ${esc(s.lname)}</h2><div class="chips" style="margin-top:.3rem">${gradeChip(s.grade)} ${sectionChip(sec)} <span class="td-muted">LRN ${esc(s.lrn)}</span></div></div>
          <div class="g-bal ${L.excess?'is-excess':L.balance?'':'is-paid'}"><span>${L.excess?'Excess payment':'Outstanding balance'}</span><strong>${peso(L.excess||L.balance)}</strong></div></div>
        <div class="card-body">
          ${open?`<div class="alert-box alert-info g-refund" role="note"><p>Refund available: ${peso(open.amount)}</p><small>Your payments are more than ${esc(s.fname)}'s fees after ${esc(open.reason.toLowerCase())}. You may claim this refund at the ${esc(s.branch)} finance office. Recorded ${esc(new Date(open.createdAt).toLocaleDateString('en-PH',{dateStyle:'medium'}))}.</small></div>`:''}
          ${L.voucherPending?`<div class="alert-box alert-warn" style="margin-bottom:.75rem"><p>${esc(s.voucher)} voucher pending</p><small>${peso(L.voucherPending)} will be deducted once the Branch Head approves it.</small></div>`:''}
          <dl class="g-lines">
            <div><dt>Total tuition and fees</dt><dd>${peso(L.gross)}</dd></div>
            <div><dt>Discount${s.discount&&s.discount!=='none'?' ('+esc(DISCOUNT_LABEL[s.discount])+')':''}</dt><dd>${L.discount?'− '+peso(L.discount):'—'}</dd></div>
            <div><dt>Approved voucher${L.voucher?' ('+esc(s.voucher)+')':''}</dt><dd>${L.voucher?'− '+peso(L.voucher):'—'}</dd></div>
            <div class="g-sub"><dt>Amount due for the year</dt><dd>${peso(L.net)}</dd></div>
            <div><dt>Total payments made</dt><dd>${peso(L.paid)}</dd></div>
            ${L.pendingPay?`<div><dt>Payments being verified</dt><dd class="td-muted">${peso(L.pendingPay)}</dd></div>`:''}
            ${L.refunded?`<div><dt>Refunds received</dt><dd>${peso(L.refunded)}</dd></div>`:''}
            <div class="g-final"><dt>${L.excess?'Excess payment (refundable)':'Outstanding balance'}</dt><dd>${peso(L.excess||L.balance)}</dd></div>
          </dl>
          ${L.balance>0?`<div class="row-actions g-pay-actions"><button class="btn-primary" onclick="GcashQr.open(${s.id})">Pay with GCash</button></div>`:''}
          <details class="g-hist"><summary>Payment history (${pays.length})</summary>
            ${pays.length?`<ul class="g-pay">${pays.map(p=>`<li><span><strong>${peso(p.amount)}</strong> · ${channelChip(p.channel)}<br><span class="td-muted">${esc(p.date)} · OR ${esc(p.orNum)}</span></span>${chip('pstatus',pStatus(p),{verified:'Verified',pending:'Being verified',void:'Voided'}[pStatus(p)])}</li>`).join('')}</ul>`:'<p class="td-muted">No payments yet.</p>'}
          </details>
          <div class="g-reqs"><h3>Enrollment requirements</h3><ul class="g-pay">${REQS.map(([k,l])=>{const r=reqOf(s,k),at=(r.file&&r.file.uploadedAt)||r.updatedAt;return`<li><span><strong>${esc(l)}</strong><br><span class="td-muted">${r.file?'Uploaded '+esc(new Date(at).toLocaleDateString('en-PH',{dateStyle:'medium'})):'Not uploaded yet'}</span></span><span class="row-actions">${chip('req',r.status,REQ_LABEL[r.status]||'Pending')}${r.file?`<button class="btn-outline btn-sm" onclick="openStoredFile('${r.file.id}')" aria-label="Preview ${esc(l)}">${ic('eye')} Preview</button>`:''}</span></li>`}).join('')}</ul></div>
          <div class="row-actions" style="margin-top:.75rem"><button class="btn-outline btn-sm" onclick="printSOA(${s.id})">Print statement of account</button></div>
        </div></section>`}).join('')}`;
    }

    /* ═══════════════ ENROLLMENT: drafts, LRN, guardians, siblings, removal ═══════════════ */
    let enrollStep=1;
    let enrollData={};
    /* LRNs come from a counter that only goes up, so removing a student can never cause a duplicate */
    function generateLRN(branch){
      const all=getStudents().concat(DB.get('removed_students')||[]);
      const used=all.map(s=>Number(String(s.lrn).slice(-4))||0);
      const seq=Math.max(DB.get('lrn_seq')||0,...used,0)+1;
      DB.set('lrn_seq',seq);
      const yr=String(new Date().getFullYear()).slice(-2);
      return `10900${branch==='Noveleta'?'2':'1'}${yr}${String(seq).padStart(4,'0')}`;
    }
    const ENROLL_STEPS=['Student Info','Guardian & Family','Requirements & Signatures','Fees & Voucher','Review & Confirm'];
    const draftKey=()=>'enroll_draft_'+(currentUser()?currentUser().id:'x');
    let _draftTimer=null;
    function saveEnrollDraft(){
      if(!currentUser())return;
      try{localStorage.setItem('mtcgs_'+draftKey(),JSON.stringify({step:enrollStep,data:enrollData,savedAt:new Date().toISOString()}))}catch(e){toast('Could not save the enrollment draft: storage is full.','error')}
      const s=document.getElementById('draft-status');if(s)s.textContent='Draft saved '+new Date().toLocaleTimeString('en-PH',{hour:'numeric',minute:'2-digit'});
    }
    function autosaveEnroll(){clearTimeout(_draftTimer);_draftTimer=setTimeout(()=>{if(document.getElementById('enroll-content')){captureEnrollStep();saveEnrollDraft()}},350)}
    function renderEnroll(){
      const d=DB.get(draftKey());const restored=!!(d&&d.data&&(d.data['en-lrn-auto']||d.data['en-lrn']));
      if(restored){enrollData=d.data;const old=!enrollData['en-lrn-auto'];if(old)enrollData['en-lrn-auto']=enrollData['en-lrn'];enrollStep=old?1:(d.step||1)}   /* drafts from before this update kept the LRN in en-lrn and restart at step 1, so every new check runs */
      else{enrollStep=1;enrollData={'en-lrn-auto':generateLRN(enrollBranchDefault())};saveEnrollDraft()}
      document.getElementById('main-content').innerHTML=`
      <div class="card fade-up">
        <div class="card-header"><div><div class="card-title">Student enrollment</div><div class="card-sub" id="draft-status" aria-live="polite">${restored?'Draft restored from '+new Date(d.savedAt).toLocaleString('en-PH',{dateStyle:'medium',timeStyle:'short'}):'Your progress saves automatically'}</div></div>
          <div class="row-actions"><span class="badge bg-gold">S.Y. ${SY}</span><button class="btn-outline btn-sm" onclick="discardEnrollDraft()">Start over</button></div></div>
        <div class="card-body">
          <div class="enroll-steps">
            ${ENROLL_STEPS.map((s,i)=>`
              <div class="enroll-step">
                <div class="step-num pending" id="step-num-${i+1}">${i+1}</div>
                <div class="step-label pending" id="step-lbl-${i+1}">${s}</div>
                ${i<ENROLL_STEPS.length-1?`<div class="step-connector" id="step-conn-${i+1}"></div>`:''}</div>`).join('')}
          </div>
          <div id="enroll-content" oninput="autosaveEnroll();refreshReqMarks()" onchange="autosaveEnroll();refreshReqMarks()"></div>
          <div class="enroll-nav">
            <button class="btn-outline" id="enroll-back" onclick="enrollBack()">← Back</button>
            <button class="btn-primary" id="enroll-next" onclick="enrollNext()">Continue →</button>
          </div>
        </div>
      </div>`;
      showEnrollStep();
    }
    function showEnrollStep(){
      const fns=[null,enroll1,enroll2,enroll3,enroll4,enroll5];
      document.getElementById('enroll-content').innerHTML=fns[enrollStep]();
      refreshEnrollStepUI();
      document.getElementById('enroll-back').style.visibility=enrollStep>1?'visible':'hidden';
      document.getElementById('enroll-next').textContent=enrollStep===5?'Confirm enrollment ✓':'Continue →';
      if(enrollStep===3)mountSigPads();
      refreshReqMarks();
    }
    function discardEnrollDraft(){
      if(!confirm('Discard this enrollment draft and start a new one? Uploaded files in the draft are removed too.'))return;
      Object.keys(enrollData).filter(k=>k.startsWith('en-doc-')).forEach(k=>{const f=enrollData[k];if(f&&f.id)FILES.del(f.id).catch(()=>{})});
      localStorage.removeItem('mtcgs_'+draftKey());enrollData={};renderEnroll();
    }
    function ev(id,def=''){return enrollData[id]!==undefined&&enrollData[id]!==null?enrollData[id]:def}
    function evSel(id,val){return String(ev(id))===String(val)?'selected':''}
    function evChecked(id){return enrollData[id]?'checked':''}
    function captureEnrollStep(){
      document.querySelectorAll('#enroll-content [id^="en-"]').forEach(el=>{
        if(el.id==='en-lrn'){if(!el.readOnly)enrollData['en-lrn-manual']=el.value.trim();return}   /* only a transferee's typed LRN is read back; the system LRN never is */
        if(el.type==='checkbox')enrollData[el.id]=el.checked;
        else if(el.type!=='file'&&el.tagName!=='CANVAS'&&el.tagName!=='DIV')enrollData[el.id]=el.value;
      });
      const gc=document.getElementById('en-sig-guardian');const sc=document.getElementById('en-sig-student');
      if(gc&&!isCanvasBlank(gc))enrollData['en-guardian-sig']=gc.toDataURL();
      if(sc&&!isCanvasBlank(sc))enrollData['en-student-sig']=sc.toDataURL();
    }
    /* Requirements during enrollment: uploads may follow later (a file must be uploaded before the item can be ticked as checked).
       Both signatures are collected here and are required to continue. */
    function enroll3(){return `
      <div class="alert-box alert-info" style="margin-bottom:1rem"><p>Requirements &amp; signatures</p><small>Document uploads are optional at this step: anything missing can be submitted later under Requirements. Both signatures are required to continue.</small></div>
      <h3 class="form-label" style="margin-bottom:.5rem">Documents (optional now)</h3>
      <div class="req-list">${ENROLL_REQS.map(([id,label])=>{const f=ev('en-doc-'+id,null);const done=f&&enrollData[id];return`
        <div class="req-item">
          <div class="req-main"><div class="req-name">${esc(label)}</div>
            <div class="req-state">${done?chip('req','completed','Completed'):f?chip('req','submitted','Submitted'):chip('req','pending','Pending')}${f?` <button class="link-btn" onclick="openStoredFile('${f.id}')">${esc(f.name)}</button>`:''}</div></div>
          <label class="req-check ${f?'':'is-disabled'}"><input type="checkbox" id="${id}" ${done?'checked':''} ${f?'':'disabled'} aria-describedby="hint-${id}"> Original checked</label>
          <span class="sr-only" id="hint-${id}">${f?'':'Upload a file first'}</span>
          <label class="btn-outline btn-sm req-up">${f?'Replace':'Upload'}<input type="file" accept=".jpg,.jpeg,.png,.webp,.pdf,image/jpeg,image/png,image/webp,application/pdf" class="sr-only" onchange="handleReqUpload(event,'${id}')"></label>
        </div>`}).join('')}</div>
      <p class="field-hint">Upload each requirement as an image (JPG, PNG, WEBP) or PDF, up to 5 MB. Tick “Original checked” only after seeing the original document.</p>
      <div class="form-row" style="margin-top:1.1rem">
        <div class="form-group"><label class="form-label req" for="en-sig-guardian">Parent's / Guardian's signature</label>
          <canvas id="en-sig-guardian" class="sig-pad" width="360" height="130" role="img" aria-label="Signature pad for the parent or guardian"></canvas>
          <button type="button" class="btn-outline btn-sm" style="margin-top:.4rem" onclick="clearSigPad('en-sig-guardian')">Clear</button></div>
        <div class="form-group"><label class="form-label req" for="en-sig-student">Student's signature</label>
          <canvas id="en-sig-student" class="sig-pad" width="360" height="130" role="img" aria-label="Signature pad for the student"></canvas>
          <button type="button" class="btn-outline btn-sm" style="margin-top:.4rem" onclick="clearSigPad('en-sig-student')">Clear</button></div>
      </div>`}
    async function handleReqUpload(e,reqId){
      const f=e.target.files[0];if(!f)return;
      captureEnrollStep();
      try{
        const old=enrollData['en-doc-'+reqId];
        const meta=await storeUpload(f,{draftOf:currentUser().id,req:reqId});
        enrollData['en-doc-'+reqId]=meta;enrollData[reqId]=false;
        if(old&&old.id)FILES.del(old.id).catch(()=>{});
        saveEnrollDraft();toast(`${f.name} uploaded.`);
      }catch(err){toast(err.message,'error')}
      document.getElementById('enroll-content').innerHTML=enroll3();mountSigPads();refreshReqMarks();
    }
    function enroll4(){
      const grade=ev('en-grade','7');const fees=feesFor(grade);const v=ev('en-voucher');const d=ev('en-discount','none');const pf=ev('en-doc-vproof',null);
      const gross=fees.tuition+fees.misc,disc=Math.min(gross,DISCOUNT_AMT[d]||0),net=gross-disc;
      return `
      <div class="form-row">
        <div class="form-group"><label class="form-label" for="en-voucher">Voucher (optional)</label>
          <select class="form-input" id="en-voucher" onchange="captureEnrollStep();document.getElementById('enroll-content').innerHTML=enroll4();refreshReqMarks()"><option value="" ${evSel('en-voucher','')}>None / not yet applied</option>${levelOf(grade)==='JHS'?`<option value="ESC" ${evSel('en-voucher','ESC')}>ESC grant (JHS) · ${peso(VOUCHER_AMT.ESC)}</option>`:`<option value="SHS" ${evSel('en-voucher','SHS')}>SHS Government Voucher · ${peso(VOUCHER_AMT.SHS)}</option>`}</select></div>
        <div class="form-group"><label class="form-label" for="en-discount">Discount (optional)</label>
          <select class="form-input" id="en-discount" onchange="captureEnrollStep();document.getElementById('enroll-content').innerHTML=enroll4();refreshReqMarks()">${Object.keys(DISCOUNT_AMT).map(k=>`<option value="${k}" ${evSel('en-discount',k)}>${DISCOUNT_LABEL[k]}${DISCOUNT_AMT[k]?' ('+peso(DISCOUNT_AMT[k])+' off)':''}</option>`).join('')}</select></div>
      </div>
      ${v?`<fieldset class="avail-set"><legend>${esc(v)} voucher eligibility</legend>
        <div class="form-group"><label class="form-label" for="en-vground">Eligibility ground</label><select class="form-input" id="en-vground" required><option value="">Select ground…</option>${VOUCHER_GROUNDS.map(g=>`<option ${evSel('en-vground',g)}>${esc(g)}</option>`).join('')}</select></div>
        <div class="req-item"><div class="req-main"><div class="req-name">Supporting proof / certificate${pf?'':REQ_MARK}</div><div class="req-state">${pf?`${chip('req','submitted','Uploaded')} <button type="button" class="link-btn" onclick="openStoredFile('${pf.id}')">${esc(pf.name)}</button>`:chip('req','pending','Required')}</div></div>
          <label class="btn-outline btn-sm req-up">${pf?'Replace':'Upload proof'}<input type="file" class="sr-only" accept=".jpg,.jpeg,.png,.webp,.pdf,image/jpeg,image/png,image/webp,application/pdf" onchange="handleVoucherProof(event)"></label></div>
        <p class="field-hint">JPG, PNG, WEBP or PDF up to 5 MB. The Branch Head checks it before approving the voucher.</p></fieldset>`:''}
      ${d==='sibling'?'<div class="alert-box alert-info" style="margin-bottom:.75rem"><p>Sibling discount</p><small>On confirmation you will pick the enrolled sibling. Both students are then linked to the same guardian account.</small></div>':''}
      <div class="fee-box">
        <div class="sum-row"><span class="sum-label">Tuition fee (${levelOf(grade)})</span><span class="sum-val">${peso(fees.tuition)}</span></div>
        <div class="sum-row"><span class="sum-label">Miscellaneous fees</span><span class="sum-val">${peso(fees.misc)}</span></div>
        ${disc?`<div class="sum-row"><span class="sum-label">${esc(DISCOUNT_LABEL[d])} discount</span><span class="sum-val" style="color:var(--green)">− ${peso(disc)}</span></div>`:''}
        ${v?`<div class="sum-row"><span class="sum-label">${esc(v)} voucher (pending approval)</span><span class="sum-val td-muted">${peso(VOUCHER_AMT[v])} not yet deducted</span></div>`:''}
        <div class="sum-row"><span>Amount due now</span><span>${peso(net)}</span></div>
        ${v?`<p class="td-muted" style="margin-top:.4rem">If the voucher is approved after payments, the fees drop by ${peso(VOUCHER_AMT[v])} and any overpayment becomes a refund.</p>`:''}
      </div>
      <fieldset class="avail-set"><legend>First payment (optional)</legend>
        <div class="form-row"><div class="form-group" style="margin:0"><label class="form-label" for="en-pay-amt">Amount (₱)</label><input class="form-input" id="en-pay-amt" type="number" min="0" step="0.01" value="${esc(ev('en-pay-amt'))}" placeholder="e.g. 5000"></div>
        <div class="form-group" style="margin:0"><label class="form-label" for="en-pay-ch">Channel</label><select class="form-input input-compact" id="en-pay-ch"><option value="cash" ${evSel('en-pay-ch','cash')}>Cash</option><option value="gcash" ${evSel('en-pay-ch','gcash')}>GCash</option><option value="bank" ${evSel('en-pay-ch','bank')}>Bank transfer</option></select></div></div>
        <div class="form-group" style="margin:.6rem 0 0"><label class="form-label" for="en-pay-ref">Reference no. (GCash / bank)</label><input class="form-input input-compact" id="en-pay-ref" value="${esc(ev('en-pay-ref'))}" maxlength="40"></div>
        <p class="td-muted" style="margin-top:.4rem">The receipt for this first enrollment payment prints with an “ENROLLED” watermark.</p>
      </fieldset>`}
    async function handleVoucherProof(e){
      const f=e.target.files[0];if(!f)return;
      captureEnrollStep();
      try{
        const old=enrollData['en-doc-vproof'];
        const meta=await storeUpload(f,{draftOf:currentUser().id,req:'voucher-proof'});
        enrollData['en-doc-vproof']=meta;if(old&&old.id)FILES.del(old.id).catch(()=>{});
        saveEnrollDraft();toast(`${f.name} uploaded.`);
      }catch(err){toast(err.message,'error')}
      document.getElementById('enroll-content').innerHTML=enroll4();refreshReqMarks();
    }
    /* Required fields of the current step. Empty ones always show a red ! on their label; after a blocked
       Continue, invalid ones also get a red border until they are fixed. Hidden fields are skipped. */
    function fieldLabel(el){return document.querySelector(`#enroll-content label[for="${el.id}"]`)||el.closest('.form-group')?.querySelector('.form-label')}
    function fieldProblem(el){
      const v=String(el.value||'').trim();
      if(!v)return 'is required';
      if(el.dataset.rule==='name'&&!NAME_OK(v))return 'may contain letters, spaces, hyphens and periods only';
      if(el.id==='en-contact'&&!PHONE_OK(v))return 'must be an 11-digit mobile number starting with 09';
      if(el.type==='email'&&!EMAIL_OK(v))return 'must be a valid email address';
      if(el.id==='en-lrn'){if(!/^\d{12}$/.test(v))return 'must be exactly 12 digits';if(!el.readOnly&&getStudents().some(s=>s.lrn===v))return 'already belongs to an enrolled student'}
      if(el.type==='date'&&((el.min&&v<el.min)||(el.max&&v>el.max)))return el.id==='en-dob'?'must make the student 10 to 25 years old':'cannot be a future date';
      if(el.type==='number'&&(isNaN(+v)||(el.min!==''&&+v<+el.min)||(el.max!==''&&+v>+el.max)))return 'is out of range';
      return '';
    }
    function refreshReqMarks(show){
      let first=null;
      document.querySelectorAll('#enroll-content [required]').forEach(el=>{
        const lab=fieldLabel(el);if(!lab)return;lab.classList.add('req');
        const bad=el.closest('[hidden]')?'':fieldProblem(el);
        if(show)el.classList.toggle('is-invalid',!!bad);else if(!bad)el.classList.remove('is-invalid');
        const flag=!!bad&&(!String(el.value||'').trim()||el.classList.contains('is-invalid'));
        const m=lab.querySelector('.req-mark');
        if(flag&&!m)lab.insertAdjacentHTML('beforeend',REQ_MARK);
        if(!flag&&m)m.remove();
        el.setAttribute('aria-invalid',flag?'true':'false');
        if(bad&&!first)first={el,lab,bad};
      });
      return first;
    }
    function validateEnrollStep(){
      const f=refreshReqMarks(true);
      if(f){toast(`${f.lab.textContent.replace(/!\s*$/,'').trim()} ${f.bad}.`,'error');f.el.focus();return false}
      if(enrollStep===3){
        const miss=[['en-sig-guardian','en-guardian-sig','parent\'s / guardian\'s signature'],['en-sig-student','en-student-sig','student\'s signature']].filter(([c,k])=>{const bad=!enrollData[k];document.getElementById(c)?.classList.toggle('is-invalid',bad);return bad});
        refreshSigMarks();
        if(miss.length){toast(`Draw the ${miss.map(x=>x[2]).join(' and the ')} before continuing.`,'error');return false}
      }
      if(enrollStep===4){
        if(ev('en-voucher')&&!ev('en-doc-vproof',null)){toast('Upload the supporting proof or certificate for the voucher.','error');return false}
        const amt=parseFloat(ev('en-pay-amt'))||0;
        if(amt<0){toast('The first payment cannot be negative.','error');return false}
        if(amt>0&&ev('en-pay-ch','cash')!=='cash'&&String(ev('en-pay-ref')).trim().length<4){toast('Enter the GCash or bank reference number for the first payment.','error');return false}
      }
      if(enrollStep===5&&!document.getElementById('en-verify')?.checked){toast('Tick the certification box before confirming.','error');return false}
      return true;
    }
    function enrollNext(){
      captureEnrollStep();
      if(enrollStep===1){
        const br=document.getElementById('en-branch')?.value||enrollBranchDefault(),gr=document.getElementById('en-grade')?.value;
        if(!enrollBranches().includes(br)){toast(`You can only enroll students into ${enrollBranches().join(' or ')}.`,'error');return}
        if(!getSections().some(s=>String(s.grade)===String(gr)&&s.branch===br)){toast(`${br} has no Grade ${gr} section yet, so the student would not appear in any class. A Branch Head can add one under Sections; your form is saved.`,'error');return}
      }
      if(!validateEnrollStep())return;
      if(enrollStep<5){enrollStep++;saveEnrollDraft();showEnrollStep();return}
      askGuardianDecision();
    }
    function enrollBack(){
      if(enrollStep>1){captureEnrollStep();enrollStep--;saveEnrollDraft();showEnrollStep()}
    }
    /* ── Siblings: same last name → ask; siblings may share one guardian account ── */
    function askGuardianDecision(){
      const lname=String(ev('en-lname')).trim(),branch=enrollBranches().includes(ev('en-branch'))?ev('en-branch'):enrollBranchDefault();
      const same=getStudents().filter(s=>s.lname.trim().toLowerCase()===lname.toLowerCase()&&s.branch===branch);
      const sib=ev('en-discount','none')==='sibling';
      if(!same.length){
        if(sib){toast(`A sibling discount needs a sibling already enrolled in ${branch}. No enrolled student is named ${lname}. Choose another discount in step 4.`,'error');return}
        finalizeEnrollment({mode:'new'});return;
      }
      const users=DB.get('users')||[];
      openForm('Possible siblings found',`
        <p>${same.length===1?'One enrolled student has':`${same.length} enrolled students have`} the last name <strong>${esc(lname)}</strong>:</p>
        <ul class="sib-list">${same.map(s=>{const g=users.find(u=>u.id===s.guardianId);return`<li><strong>${esc(s.fname)} ${esc(s.lname)}</strong> · Grade ${s.grade}${s.section?' - '+esc(s.section):''}<br><span class="td-muted">Guardian account: ${g?esc(fullName(g))+' ('+esc(g.username)+')':'none yet'}</span></li>`}).join('')}</ul>
        <fieldset class="avail-set"><legend>Is ${esc(ev('en-fname'))} a sibling of ${same.length===1?'this student':'one of them'}?</legend>
          <label class="radio-row"><input type="radio" name="gd-sib" value="yes" onchange="gdRefresh()" ${sib?'checked':''}> Yes, they are siblings</label>
          <label class="radio-row"><input type="radio" name="gd-sib" value="no" onchange="gdRefresh()" ${sib?'disabled':''}> No, not related${sib?' (not possible with a sibling discount)':''}</label></fieldset>
        <div id="gd-more" ${sib?'':'hidden'}>
          <div class="form-group"><label class="form-label" for="gd-which">Sibling</label><select class="form-input" id="gd-which" onchange="gdRefresh()">${same.map(s=>`<option value="${s.id}">${esc(s.fname)} ${esc(s.lname)} (Grade ${s.grade})</option>`).join('')}</select></div>
          <fieldset class="avail-set"><legend>Guardian account</legend>
            <label class="radio-row"><input type="radio" name="gd-acct" value="existing" checked onchange="gdRefresh()"> <span id="gd-existing-label">Use the sibling's guardian account</span></label>
            <label class="radio-row"><input type="radio" name="gd-acct" value="new" onchange="gdRefresh()" ${sib?'disabled':''}> Create a separate guardian account${sib?' (not allowed with a sibling discount)':''}</label></fieldset>
        </div><div id="gd-msg" role="alert"></div>`,
        [['Back','btn-outline',"closeModal('modal-form')"],['Confirm enrollment','btn-primary','gdSubmit()']]);
      gdRefresh();
    }
    function gdRefresh(){
      const yes=(document.querySelector('input[name=gd-sib]:checked')||{}).value==='yes';
      const more=document.getElementById('gd-more');if(more)more.hidden=!yes;
      const s=studentById(Number((document.getElementById('gd-which')||{}).value));
      const g=s&&s.guardianId?(DB.get('users')||[]).find(u=>u.id===s.guardianId):null;
      const lab=document.getElementById('gd-existing-label');
      if(lab)lab.textContent=g?`Use the existing account of ${fullName(g)} (${g.username})`:`${s?s.fname:'The sibling'} has no guardian account yet: create one shared account for both`;
    }
    function gdSubmit(){
      const ans=(document.querySelector('input[name=gd-sib]:checked')||{}).value;
      if(!ans){document.getElementById('gd-msg').innerHTML='<div class="alert-box alert-danger"><p>Choose whether the students are siblings.</p></div>';return}
      if(ans==='no'){closeModal('modal-form');finalizeEnrollment({mode:'new'});return}
      const sibId=Number(document.getElementById('gd-which').value);const acct=(document.querySelector('input[name=gd-acct]:checked')||{}).value||'existing';
      closeModal('modal-form');finalizeEnrollment({mode:acct==='new'?'new':'link',siblingId:sibId});
    }
    async function finalizeEnrollment(decision){
      const btn=document.getElementById('enroll-next');if(btn){btn.disabled=true;btn.textContent='Saving…'}
      try{
        const fname=String(ev('en-fname')).trim(),lname=String(ev('en-lname')).trim();
        const grade=ev('en-grade','7'),strand=ev('en-strand','JHS'),branch=enrollBranches().includes(ev('en-branch'))?ev('en-branch'):enrollBranchDefault();
        const transferee=ev('en-transfer')==='yes';const lrn=transferee?String(ev('en-lrn-manual')).trim():ev('en-lrn-auto');
        if(!/^\d{12}$/.test(lrn||''))throw new Error('The LRN must be exactly 12 digits (step 1).');
        if(getStudents().some(s=>s.lrn===lrn))throw new Error(transferee?'This LRN already belongs to an enrolled student (step 1).':'This LRN is already used. Start over to get a new one.');
        const voucher=ev('en-voucher'),discount=ev('en-discount','none');
        const sibling=decision.siblingId?studentById(decision.siblingId):null;
        const sibGuardian=sibling&&sibling.guardianId?(DB.get('users')||[]).find(u=>u.id===sibling.guardianId):null;
        const needNew=decision.mode==='new'||(decision.mode==='link'&&!sibGuardian);
        const pw=needNew?SEC.randomPassword():null;const hash=needNew?await SEC.hash(pw):null;
        const reqs={};ENROLL_REQS.forEach(([id])=>{const f=enrollData['en-doc-'+id];reqs[REQ_KEY[id]]=f?{status:enrollData[id]?'completed':'submitted',file:f,updatedAt:new Date().toISOString(),by:fullName(currentUser())}:{status:'pending'}});
        const details={gender:ev('en-gender'),dob:ev('en-dob'),birthplace:ev('en-birthplace'),religion:ev('en-religion'),age:ev('en-age'),siblings:ev('en-siblings'),transferee:ev('en-transfer'),schoolLastAttended:ev('en-schoollast'),scholarshipGrant:ev('en-scholarship'),
          vaccinated:ev('en-vaccinated'),vaxBrand:ev('en-vaxbrand'),vaxDate1:ev('en-vaxdate1'),vaxDate2:ev('en-vaxdate2'),
          guardianName:ev('en-guardian-name'),guardianEmail:String(ev('en-guardian-email')).trim().toLowerCase(),guardianRelationship:ev('en-guardian-relationship'),guardianEducation:ev('en-guardian-education'),guardianOccupation:ev('en-guardian-occupation'),guardianIncome:ev('en-guardian-income'),
          address:ev('en-address'),contact:ev('en-contact'),motherName:ev('en-mother-name'),motherOccupation:ev('en-mother-occupation'),fatherName:ev('en-father-name'),fatherOccupation:ev('en-father-occupation'),
          guardianSignature:enrollData['en-guardian-sig']||'',studentSignature:enrollData['en-student-sig']||'',verifiedBy:fullName(currentUser()),verifiedAt:now()};
        const creds=[];let sid,pid=null;
        DB.tx(()=>{
          const users=DB.get('users')||[];
          let gid=sibGuardian&&decision.mode==='link'?sibGuardian.id:null;
          if(needNew){
            const g=guardianRecord({name:ev('en-guardian-name'),relationship:ev('en-guardian-relationship'),contact:ev('en-contact'),email:String(ev('en-guardian-email')).trim().toLowerCase(),studentLname:lname,lrn,branch},hash,users);
            DB.push('users',g);gid=g.id;
            creds.push({title:`${fullName(g)} (guardian)`,username:g.username,password:pw,students:[fname+' '+lname].concat(decision.mode==='link'&&sibling?[sibling.fname+' '+sibling.lname]:[]).join(', ')});
            auditLog('Guardian account created','users',g.id,`${fullName(g)} (${g.username}) for ${fname} ${lname}`);
            if(decision.mode==='link'&&sibling){DB.update('students',sibling.id,{guardianId:g.id});auditLog('Guardian linked','students',sibling.id,`${sibling.fname} ${sibling.lname} linked to ${g.username}`)}
          }else{auditLog('Guardian linked','users',gid,`${fname} ${lname} added to existing guardian account ${sibGuardian.username}`)}
          const chosen=sectionById(Number(ev('en-section')));
          const sec=chosen&&chosen.branch===branch&&String(chosen.grade)===String(grade)?chosen:pickSection(grade,branch,strand);   /* never a section from another branch or grade */
          if(!sec)throw new Error(`${branch} has no Grade ${grade} section yet. Add one under Sections, then confirm again.`);
          sid=DB.nextId('students');
          DB.push('students',{id:sid,lrn,fname,lname,grade,sectionId:sec?sec.id:null,section:sec?sec.name:'',strand,branch,sy:SY_KEY,status:'enrolled',fees:feesFor(grade),
            voucher:voucher||'',voucherAmt:voucher?VOUCHER_AMT[voucher]:0,voucherStatus:voucher?'pending':'none',discount,
            ...(voucher?{voucherGround:ev('en-vground'),voucherProof:enrollData['en-doc-vproof']||null,voucherAppliedAt:new Date().toISOString()}:{}),guardianId:gid,requirements:reqs,enrollmentDetails:details,enrolledAt:new Date().toISOString(),enrolledBy:fullName(currentUser()),balance:0});
          recomputeStudent(sid);
          if(discount==='sibling'&&sibling&&sibling.discount!=='sibling'){/* the sibling keeps their own discount; the link itself is what the policy requires */}
          auditLog('Student enrolled','students',sid,`${fname} ${lname} - Grade ${grade} ${strand} · LRN ${lrn}`);
          const amt=parseFloat(ev('en-pay-amt'))||0;
          if(amt>0)pid=postPayment({sid,amount:Math.round(amt*100)/100,channel:ev('en-pay-ch','cash'),type:'enrollment',notes:'First payment at enrollment',ref:String(ev('en-pay-ref')).trim()});
        });
        if(!voucher&&enrollData['en-doc-vproof'])FILES.del(enrollData['en-doc-vproof'].id).catch(()=>{});   /* proof uploaded, then voucher dropped */
        localStorage.removeItem('mtcgs_'+draftKey());enrollData={};enrollStep=1;
        navigate('enroll');   /* a fresh form under the pop-up, so closing it any way (not only Done) leaves no stuck "Saving…" button */
        window.__lastCreds=creds;
        const s=studentById(sid);
        openForm('Enrollment complete',`<div class="alert-box alert-success"><p>✓ ${esc(fname)} ${esc(lname)} is enrolled</p><small>LRN ${esc(lrn)} · Grade ${esc(grade)}${s.section?' - '+esc(s.section):''} · balance ${peso(s.balance)}</small></div>
          ${creds.length?`<h3 class="form-label" style="margin-top:1rem">Guardian sign-in</h3>${credentialsHTML(creds)}`:`<p style="margin-top:.75rem">Linked to the existing guardian account <strong>${esc(sibGuardian.username)}</strong>. The guardian sees both students on their dashboard.</p>`}`,
          [...(creds.length?[['Print guardian slip','btn-outline','printCredentials(window.__lastCreds)']]:[]),...(pid?[['View receipt','btn-outline',`closeModal('modal-form');showOR(${pid})`]]:[]),['Done','btn-primary',"window.__lastCreds=null;closeModal('modal-form');navigate('students')"]]);
      }catch(e){toast('Enrollment was not saved: '+e.message,'error');if(btn){btn.disabled=false;btn.textContent='Confirm enrollment ✓'}}
    }

    /* ── Removing a student: reasons are required and kept; the guardian account goes only if nobody else uses it ── */
    const REMOVAL_REASONS=['Transferred to another school','Stopped schooling / dropped out','Family relocated','Financial reasons','Health reasons','Duplicate or wrong record'];
    function removeStudent(sid){
      if(!canRemoveStudents()){toast('Your role cannot remove students.','error');return}
      const s=studentById(sid);if(!s)return;
      const g=s.guardianId?(DB.get('users')||[]).find(u=>u.id===s.guardianId):null;
      const others=g?guardianStudents(g.id).filter(x=>x.id!==sid):[];
      openForm(`Remove ${s.fname} ${s.lname}?`,`
        <p>This removes the student from the enrollment list. Payments and receipts stay in the records, and the removal is logged.</p>
        <fieldset class="avail-set"><legend>Reason for removal (choose at least one)</legend>
          ${REMOVAL_REASONS.map((r,i)=>`<label class="radio-row"><input type="checkbox" class="rm-r" value="${esc(r)}"> ${esc(r)}</label>`).join('')}
          <label class="radio-row"><input type="checkbox" id="rm-other-cb" onchange="document.getElementById('rm-other').disabled=!this.checked;if(this.checked)document.getElementById('rm-other').focus()"> Others (please specify)</label>
          <label class="sr-only" for="rm-other">Other reason</label><input class="form-input" id="rm-other" disabled maxlength="200" placeholder="Describe the reason">
        </fieldset>
        <div class="alert-box ${others.length?'alert-info':'alert-warn'}"><p>Guardian account</p><small>${!g?'This student has no guardian account.':others.length?`${esc(fullName(g))} (${esc(g.username)}) stays active because it is still linked to ${others.map(o=>esc(o.fname+' '+o.lname)).join(', ')}. Only ${esc(s.fname)} is unlinked.`:`${esc(fullName(g))} (${esc(g.username)}) has no other students, so the account will be deleted.`}</small></div>
        ${s.excess>0?`<div class="alert-box alert-warn"><p>Refund still owed: ${peso(s.excess)}</p><small>The refund record is kept so it can still be released.</small></div>`:''}
        <div id="rm-msg" role="alert"></div>`,
        [['Cancel','btn-outline',"closeModal('modal-form')"],['Remove student','btn-danger',`doRemoveStudent(${sid})`]]);
    }
    function doRemoveStudent(sid){
      const s=studentById(sid);if(!s)return;
      const reasons=[...document.querySelectorAll('.rm-r:checked')].map(x=>x.value);
      const otherOn=document.getElementById('rm-other-cb').checked,other=document.getElementById('rm-other').value.trim();
      const msg=t=>{document.getElementById('rm-msg').innerHTML=`<div class="alert-box alert-danger"><p>${t}</p></div>`};
      if(!reasons.length&&!otherOn)return msg('Choose at least one reason.');
      if(otherOn&&other.length<3)return msg('Describe the other reason.');
      const all=otherOn?reasons.concat('Others: '+other):reasons;
      try{DB.tx(()=>{
        const g=s.guardianId?(DB.get('users')||[]).find(u=>u.id===s.guardianId):null;
        const others=g?guardianStudents(g.id).filter(x=>x.id!==sid):[];
        DB.push('removed_students',{...s,removalId:DB.nextId('removed_students'),reasons:all,removedAt:new Date().toISOString(),removedBy:fullName(currentUser()),removedById:currentUser().id,removedByRole:currentUser().role,guardianDeleted:!!(g&&!others.length)});
        DB.delete('students',sid);
        auditLog('Student removed','students',sid,`${s.fname} ${s.lname} (LRN ${s.lrn}) · reason: ${all.join('; ')}`);
        if(g&&!others.length){DB.delete('users',g.id);auditLog('Guardian account deleted','users',g.id,`${fullName(g)} (${g.username}): no students linked`)}
        else if(g)auditLog('Guardian account kept','users',g.id,`${g.username} still linked to ${others.map(o=>o.fname+' '+o.lname).join(', ')}`);
        notifyBranchHead(s.branch,`Student removed: ${s.fname} ${s.lname} (Grade ${s.grade}) — ${all.join('; ')}`);
      })}catch(e){return msg('Nothing was removed: '+e.message)}
      closeModal('modal-form');toast(`${s.fname} ${s.lname} was removed.`);navigate('students');
    }

    /* ═══════════════ REQUIREMENTS TRACKER ═══════════════
       Each requirement is Pending (no file) → Submitted (file uploaded) → Completed (original checked by staff).
       A requirement can never be Completed without an attachment. */
    const REQ_KEY={'en-req-sf9':'sf9','en-req-goodmoral':'goodMoral','en-req-psa':'psa'};
    const REQS=[['sf9','Report card (SF9)'],['goodMoral','Good moral certificate'],['psa','PSA birth certificate']];
    const REQ_SHORT={sf9:'Report card',goodMoral:'Good moral',psa:'PSA'};
    const REQ_LABEL={pending:'Pending',submitted:'Submitted',completed:'Completed'};
    const reqNeeded=s=>REQS;   /* every student needs the same three documents */
    const reqOf=(s,k)=>((s.requirements||{})[k])||{status:'pending'};
    const reqDone=s=>reqNeeded(s).every(([k])=>reqOf(s,k).status==='completed');
    const canEditReqs=()=>['registrar','branch'].includes(currentUser()?.role);
    function renderRequirements(){
      const st=getStudents().filter(inMyBranch).sort((a,b)=>a.lname.localeCompare(b.lname));
      const all=st.flatMap(s=>reqNeeded(s).map(([k])=>reqOf(s,k).status));
      document.getElementById('main-content').innerHTML=`
      <div class="stats-grid fade-up">
        <div class="stat-card sc-green"><div class="stat-label">Students complete</div><div class="stat-val">${st.filter(reqDone).length}<span class="stat-of"> / ${st.length}</span></div></div>
        <div class="stat-card sc-gold"><div class="stat-label">Submitted, to check</div><div class="stat-val">${all.filter(x=>x==='submitted').length}</div><div class="stat-change sc-neutral">files waiting for the original to be checked</div></div>
        <div class="stat-card sc-red"><div class="stat-label">Still missing</div><div class="stat-val">${all.filter(x=>x==='pending').length}</div><div class="stat-change sc-neutral">no file uploaded yet</div></div>
        <div class="stat-card sc-navy"><div class="stat-label">Completed items</div><div class="stat-val">${all.filter(x=>x==='completed').length}</div></div>
      </div>
      <div class="card fade-up d2"><div class="card-header"><div><div class="card-title">Requirements tracker</div><div class="card-sub">Select a student to upload, preview or complete their documents</div></div>
        <div class="req-legend">${chip('req','pending','Pending: no file')} ${chip('req','submitted','Submitted: file uploaded')} ${chip('req','completed','Completed: original checked')}</div></div>
      <div class="card-body">${dataTable('req',{rows:st,caption:'Requirements per student',placeholder:'Search name, LRN…',search:stuSearch,
        filters:[gradeFilter,sectionFilter(),{k:'state',label:'Progress',opts:[['complete','Complete'],['incomplete','Incomplete'],['tocheck','Has files to check']],test:(s,v)=>v==='complete'?reqDone(s):v==='incomplete'?!reqDone(s):reqNeeded(s).some(([k])=>reqOf(s,k).status==='submitted')},
          {k:'missing',label:'Missing',opts:REQS.map(([k,l])=>[k,l]),test:(s,v)=>reqNeeded(s).some(([k])=>k===v)&&reqOf(s,v).status!=='completed'}],
        cols:[{h:'Student',v:s=>`<button class="link-cell" onclick="openReqPanel(${s.id})">${stuName(s)}</button>`},{h:'Grade',v:s=>gradeChip(s.grade)},{h:'Section',v:s=>sectionChip(sectionById(s.sectionId))},
          {h:'Progress',v:s=>{const n=reqNeeded(s),d=n.filter(([k])=>reqOf(s,k).status==='completed').length;return`<div class="req-prog" role="img" aria-label="${d} of ${n.length} completed"><div style="width:${Math.round(d/n.length*100)}%"></div></div><span class="td-muted">${d}/${n.length}</span>`}},
          {h:'Documents',v:s=>`<div class="req-pills">${REQS.map(([k])=>{const need=reqNeeded(s).some(([x])=>x===k);if(!need)return`<span class="req-pill na" title="${REQ_SHORT[k]}: not required">${REQ_SHORT[k]}</span>`;const st_=reqOf(s,k).status;return`<button class="req-pill tg c${CHIP_MAP.req[st_]}" onclick="openReqPanel(${s.id})" aria-label="${REQ_SHORT[k]}: ${REQ_LABEL[st_]}. Open documents of ${esc(s.fname)} ${esc(s.lname)}">${st_==='completed'?'✓':st_==='submitted'?'●':'○'} ${REQ_SHORT[k]}</button>`}).join('')}</div>`},
          {h:'Status',v:s=>reqDone(s)?'<span class="badge bg-green">Complete</span>':'<span class="badge bg-warn">Incomplete</span>'}]})}</div></div>`;
    }
    function openReqPanel(sid){
      const s=studentById(sid);if(!s)return;const can=canEditReqs();
      openView(`Requirements · ${s.fname} ${s.lname}`,`<div class="chips" style="margin-bottom:.75rem">${gradeChip(s.grade)} ${sectionChip(sectionById(s.sectionId))} <span class="td-muted">LRN ${esc(s.lrn)}</span></div>
        <div class="req-list">${reqNeeded(s).map(([k,label])=>{const r=reqOf(s,k);return`<div class="req-item">
          <div class="req-main"><div class="req-name">${esc(label)}</div><div class="req-state">${chip('req',r.status,REQ_LABEL[r.status])}${r.file?` <span class="td-muted">${esc(r.file.name)} · ${(r.file.size/1024).toFixed(0)} KB · ${esc((r.updatedAt||'').slice(0,10))}${r.completedBy?' · checked by '+esc(r.completedBy):''}</span>`:''}</div></div>
          <div class="row-actions">
            ${r.file?`<button class="btn-outline btn-sm" onclick="openStoredFile('${r.file.id}')">Preview</button><button class="btn-outline btn-sm" onclick="openStoredFile('${r.file.id}',true)">Download</button>`:''}
            ${can?`<label class="btn-outline btn-sm req-up">${r.file?'Replace':'Upload'}<input type="file" class="sr-only" accept=".jpg,.jpeg,.png,.webp,.pdf,image/jpeg,image/png,image/webp,application/pdf" onchange="uploadRequirement(event,${sid},'${k}')"></label>`:''}
            ${can&&r.status==='submitted'?`<button class="btn-primary btn-sm" onclick="setReqStatus(${sid},'${k}','completed')">Mark completed</button>`:''}
            ${can&&r.status==='completed'?`<button class="btn-outline btn-sm" onclick="setReqStatus(${sid},'${k}','submitted')">Undo completed</button>`:''}
            ${can&&r.status==='pending'?`<button class="btn-primary btn-sm" disabled title="Upload a file first">Mark completed</button>`:''}
          </div></div>`}).join('')}</div>
        <p class="td-muted" style="margin-top:.6rem">Accepted: JPG, PNG, WEBP or PDF up to 5 MB. Replacing a file sets the item back to Submitted until the new original is checked.</p>`,{noPrint:true});
    }
    async function uploadRequirement(e,sid,k){
      const f=e.target.files[0];if(!f)return;
      if(!canEditReqs()){toast('Your role cannot upload requirements.','error');return}
      try{
        const meta=await storeUpload(f,{studentId:sid,req:k});
        const s=studentById(sid);const reqs={...(s.requirements||{})};const old=reqs[k]&&reqs[k].file;
        reqs[k]={status:'submitted',file:meta,updatedAt:new Date().toISOString(),by:fullName(currentUser())};
        DB.update('students',sid,{requirements:reqs});
        if(old&&old.id&&old.id!==meta.id)FILES.del(old.id).catch(()=>{});
        auditLog(old?'Requirement replaced':'Requirement uploaded','students',sid,`${s.fname} ${s.lname}: ${REQ_SHORT[k]} (${f.name})`);
        toast(`${REQ_SHORT[k]} uploaded for ${s.fname}.`);
      }catch(err){toast(err.message,'error')}
      openReqPanel(sid);
    }
    function setReqStatus(sid,k,status){
      if(!canEditReqs())return;
      const s=studentById(sid);const reqs={...(s.requirements||{})};const r=reqs[k]||{status:'pending'};
      if(status==='completed'&&!r.file){toast('Upload the document before marking it completed.','error');return}
      reqs[k]={...r,status,...(status==='completed'?{completedBy:fullName(currentUser()),completedAt:new Date().toISOString()}:{completedBy:null,completedAt:null})};
      DB.update('students',sid,{requirements:reqs});
      auditLog(status==='completed'?'Requirement completed':'Requirement reopened','students',sid,`${s.fname} ${s.lname}: ${REQ_SHORT[k]}`);
      openReqPanel(sid);
    }
    const toggleReq=(sid,k)=>openReqPanel(sid);

    /* ═══════════════ SCHEDULE ISSUES (typed, colour-coded) ═══════════════
       teacher  = a teacher booked in two classes at once
       room     = two classes in the same room at once
       homeroom = an adviser's flag ceremony / RHGP overlaps another class
       unassigned = a period with no teacher */
    const ISSUE_LABEL={teacher:'Teacher clash',room:'Room clash',homeroom:'Homeroom clash',unassigned:'No teacher'};
    function scheduleIssues(tts){
      tts=tts||getTimetables();
      const secMap=new Map(getSections().map(s=>[s.id,s]));
      const ents=[];const rooms=[];const out=[];
      tts.forEach(tt=>{const sec=secMap.get(tt.sectionId);if(!sec)return;
        (tt.rows||[]).forEach(r=>{
          if(r.k==='flag'){if(sec.adviser)WEEKDAYS.forEach((d,i)=>ents.push({teacher:sec.adviser,day:i,s:r.s,e:r.e,label:i===0?'Flag Ceremony':'RHGP (homeroom)',sectionId:sec.id,kind:'flag'}));return}
          if(r.k!=='sub')return;
          (r.c||[]).forEach((c,i)=>{if(!c||!c.sub)return;const t=c.t==='@adviser'?sec.adviser:c.t;const label=subjLabel(c.sub,sec);
            if(t)ents.push({teacher:t,day:i,s:r.s,e:r.e,label,sectionId:sec.id,kind:'sub',room:c.room});
            else out.push({type:'unassigned',day:i,s:r.s,e:r.e,a:{label,sectionId:sec.id,s:r.s,e:r.e,day:i}});
            if(c.room)rooms.push({room:c.room.trim().toLowerCase(),roomName:c.room.trim(),day:i,s:r.s,e:r.e,label,sectionId:sec.id,teacher:t});});
        });});
      findConflicts(ents).forEach(c=>out.push({type:c.a.kind==='flag'||c.b.kind==='flag'?'homeroom':'teacher',teacher:c.teacher,day:c.day,s:Math.max(c.a.s,c.b.s),e:Math.min(c.a.e,c.b.e),a:c.a,b:c.b}));
      const byRoom={};rooms.forEach(r=>(byRoom[r.room]=byRoom[r.room]||[]).push(r));
      Object.values(byRoom).forEach(list=>{for(let i=0;i<list.length;i++)for(let j=i+1;j<list.length;j++){const a=list[i],b=list[j];if(a.day===b.day&&a.s<b.e&&b.s<a.e&&a.sectionId!==b.sectionId)out.push({type:'room',room:a.roomName,day:a.day,s:Math.max(a.s,b.s),e:Math.min(a.e,b.e),a,b})}});
      return out.filter(x=>inMyBranch(secMap.get(x.a.sectionId)||{})).sort((x,y)=>x.day-y.day||x.s-y.s);
    }
    const issueKey=x=>[x.type,x.teacher||x.room||'',x.day,x.a.sectionId,x.a.s,x.b?x.b.sectionId:'',x.b?x.b.s:''].join('|');
    const issueWho=x=>x.type==='room'?`Room ${esc(x.room)}`:x.type==='unassigned'?'—':esc(tName(x.teacher));
    const issueClass=e=>e?`${esc(e.label)} · ${esc(secLabel(sectionById(e.sectionId)))} (${fmtRange(e.s,e.e)})`:'';
    function viewAllClashes(){
      const list=scheduleIssues();const manage=canManageSchool();
      TBL.clash=TBL.clash||{q:'',f:{},page:1,size:25};
      openView('All schedule clashes',`
        <div class="clash-legend">${Object.entries(ISSUE_LABEL).map(([k,l])=>`${chip('conflict',k,l)} <span class="td-muted">${list.filter(x=>x.type===k).length}</span>`).join(' ')}</div>
        ${dataTable('clash',{rows:list,caption:'Schedule clashes',placeholder:'Search teacher, room, subject, section…',empty:'No schedule clashes. Every teacher and room is booked once per time slot.',
          search:x=>`${ISSUE_LABEL[x.type]} ${x.type==='room'?x.room:x.teacher?tName(x.teacher):''} ${x.a.label} ${secLabel(sectionById(x.a.sectionId))} ${x.b?x.b.label+' '+secLabel(sectionById(x.b.sectionId)):''}`,
          filters:[{k:'type',label:'Type',opts:Object.entries(ISSUE_LABEL),get:x=>x.type},{k:'day',label:'Day',opts:WEEKDAYS.map((d,i)=>[i,d]),get:x=>x.day},{k:'sec',label:'Section',opts:sectionOpts(),test:(x,v)=>String(x.a.sectionId)===String(v)||(x.b&&String(x.b.sectionId)===String(v))}],
          cols:[{h:'Type',v:x=>chip('conflict',x.type,ISSUE_LABEL[x.type])},{h:'Teacher / room',v:x=>`<strong>${issueWho(x)}</strong>`},{h:'Day',v:x=>WEEKDAYS[x.day]},{h:'Overlap',v:x=>`<span class="mono">${fmtRange(x.s,x.e)}</span>`},
            {h:'Class A',v:x=>issueClass(x.a)},{h:'Class B',v:x=>x.b?issueClass(x.b):'<span class="td-muted">needs a teacher</span>'},
            {h:'<span class="sr-only">Fix</span>',label:false,v:x=>`<div class="row-actions">${[x.a.sectionId].concat(x.b?[x.b.sectionId]:[]).filter((v,i,a)=>a.indexOf(v)===i).map(id=>`<button class="btn-outline btn-sm" onclick="closeModal('modal-view');${manage?`openTTEditor(${id})`:`viewSectionTT(${id})`}">${manage?'Edit':'Open'} ${esc(sectionById(id)?sectionById(id).name:'')}</button>`).join('')}</div>`}]})}`,{noPrint:true});
    }
    function issuesSummaryHTML(list,manage){
      if(!list.length)return'<div class="alert-box alert-success"><p>✓ No clashes: every teacher and room is booked once per time slot, and every period has a teacher.</p></div>';
      const by=k=>list.filter(x=>x.type===k);
      return`<div class="clash-cards">${Object.keys(ISSUE_LABEL).filter(k=>by(k).length).map(k=>`<div class="clash-card cc-${k}"><div class="clash-num">${by(k).length}</div><div>${chip('conflict',k,ISSUE_LABEL[k])}</div></div>`).join('')}</div>
        <ul class="clash-list">${list.slice(0,5).map(x=>`<li>${chip('conflict',x.type,ISSUE_LABEL[x.type])} <strong>${issueWho(x)}</strong> · ${WEEKDAYS[x.day]} ${fmtRange(x.s,x.e)} — ${issueClass(x.a)}${x.b?` <span aria-hidden="true">⇄</span><span class="sr-only">and</span> ${issueClass(x.b)}`:''}</li>`).join('')}</ul>
        <div class="row-actions"><button class="btn-primary btn-sm" onclick="viewAllClashes()">View all schedule clashes (${list.length})</button>${manage?'<button class="btn-gold btn-sm" onclick="fixOverlaps()">✦ Regenerate to fix overlaps</button>':''}${manage&&list.some(x=>x.type==='teacher'||x.type==='unassigned')?'<button class="btn-outline btn-sm" onclick="resolveClashesNow()">Reassign teachers to clear clashes</button>':''}</div>`;
    }

    /* ═══════════════ MANUAL TIMETABLE EDITING ═══════════════
       Edits happen on a copy. Saving is refused while the edits add a clash, and the version
       before the first manual edit is kept so it can be restored. */
    let _ttEdit=null;
    function openTTEditor(secId){
      if(!canManageSchool()){toast('Only the Branch Head can edit class programs.','error');return}
      const tt=getTimetables().find(t=>t.sectionId===secId);if(!tt){toast('This section has no class program yet. Generate one first.','error');return}
      _ttEdit={sectionId:secId,rows:JSON.parse(JSON.stringify(tt.rows)),changes:0,base:new Set(scheduleIssues().filter(x=>x.a.sectionId===secId||(x.b&&x.b.sectionId===secId)).map(issueKey))};
      if(currentPage!=='timetable')navigate('timetable');else renderTimetablePage();
      setTimeout(()=>document.getElementById('tt-editor')?.scrollIntoView({behavior:'smooth',block:'start'}),50);
    }
    const editTTs=()=>{const others=getTimetables().filter(t=>t.sectionId!==_ttEdit.sectionId);const tt=getTimetables().find(t=>t.sectionId===_ttEdit.sectionId);return others.concat({...tt,rows:_ttEdit.rows})};
    const editIssues=()=>scheduleIssues(editTTs()).filter(x=>x.a.sectionId===_ttEdit.sectionId||(x.b&&x.b.sectionId===_ttEdit.sectionId));
    function ttEditorHTML(){
      const sec=sectionById(_ttEdit.sectionId);const tt=getTimetables().find(t=>t.sectionId===_ttEdit.sectionId);
      const iss=editIssues();const added=iss.filter(x=>!_ttEdit.base.has(issueKey(x)));
      const bad=new Map();iss.forEach(x=>[x.a,x.b].filter(Boolean).forEach(e=>{if(e.sectionId===_ttEdit.sectionId)bad.set(e.day+'|'+e.s,x.type)}));
      return`<div class="card fade-up tt-editor" id="tt-editor" style="margin-bottom:1rem;border:2px solid var(--navy)">
        <div class="card-header"><div><div class="card-title">Editing: ${esc(secLabel(sec))}</div><div class="card-sub">${_ttEdit.changes} change${_ttEdit.changes===1?'':'s'} not saved yet · select any class to change its subject, teacher, room, day or time</div></div>
          <div class="row-actions"><div class="seg" role="group" aria-label="Class program mode"><button type="button" aria-pressed="false" onclick="ttToView(${sec.id})">View</button><button type="button" class="active" aria-pressed="true">Edit</button></div><button class="btn-primary btn-sm" onclick="saveTTEdit()" ${added.length||!_ttEdit.changes?'disabled':''}>Save changes</button><button class="btn-outline btn-sm" onclick="cancelTTEdit()">Cancel</button>${tt.original?`<button class="btn-outline btn-sm" onclick="revertTT(${sec.id})">Revert to ${tt.originalSource==='generated'?'AI-generated':'original'} version</button>`:''}</div></div>
        <div class="card-body">
          ${added.length?`<div class="alert-box alert-danger" style="margin-bottom:.75rem"><p>⚠ ${added.length} new clash${added.length>1?'es':''}: fix ${added.length>1?'them':'it'} before saving</p><small>${added.map(x=>`${chip('conflict',x.type,ISSUE_LABEL[x.type])} ${issueWho(x)} · ${WEEKDAYS[x.day]} ${fmtRange(x.s,x.e)}: ${issueClass(x.a)}${x.b?' and '+issueClass(x.b):''}`).join('<br>')}</small></div>`
            :iss.length?`<div class="alert-box alert-warn" style="margin-bottom:.75rem"><p>${iss.length} clash${iss.length>1?'es were':' was'} already in the saved program</p><small>Saving is allowed because your edits add none. ${iss.slice(0,3).map(x=>`${ISSUE_LABEL[x.type]}: ${issueWho(x)} ${WEEKDAYS[x.day]} ${fmtRange(x.s,x.e)}`).join('; ')}</small></div>`
            :'<div class="alert-box alert-success" style="margin-bottom:.75rem"><p>✓ No clashes with these edits</p></div>'}
          ${ttGridHTML({...tt,rows:_ttEdit.rows},{edit:true,bad})}
        </div></div>`;
    }
    function editCell(ri,d){
      const r=_ttEdit.rows[ri];const c=r.c[d]||{};const sec=sectionById(_ttEdit.sectionId);
      const subs=sec.level==='JHS'?JHS_SUBJECTS:[...new Set(_ttEdit.rows.flatMap(x=>(x.c||[]).filter(Boolean).map(y=>y.sub)))];
      const teachers=myTeachers();const cur=c.t==='@adviser'?sec.adviser:c.t;
      const slots=_ttEdit.rows.map((x,i)=>[x,i]).filter(([x])=>x.k==='sub'&&(x.e-x.s)===(r.e-r.s));
      const rooms=[...new Set(getTimetables().flatMap(t=>t.rows.flatMap(x=>(x.c||[]).filter(y=>y&&y.room).map(y=>y.room))))];
      openForm(`${WEEKDAYS[d]} ${fmtRange(r.s,r.e)} · ${secLabel(sec)}`,`
        <div class="form-row"><div class="form-group"><label class="form-label" for="ce-sub">Subject</label><select class="form-input" id="ce-sub" onchange="cellPreview(${ri},${d})"><option value="">— Free period —</option>${subs.map(s=>`<option ${s===c.sub?'selected':''} value="${esc(s)}">${esc(subjLabel(s,sec))}</option>`).join('')}</select></div>
        <div class="form-group"><label class="form-label" for="ce-t">Teacher</label><select class="form-input" id="ce-t" onchange="cellPreview(${ri},${d})"><option value="">— No teacher —</option>${teachers.map(t=>`<option value="${t.id}" ${t.id===cur?'selected':''}>${esc(t.name)}${(t.subjects||[]).includes(c.sub)?' ✓':''}</option>`).join('')}</select></div></div>
        <div class="form-row"><div class="form-group"><label class="form-label" for="ce-room">Room (optional)</label><input class="form-input" id="ce-room" list="ce-rooms" value="${esc(c.room||'')}" maxlength="30" oninput="cellPreview(${ri},${d})" placeholder="e.g. Room 204"><datalist id="ce-rooms">${rooms.map(x=>`<option value="${esc(x)}">`).join('')}</datalist></div>
        <div class="form-group"><label class="form-label" for="ce-apply">Apply to</label><select class="form-input" id="ce-apply" onchange="cellPreview(${ri},${d})"><option value="day">${WEEKDAYS[d]} only</option><option value="week">Every weekday at ${fmtRange(r.s,r.e)}</option></select></div></div>
        <fieldset class="avail-set"><legend>Move this class (swaps with whatever is there)</legend><div class="form-row">
          <div class="form-group" style="margin:0"><label class="form-label" for="ce-day">Day</label><select class="form-input" id="ce-day" onchange="cellPreview(${ri},${d})">${WEEKDAYS.map((w,i)=>`<option value="${i}" ${i===d?'selected':''}>${w}</option>`).join('')}</select></div>
          <div class="form-group" style="margin:0"><label class="form-label" for="ce-slot">Time slot</label><select class="form-input" id="ce-slot" onchange="cellPreview(${ri},${d})">${slots.map(([x,i])=>`<option value="${i}" ${i===ri?'selected':''}>${fmtRange(x.s,x.e)}</option>`).join('')}</select></div></div></fieldset>
        <div id="ce-check" role="status" aria-live="polite"></div>`,
        [['Cancel','btn-outline',"closeModal('modal-form')"],['Apply change','btn-primary',`applyCell(${ri},${d})`]]);
      cellPreview(ri,d);
    }
    /* builds the candidate rows for the dialog's current values (does not touch _ttEdit) */
    function cellCandidate(ri,d){
      const rows=JSON.parse(JSON.stringify(_ttEdit.rows));
      const sub=document.getElementById('ce-sub').value,t=document.getElementById('ce-t').value||null,room=document.getElementById('ce-room').value.trim();
      const apply=document.getElementById('ce-apply').value,nd=Number(document.getElementById('ce-day').value),nri=Number(document.getElementById('ce-slot').value);
      const cell=sub?{sub,t,...(room?{room}:{})}:null;
      const days=apply==='week'?[0,1,2,3,4]:[d];
      if(nd!==d||nri!==ri){if(apply==='week')return{rows:null,err:'Moving applies to one day at a time. Choose “'+WEEKDAYS[d]+' only”.'};
        const other=rows[nri].c[nd]||null;rows[nri].c[nd]=cell;rows[ri].c[d]=other;}
      else days.forEach(x=>{rows[ri].c[x]=cell?{...cell}:null});
      return{rows,targets:nd!==d||nri!==ri?[[nri,nd],[ri,d]]:days.map(x=>[ri,x])};
    }
    function cellPreview(ri,d){
      const box=document.getElementById('ce-check');const cand=cellCandidate(ri,d);
      if(cand.err){box.innerHTML=`<div class="alert-box alert-warn"><p>${esc(cand.err)}</p></div>`;return}
      const keep=_ttEdit.rows;_ttEdit.rows=cand.rows;const iss=editIssues();_ttEdit.rows=keep;
      const hit=iss.filter(x=>!_ttEdit.base.has(issueKey(x))&&[x.a,x.b].filter(Boolean).some(e=>e.sectionId===_ttEdit.sectionId&&cand.targets.some(([i,dd])=>cand.rows[i].s===e.s&&dd===e.day)));
      box.innerHTML=hit.length?`<div class="alert-box alert-danger"><p>⚠ This change causes ${hit.length} clash${hit.length>1?'es':''}</p><small>${hit.map(x=>`${chip('conflict',x.type,ISSUE_LABEL[x.type])} ${issueWho(x)} · ${WEEKDAYS[x.day]} ${fmtRange(x.s,x.e)}: ${issueClass(x.b&&x.b.sectionId!==_ttEdit.sectionId?x.b:x.a)}`).join('<br>')}</small></div>`
        :'<div class="alert-box alert-success"><p>✓ No clash for this change</p></div>';
    }
    function applyCell(ri,d){
      const cand=cellCandidate(ri,d);if(cand.err){toast(cand.err,'error');return}
      _ttEdit.rows=cand.rows;_ttEdit.changes++;closeModal('modal-form');
      const box=document.getElementById('tt-editor');if(box)box.outerHTML=ttEditorHTML();
    }
    function cancelTTEdit(){if(_ttEdit&&_ttEdit.changes&&!confirm('Discard your unsaved changes to this class program?'))return;_ttEdit=null;renderTimetablePage()}
    function ttToView(secId){cancelTTEdit();if(!_ttEdit)viewSectionTT(secId)}
    function saveTTEdit(){
      if(!_ttEdit)return;
      const iss=editIssues();const added=iss.filter(x=>!_ttEdit.base.has(issueKey(x)));
      if(added.length){toast('Fix the new clashes before saving.','error');return}
      const sec=sectionById(_ttEdit.sectionId);
      if(!confirm(`Save ${_ttEdit.changes} change${_ttEdit.changes===1?'':'s'} to ${secLabel(sec)}?`))return;
      const tts=getTimetables();const i=tts.findIndex(t=>t.sectionId===_ttEdit.sectionId);const tt=tts[i];
      tts[i]={...tt,rows:_ttEdit.rows,edited:true,editedAt:new Date().toISOString(),editedBy:fullName(currentUser()),
        original:tt.original||JSON.parse(JSON.stringify(tt.rows)),originalSource:tt.originalSource||tt.source||'imported'};
      DB.set('timetables',tts);
      auditLog('Timetable edited','timetables',tt.id,`${secLabel(sec)}: ${_ttEdit.changes} manual change(s)`);
      _ttEdit=null;toast('Class program saved.');renderTimetablePage();
    }
    function revertTT(secId){
      const tts=getTimetables();const i=tts.findIndex(t=>t.sectionId===secId);const tt=tts[i];if(!tt||!tt.original)return;
      const others=tts.filter(t=>t.sectionId!==secId);
      const after=scheduleIssues(others.concat({...tt,rows:tt.original})).filter(x=>x.a.sectionId===secId||(x.b&&x.b.sectionId===secId));
      if(!confirm(`Restore the ${tt.originalSource==='generated'?'AI-generated':'original'} version of ${secLabel(sectionById(secId))}? All manual edits are lost.${after.length?`\n\nNote: the restored version has ${after.length} clash${after.length>1?'es':''} with the current schedules.`:''}`))return;
      tts[i]={...tt,rows:tt.original,source:tt.originalSource||tt.source,edited:false,original:null,originalSource:null,editedAt:null,editedBy:null};
      DB.set('timetables',tts);auditLog('Timetable reverted','timetables',tt.id,`${secLabel(sectionById(secId))} restored to the ${tt.originalSource||'original'} version`);
      _ttEdit=null;toast('Original version restored.');renderTimetablePage();
    }
    /* ═══════════════ RESOLVE SCHEDULE CLASHES ═══════════════
       Clears teacher clashes and empty periods with as little change as possible:
       1. a clashing class (Junior High side first) or an empty period is given to another teacher
          who is qualified, free at every one of that class's meetings, in the same branch, and stays
          within 6 hours (360 min) of teaching a day (Magna Carta for Public School Teachers, RA 4670);
       2. only if nobody fits is a new teacher added for that subject.
       A class keeps one teacher for the whole week, so a subject is reassigned for all its days at once. */
    const DAY_CAP=360;
    const SHS_ALIAS=[[/PRACTICAL\s*RESEARCH/i,'Practical Research 2'],[/GEN[.,\s]*BIO/i,'General Biology'],[/GEN[.,\s]*CHEM/i,'General Chemistry'],
      [/GEN[.,\s]*PHYS/i,'General Physics'],[/ELSCI|EARTH\s*(AND|&)\s*LIFE/i,'Earth and Life Science'],[/BARTENDING/i,'Bartending'],
      [/ORG[.\s]*MAN/i,'Organization and Management'],[/BUS[.\s]*FIN/i,'Business Finance'],[/BUS[.\s]*MATH/i,'Business Math'],[/IWRB/i,'IWRB'],
      [/UCSP/i,'UCSP'],[/DIASS/i,'DIASS'],[/PHILO/i,'Intro to Philosophy'],[/KOMUNIKASYON|KOMPAN/i,'Komunikasyon at Pananaliksik'],
      [/ORAL\s*COM/i,'Oral Communication'],[/\bMIL\b|MEDIA\s*AND\s*INFO/i,'MIL'],[/EMP[.\s]*TECH/i,'Empowerment Technologies'],
      [/PRE[-\s]*CAL/i,'Pre-Calculus'],[/GEN[.,\s]*MATH/i,'General Mathematics'],[/FABM/i,'FABM 2'],[/CREATIVE\s*WRIT/i,'Creative Writing'],[/\bPPG\b/i,'PPG']];
    const isPE=sub=>/(^|[^A-Z])P\.?\s?E\.?($|[^A-Z])/i.test(' '+sub+' ');
    function shsSubjectOf(sub){const hit=SHS_ALIAS.find(([re])=>re.test(sub));return hit?hit[1]:isPE(sub)?'PE':String(sub).replace(/\s+/g,' ').trim()}
    function teacherQualified(t,sub,sec){
      if(sec.level==='JHS'||Number(sec.grade)<=10)return(t.subjects||[]).includes(sub);
      const want=shsSubjectOf(sub).toLowerCase();
      if(want==='pe')return(t.subjects||[]).includes('MAPEH')||(t.shs||[]).some(x=>/\bPE\b/i.test(x));
      return(t.shs||[]).some(x=>x.toLowerCase().includes(want)||want.includes(x.toLowerCase()));
    }
    /* every booked minute, per teacher, across all branches (a teacher cannot be in two places in any branch) */
    function bookings(tts,skip){
      const secMap=new Map(getSections().map(s=>[s.id,s]));const out=[];
      tts.forEach(tt=>{const sec=secMap.get(tt.sectionId);if(!sec)return;
        (tt.rows||[]).forEach((r,ri)=>{
          if(r.k==='flag'&&sec.adviser){WEEKDAYS.forEach((_,d)=>out.push({teacher:sec.adviser,day:d,s:r.s,e:r.e,mins:r.e-r.s}));return}
          if(r.k!=='sub')return;
          (r.c||[]).forEach((c,d)=>{if(!c||!c.sub||skip&&skip(tt.sectionId,ri,d))return;const t=c.t==='@adviser'?sec.adviser:c.t;if(t)out.push({teacher:t,day:d,s:r.s,e:r.e,mins:r.e-r.s})});
        });});
      return out;
    }
    /* the class a cell belongs to: same section, same subject, same teacher (or no teacher), every day */
    function classGroup(tt,sec,sub,teacher){
      const cells=[];const jhs=Number(sec.grade)<=10;const key=x=>jhs?x:shsSubjectOf(x);   /* Senior High labels vary by day ("ORG. MAN- ABM/GAS" vs "... IN 3 PLUS 1"), so match the subject itself */
      (tt.rows||[]).forEach((r,ri)=>{if(r.k!=='sub')return;(r.c||[]).forEach((c,d)=>{if(!c||key(c.sub)!==key(sub))return;const t=c.t==='@adviser'?sec.adviser:c.t;if((t||null)===(teacher||null))cells.push({ri,d,s:r.s,e:r.e})})});
      return cells;
    }
    function availableFor(t,sec,cells,busy){
      if(t.branch&&sec.branch&&t.branch!==sec.branch)return false;
      const mine=busy.filter(b=>b.teacher===t.id);
      for(const c of cells){
        if(mine.some(b=>b.day===c.d&&b.s<c.e&&c.s<b.e))return false;
        const bt=BATCHES[sec.batch];const pi=bt?bt.periods.findIndex(p=>p[0]===c.s):-1;
        if(pi>=0&&t.avail&&t.avail[sec.batch]&&t.avail[sec.batch][pi]===false)return false;
      }
      for(let d=0;d<5;d++){const add=cells.filter(c=>c.d===d).reduce((a,c)=>a+(c.e-c.s),0);if(!add)continue;
        if(mine.filter(b=>b.day===d).reduce((a,b)=>a+b.mins,0)+add>DAY_CAP)return false}
      return true;
    }
    const NEW_TEACHER_NAMES=['Ms. Camille Reyes','Sir Dominic Santos','Ms. Patricia Lim','Sir Rafael Cruz','Ms. Jasmine Tan','Sir Nathan Garcia','Ms. Bianca Ramos','Sir Paolo Mendoza'];
    function addCoverTeacher(sub,sec){
      const teachers=getTeachers();const users=DB.get('users')||[];
      const name=NEW_TEACHER_NAMES.find(n=>!teachers.some(t=>t.name===n))||`New ${sub} teacher ${teachers.length+1}`;
      let id=teacherSlug(name);while(teachers.some(t=>t.id===id))id+='2';
      const jhs=sec.level==='JHS'||Number(sec.grade)<=10;const shsName=jhs?null:shsSubjectOf(sub);
      const t={id,name,spec:`${jhs?sub:shsName} teacher`,subjects:jhs?[sub]:shsName==='PE'?['MAPEH']:[],shs:jhs||shsName==='PE'?[]:[shsName],
        dept:[jhs?'JHS':'SHS'],avail:defaultAvail(),branch:sec.branch,email:teacherSlug(name)+'@mtcgs.edu.ph',note:`Added so ${jhs?sub:shsName} classes no longer clash.`};
      DB.push('teachers',t);
      const u=makeTeacherUser(t,users);delete u.password;   /* no password until the Branch Head or Admin issues one */
      DB.push('users',u);
      return t;
    }
    function resolveScheduleIssues(){
      const done={moved:[],added:[],left:0};let guard=0;
      while(guard++<80){
        const issues=scheduleIssues().filter(i=>i.type==='teacher'||i.type==='unassigned');
        if(!issues.length)break;
        const tts=getTimetables();const iss=issues[0];
        const sides=iss.type==='unassigned'?[iss.a]:[iss.a,iss.b].filter(x=>x.kind==='sub')
          .sort((x,y)=>(Number(sectionById(x.sectionId).grade)<=10?0:1)-(Number(sectionById(y.sectionId).grade)<=10?0:1));
        let fixed=false;
        for(const side of sides){
          const ti=tts.findIndex(t=>t.sectionId===side.sectionId);const tt=tts[ti];const sec=sectionById(side.sectionId);
          const r=tt.rows.find(r=>r.k==='sub'&&r.s===side.s);const cell=r&&r.c[side.day];if(!cell)continue;
          const from=iss.type==='unassigned'?null:iss.teacher;
          const cells=classGroup(tt,sec,cell.sub,from);
          const key=new Set(cells.map(c=>c.ri+':'+c.d));
          const busy=bookings(tts,(sid,ri,d)=>sid===side.sectionId&&key.has(ri+':'+d));
          const load=id=>busy.filter(b=>b.teacher===id).reduce((a,b)=>a+b.mins,0);
          const jhs=Number(sec.grade)<=10;
          const pick=getTeachers().filter(t=>t.id!==from&&teacherQualified(t,cell.sub,sec)&&availableFor(t,sec,cells,busy))
            .sort((a,b)=>((b.dept||[]).includes(jhs?'JHS':'SHS')-(a.dept||[]).includes(jhs?'JHS':'SHS'))||load(a.id)-load(b.id))[0];
          if(!pick)continue;
          cells.forEach(c=>{tt.rows[c.ri].c[c.d]={...tt.rows[c.ri].c[c.d],t:pick.id}});
          tts[ti]={...tt,source:tt.edited?tt.source:'adjusted',adjustedAt:now()};DB.set('timetables',tts);
          done.moved.push({section:secLabel(sec),subject:subjLabel(cell.sub,sec),from:from?tName(from):'no teacher',to:pick.name,days:new Set(cells.map(c=>c.d)).size});
          fixed=true;break;
        }
        if(fixed)continue;
        /* nobody fits: add a teacher for the first side's subject and let the next pass assign them */
        const side=sides[0];const tt=tts.find(t=>t.sectionId===side.sectionId);const sec=sectionById(side.sectionId);
        const cell=tt.rows.find(r=>r.k==='sub'&&r.s===side.s).c[side.day];
        const nt=addCoverTeacher(cell.sub,sec);done.added.push({name:nt.name,subject:nt.spec});
      }
      done.left=scheduleIssues().filter(i=>i.type==='teacher'||i.type==='unassigned').length;
      if(done.moved.length||done.added.length)auditLog('Schedule clashes resolved','timetables',null,
        `${done.moved.length} class${done.moved.length===1?'':'es'} reassigned${done.added.length?`, ${done.added.length} teacher${done.added.length>1?'s':''} added (${done.added.map(a=>a.name).join(', ')})`:''}; ${done.left} issue${done.left===1?'':'s'} left`);
      return done;
    }
    function resolveClashesNow(){
      if(!canManageSchool())return toast('Only the Branch Head can change class programs.','error');
      if(!confirm('Resolve the remaining teacher clashes and empty periods?\n\nEach affected class is given to a qualified teacher who is free at all its meetings and stays within 6 teaching hours a day. If no one fits, a new teacher is added for that subject, and you can rename them under Teachers.'))return;
      const r=resolveScheduleIssues();
      openView('Schedule clashes resolved',`<p>${r.moved.length} class${r.moved.length===1?'':'es'} reassigned${r.added.length?` and ${r.added.length} teacher${r.added.length>1?'s':''} added`:''}. ${r.left?`<strong>${r.left} issue${r.left>1?'s':''} still need a manual decision.</strong>`:'No teacher clashes or empty periods remain.'}</p>
        ${r.moved.length?`<div class="table-scroll"><table class="data-table"><thead><tr><th>Class</th><th>Subject</th><th>From</th><th>To</th></tr></thead><tbody>${r.moved.map(m=>`<tr><td>${esc(m.section)}</td><td>${esc(m.subject)}</td><td>${esc(m.from)}</td><td>${esc(m.to)}</td></tr>`).join('')}</tbody></table></div>`:''}
        ${r.added.length?`<p style="margin-top:.75rem">New teachers: ${r.added.map(a=>`<strong>${esc(a.name)}</strong> (${esc(a.subject)})`).join(', ')}. They have no password yet; issue one from User Management.</p>`:''}`,{noPrint:true});
      renderTimetablePage();
    }

    /* ═══════════════ AUDIT TRAIL ═══════════════
       Entries are append-only and chained: each stores a fingerprint of itself plus the previous entry,
       so an edited or deleted entry breaks the chain and the page reports it. No screen can edit or delete entries. */
    function cyrb(str,seed){let h1=0xdeadbeef^seed,h2=0x41c6ce57^seed;for(let i=0;i<str.length;i++){const c=str.charCodeAt(i);h1=Math.imul(h1^c,2654435761);h2=Math.imul(h2^c,1597334677)}
      h1=Math.imul(h1^(h1>>>16),2246822507)^Math.imul(h2^(h2>>>13),3266489909);h2=Math.imul(h2^(h2>>>16),2246822507)^Math.imul(h1^(h1>>>13),3266489909);
      return(h2>>>0).toString(16).padStart(8,'0')+(h1>>>0).toString(16).padStart(8,'0')}
    const auditHash=(prev,e)=>{const s=[prev,e.id,e.at||e.ts,e.action,e.table,e.recordId,e.user,e.role||'',e.detail].join('§');return cyrb(s,1)+cyrb(s,7)};
    function auditLog(action,table,recordId,detail){
      const u=currentUser();const list=DB.get('audit')||[];const prev=list.length?(list[list.length-1].hash||''):'';
      const e={id:list.reduce((m,x)=>Math.max(m,x.id||0),0)+1,ts:now(),at:new Date().toISOString(),action,table,recordId,user:u?fullName(u):'System',userId:u?u.id:null,role:u?u.role:'system',branch:u?u.branch:'',detail:String(detail||'')};
      e.prev=prev;e.hash=auditHash(prev,e);list.push(e);DB.set('audit',list);
      if(!u||u.role==='branch'||u.role==='parent')return;
      const msg=`${action}: ${detail}`;
      if(u.branch==='All Branches'){notifyBranchHead('Patnubay',msg);notifyBranchHead('Noveleta',msg)}else if(u.branch)notifyBranchHead(u.branch,msg);
    }
    function sealAudit(){/* one-time: entries from older versions get fingerprints so later changes can be detected */
      const list=DB.get('audit')||[];if(!list.length||list.every(e=>e.hash))return;let prev='';
      list.forEach(e=>{if(!e.role){const u=(DB.get('users')||[]).find(x=>fullName(x)===e.user);e.role=u?u.role:'system'}e.prev=prev;e.hash=auditHash(prev,e);prev=e.hash});DB.set('audit',list);
    }
    function verifyAudit(){const list=DB.get('audit')||[];let prev='';for(let i=0;i<list.length;i++){const e=list[i];if(e.prev!==prev||auditHash(prev,e)!==e.hash)return{ok:false,at:i,entry:e,count:list.length};prev=e.hash}return{ok:true,count:list.length}}
    function auditCategory(a){a=String(a).toLowerCase();
      return /sign|locked/.test(a)?'Login':/refund/.test(a)?'Refund':/voucher/.test(a)?'Voucher':/payment|or |or$|receipt|void/.test(a)?'Payment':/removed|deleted/.test(a)?'Removal':/requirement/.test(a)?'Requirement':/timetable|section|teacher|schedule/.test(a)?'Timetable':/enrolled|guardian|student/.test(a)?'Enrollment':/password|user|account|approved|deactivated|reactivated/.test(a)?'Account':/report|printed|downloaded|soa|export/.test(a)?'Report':'Other'}
    const MODULE_LABEL={payments:'Payments',students:'Students',users:'Accounts',timetables:'Timetable',refunds:'Refunds',sections:'Sections',teachers:'Teachers',reports:'Reports'};
    const auditDate=e=>e.at?e.at.slice(0,10):'';
    function renderAudit(){
      const me=currentUser();let list=(DB.get('audit')||[]).slice().reverse();
      if(me.role==='teacher')list=list.filter(e=>e.userId===me.id||e.user===fullName(me));   /* teachers see only their own activity */
      const v=verifyAudit();const users=[...new Set(list.map(e=>e.user))].sort();
      document.getElementById('main-content').innerHTML=`
      <div class="alert-box ${v.ok?'alert-success':'alert-danger'} fade-up" style="margin-bottom:1rem"><p>${v.ok?`✓ Integrity check passed: all ${v.count} entries are unchanged and in order.`:`⚠ Integrity check failed at entry #${esc(v.entry.id)} (${esc(v.entry.action)}). An entry was changed or removed outside the system.`}</p><small>Audit entries cannot be edited or deleted from any screen.</small></div>
      <div class="card fade-up d2"><div class="card-header"><div><div class="card-title">${me.role==='teacher'?'My activity log':'Audit trail'}</div><div class="card-sub">All system changes, logged per RA 10173 (Data Privacy Act)</div></div><button class="btn-outline btn-sm" onclick="dtExport('aud','mtcgs-audit.csv')">Export shown (CSV)</button></div>
      <div class="card-body">${dataTable('aud',{rows:list,caption:'Audit entries',size:25,placeholder:'Search action, detail, user…',search:e=>`${e.action} ${e.detail} ${e.user} ${e.table} ${e.recordId}`,
        filters:[{k:'user',label:'User',opts:users.map(u=>[u,u]),get:e=>e.user},{k:'role',label:'Role',opts:Object.entries(ROLE_LABELS).concat([['system','System']]),get:e=>e.role||'system'},
          {k:'cat',label:'Action',opts:Object.keys(CHIP_MAP.acat).map(k=>[k,k]),get:e=>auditCategory(e.action)},{k:'mod',label:'Module',opts:Object.entries(MODULE_LABEL),get:e=>e.table},
          {k:'from',label:'From',type:'date',test:(e,v)=>auditDate(e)>=v},{k:'to',label:'To',type:'date',test:(e,v)=>auditDate(e)&&auditDate(e)<=v}],
        cols:[{h:'When',v:e=>`<span class="td-muted">${esc(e.at?new Date(e.at).toLocaleString('en-PH',{dateStyle:'medium',timeStyle:'short'}):e.ts)}</span>`},
          {h:'User',v:e=>`<div class="td-bold">${esc(e.user)}</div>${e.role&&e.role!=='system'?roleChip(e.role):'<span class="td-muted">System</span>'}`},
          {h:'Action',v:e=>chip('acat',auditCategory(e.action),e.action)},{h:'Detail',v:e=>esc(e.detail)},{h:'Record',v:e=>`<span class="td-muted">${esc(MODULE_LABEL[e.table]||e.table)} #${esc(e.recordId)}</span>`}],
        csv:{h:['Time','User','Role','Action','Category','Detail','Module','Record'],v:e=>[e.at||e.ts,e.user,e.role||'',e.action,auditCategory(e.action),e.detail,MODULE_LABEL[e.table]||e.table,e.recordId]}})}</div></div>`;
    }

    /* ═══════════════ CASH REPORTS ═══════════════
       Totals are always computed from recorded transactions. Each finished day is saved once as a snapshot;
       saving again creates a new version, never overwriting an older one. */
    let _cash={type:'daily',date:''};
    const ymd=d=>`${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`;
    function cashRange(type,date){
      const d=new Date((date||localDate())+'T00:00:00');
      if(type==='weekly'){const mon=new Date(d);mon.setDate(d.getDate()-((d.getDay()+6)%7));const sun=new Date(mon);sun.setDate(mon.getDate()+6);return{from:ymd(mon),to:ymd(sun),label:`Week of ${mon.toLocaleDateString('en-PH',{month:'short',day:'numeric'})} – ${sun.toLocaleDateString('en-PH',{month:'short',day:'numeric',year:'numeric'})}`}}
      if(type==='monthly'){const a=new Date(d.getFullYear(),d.getMonth(),1),b=new Date(d.getFullYear(),d.getMonth()+1,0);return{from:ymd(a),to:ymd(b),label:a.toLocaleDateString('en-PH',{month:'long',year:'numeric'})}}
      if(type==='yearly')return{from:`${d.getFullYear()}-01-01`,to:`${d.getFullYear()}-12-31`,label:`Year ${d.getFullYear()}`};
      return{from:ymd(d),to:ymd(d),label:d.toLocaleDateString('en-PH',{weekday:'long',year:'numeric',month:'long',day:'numeric'})};
    }
    function cashTotals(from,to,branchFilter){
      const inB=x=>branchFilter?x.branch===branchFilter:inMyBranch(x);
      const pays=(DB.get('payments')||[]).filter(p=>inB(p)&&p.date>=from&&p.date<=to);
      const ok=pays.filter(countedPay);const sum=a=>a.reduce((t,x)=>t+x.amount,0);
      const refunds=getRefunds().filter(r=>r.status==='released'&&r.releaseDate>=from&&r.releaseDate<=to&&inB({branch:r.branch||(studentById(r.studentId)||{}).branch}));
      const ch={};['cash','gcash','bank'].forEach(k=>{const l=ok.filter(p=>p.channel===k);ch[k]={amount:sum(l),count:l.length}});
      return{ok,pays,refunds,channels:ch,collections:sum(ok),transactions:ok.length,refundTotal:sum(refunds),refundCount:refunds.length,net:sum(ok)-sum(refunds),voided:pays.filter(p=>p.status==='void').length,pending:sum(pays.filter(p=>p.status==='pending')),pendingCount:pays.filter(p=>p.status==='pending').length};
    }
    function snapshotOf(T){return{collections:T.collections,transactions:T.transactions,channels:T.channels,refundTotal:T.refundTotal,refundCount:T.refundCount,net:T.net,voided:T.voided,pending:T.pending}}
    /* every finished day with activity gets an automatic saved report, once */
    function ensureDailySnapshots(){
      const reps=DB.get('cash_reports')||[];const today=localDate();let added=0;
      const days=new Set((DB.get('payments')||[]).map(p=>p.branch+'|'+p.date).concat(getRefunds().filter(r=>r.status==='released').map(r=>(r.branch||'')+'|'+r.releaseDate)));
      days.forEach(k=>{const[br,date]=k.split('|');if(!br||!date||date>=today||reps.some(r=>r.branch===br&&r.date===date))return;
        reps.push({id:reps.reduce((m,r)=>Math.max(m,r.id),0)+1,date,branch:br,version:1,auto:true,savedAt:new Date().toISOString(),savedBy:'System (end of day)',totals:snapshotOf(cashTotals(date,date,br))});added++});
      if(added)DB.set('cash_reports',reps);
    }
    function saveTodayCash(){
      if(!['finance','branch'].includes(currentUser().role))return;
      const date=_cash.type==='daily'&&_cash.date?_cash.date:localDate();
      const br=currentUser().branch==='All Branches'?null:currentUser().branch;if(!br){toast('Choose a branch account to save branch reports.','error');return}
      const reps=DB.get('cash_reports')||[];const prev=reps.filter(r=>r.branch===br&&r.date===date);
      const totals=snapshotOf(cashTotals(date,date,br));
      if(prev.length&&JSON.stringify(prev[prev.length-1].totals)===JSON.stringify(totals)){toast('Nothing changed since the last saved version of this report.');return}
      reps.push({id:reps.reduce((m,r)=>Math.max(m,r.id),0)+1,date,branch:br,version:prev.length+1,auto:false,savedAt:new Date().toISOString(),savedBy:fullName(currentUser()),totals});
      DB.set('cash_reports',reps);auditLog('Cash report saved','reports',date,`${br} daily cash report for ${date} (version ${prev.length+1})`);
      toast(`Saved as version ${prev.length+1}. Earlier versions are kept.`);renderDailyCash();
    }
    function cashReportHTML(T,label,printing){
      const rows=[['Cash','cash'],['GCash','gcash'],['Bank transfer','bank']];
      return`${printing?'':''}<table class="${printing?'':'data-table cash-sum'}"><thead><tr><th scope="col">Channel</th><th scope="col" class="n">Transactions</th><th scope="col" class="n">Amount</th></tr></thead><tbody>
        ${rows.map(([l,k])=>`<tr><td>${printing?l:channelChip(k)}</td><td class="n">${T.channels[k].count}</td><td class="n">${peso(T.channels[k].amount)}</td></tr>`).join('')}
        <tr class="tot"><td><strong>Total collections</strong></td><td class="n"><strong>${T.transactions}</strong></td><td class="n"><strong>${peso(T.collections)}</strong></td></tr>
        <tr><td>Less: refunds released</td><td class="n">${T.refundCount}</td><td class="n">(${peso(T.refundTotal)})</td></tr>
        <tr class="tot"><td><strong>Total collected (net)</strong></td><td></td><td class="n"><strong>${peso(T.net)}</strong></td></tr></tbody></table>
        <p class="${printing?'note':'td-muted'}">Not included: ${T.pendingCount} payment(s) worth ${peso(T.pending)} still being verified, and ${T.voided} voided receipt(s).</p>`;
    }
    function renderDailyCash(){
      ensureDailySnapshots();
      if(!_cash.date)_cash.date=localDate();
      const R=cashRange(_cash.type,_cash.date);const T=cashTotals(R.from,R.to);
      const canSave=['finance','branch'].includes(currentUser().role);
      const hist=(DB.get('cash_reports')||[]).filter(r=>inMyBranch({branch:r.branch})).slice().reverse();
      const per=_cash.type==='daily'?[]:(()=>{const keyOf=p=>_cash.type==='yearly'?p.date.slice(0,7):p.date;const m={};T.ok.forEach(p=>{const k=keyOf(p);m[k]=m[k]||{n:0,a:0};m[k].n++;m[k].a+=p.amount});return Object.entries(m).sort()})();
      document.getElementById('main-content').innerHTML=`
      <div class="card fade-up" style="margin-bottom:1rem"><div class="card-body cash-controls">
        <div class="seg" role="group" aria-label="Report period">${['daily','weekly','monthly','yearly'].map(t=>`<button class="${_cash.type===t?'active':''}" aria-pressed="${_cash.type===t}" onclick="_cash.type='${t}';renderDailyCash()">${t[0].toUpperCase()+t.slice(1)}</button>`).join('')}</div>
        <label class="dt-date"><span>${_cash.type==='daily'?'Date':'Any date in the period'}</span><input type="date" id="cash-date" value="${_cash.date}" max="${localDate()}" onchange="_cash.date=this.value||localDate();renderDailyCash()"></label>
        <div class="row-actions" style="margin-left:auto"><button class="btn-outline btn-sm" onclick="printCashReport()">Print</button><button class="btn-outline btn-sm" onclick="exportCashReport()">Export CSV</button>${canSave&&_cash.type==='daily'?`<button class="btn-primary btn-sm" onclick="saveTodayCash()">Save this day's report</button>`:''}</div>
      </div></div>
      <div class="stats-grid fade-up d2">
        <div class="stat-card sc-gold"><div class="stat-label">Total collections</div><div class="stat-val">${peso(T.collections)}</div><div class="stat-change sc-neutral">${esc(R.label)}</div></div>
        <div class="stat-card sc-navy"><div class="stat-label">Transactions</div><div class="stat-val">${T.transactions}</div></div>
        <div class="stat-card sc-red"><div class="stat-label">Refunds released</div><div class="stat-val">${peso(T.refundTotal)}</div><div class="stat-change sc-neutral">${T.refundCount} refund(s)</div></div>
        <div class="stat-card sc-green"><div class="stat-label">Total collected (net)</div><div class="stat-val">${peso(T.net)}</div></div>
      </div>
      <div class="grid-2 fade-up d3" style="margin-bottom:1rem">
        <div class="card"><div class="card-header"><div class="card-title">By payment channel</div><span class="badge bg-gold">${esc(R.label)}</span></div><div class="card-body">${channelDonut(T.channels,'Collections by payment channel, '+R.label)}</div></div>
        ${per.length?`<div class="card"><div class="card-header"><div class="card-title">Collections ${_cash.type==='yearly'?'by month':'by day'}</div></div><div class="card-body">${barsSVG(per.map(([k,v])=>({label:_cash.type==='yearly'?['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'][+k.slice(5,7)-1]:k.slice(8),vals:[v.a],tip:`${v.n} transaction${v.n===1?'':'s'}`})),[{name:'Collected',color:CH_COL.single}],`Collections ${_cash.type==='yearly'?'by month':'by day'}, ${R.label}`)}<p class="field-hint">Exact figures are in the report's ${_cash.type==='yearly'?'By month':'By day'} table.</p></div></div>`:''}
      </div>
      <div class="grid-2 fade-up d3">
        <div class="card"><div class="card-header"><div class="card-title">${esc(R.label)}</div></div><div class="card-body">${cashReportHTML(T,R.label)}
          ${per.length?`<h3 class="form-label" style="margin-top:1rem">${_cash.type==='yearly'?'By month':'By day'}</h3><div class="table-scroll"><table class="data-table"><thead><tr><th scope="col">${_cash.type==='yearly'?'Month':'Date'}</th><th scope="col" class="n">Transactions</th><th scope="col" class="n">Collected</th></tr></thead><tbody>${per.map(([k,v])=>`<tr><td>${esc(k)}</td><td class="n">${v.n}</td><td class="n">${peso(v.a)}</td></tr>`).join('')}</tbody></table></div>`:''}</div></div>
        <div class="card"><div class="card-header"><div><div class="card-title">Saved daily reports</div><div class="card-sub">Finished days are saved automatically; new saves add a version</div></div></div>
          <div class="card-body">${dataTable('cashh',{rows:hist,caption:'Saved daily cash reports',placeholder:'Search date…',empty:'No saved reports yet. A day is saved automatically once it ends.',search:r=>r.date+' '+r.branch,
            filters:[{k:'month',label:'Month',opts:[...new Set(hist.map(r=>r.date.slice(0,7)))].map(m=>[m,m]),get:r=>r.date.slice(0,7)}],
            cols:[{h:'Date',v:r=>`<strong>${esc(r.date)}</strong>`},{h:'Branch',v:r=>`<span class="td-muted">${esc(r.branch)}</span>`},{h:'Version',v:r=>`v${r.version}${r.auto?' <span class="td-muted">auto</span>':''}`},{h:'Collected',cls:'n',v:r=>peso(r.totals.collections)},
              {h:'<span class="sr-only">Open</span>',label:false,v:r=>`<button class="btn-outline btn-sm" onclick="openSavedCash(${r.id})">Open</button>`}]})}</div></div>
      </div>
      <div class="card fade-up d4" style="margin-top:1rem"><div class="card-header"><div class="card-title">Transactions in this period</div></div><div class="card-body">${dataTable('cashtx',{rows:T.pays.slice().reverse(),caption:'Transactions',placeholder:'Search OR #, student…',search:p=>p.orNum+' '+p.studentName,
        filters:[{k:'ch',label:'Channel',opts:[['cash','Cash'],['gcash','GCash'],['bank','Bank transfer']],get:p=>p.channel},{k:'st',label:'Status',opts:[['verified','Verified'],['pending','Pending'],['void','Voided']],get:pStatus}],
        cols:[{h:'Date',v:p=>esc(p.date)},{h:'OR #',v:p=>`<span class="td-bold">${esc(p.orNum)}</span>`},{h:'Student',v:p=>esc(p.studentName)},{h:'Channel',v:p=>channelChip(p.channel)},{h:'Status',v:p=>chip('pstatus',pStatus(p),pStatus(p))},{h:'Amount',cls:'n',v:p=>peso(p.amount)}]})}</div></div>`;
    }
    function openSavedCash(id){
      const r=(DB.get('cash_reports')||[]).find(x=>x.id===id);if(!r)return;
      const now_=snapshotOf(cashTotals(r.date,r.date,r.branch));const changed=JSON.stringify(now_)!==JSON.stringify(r.totals);
      const T={...r.totals,pendingCount:'—'};
      openView(`Daily cash report · ${r.date}`,`<p class="td-muted">${esc(r.branch)} · version ${r.version} · saved ${esc(new Date(r.savedAt).toLocaleString('en-PH',{dateStyle:'medium',timeStyle:'short'}))} by ${esc(r.savedBy)}</p>
        ${changed?`<div class="alert-box alert-warn" style="margin:.5rem 0"><p>Records for this day changed after it was saved</p><small>For example a receipt was voided later. Today's figures: ${peso(now_.collections)} collected, ${now_.transactions} transactions. The saved version below is kept unchanged.</small></div>`:''}
        ${cashReportHTML({...T,pendingCount:r.totals.pendingCount||0,pending:r.totals.pending||0},r.date)}`,{printHTML:docHead('DAILY CASH REPORT',`${esc(r.date)} · v${r.version}`)+cashReportHTML({...T,pendingCount:0},r.date,true)});
    }
    function printCashReport(){const R=cashRange(_cash.type,_cash.date);const T=cashTotals(R.from,R.to);
      printDoc('Cash report',docHead(`${_cash.type.toUpperCase()} CASH REPORT`,esc(R.label))+cashReportHTML(T,R.label,true)+`<h2>Transactions</h2><table><thead><tr><th>Date</th><th>OR no.</th><th>Student</th><th>Channel</th><th class="n">Amount</th></tr></thead><tbody>${T.ok.map(p=>`<tr><td>${esc(p.date)}</td><td>${esc(p.orNum)}</td><td>${esc(p.studentName)}</td><td>${esc(CHANNEL_LABEL[p.channel])}</td><td class="n">${peso(p.amount)}</td></tr>`).join('')||'<tr><td colspan="5">No transactions.</td></tr>'}</tbody></table><div class="sig"><div>Prepared by: ${esc(fullName(currentUser()))}</div><div>Checked by</div></div>`);
      auditLog('Cash report printed','reports',0,`${_cash.type} report: ${R.label}`)}
    function exportCashReport(){const R=cashRange(_cash.type,_cash.date);const T=cashTotals(R.from,R.to);
      downloadCSV(`cash-report-${_cash.type}-${R.from}.csv`,[['Report',R.label],['Total collections',T.collections],['Transactions',T.transactions],['Cash',T.channels.cash.amount],['GCash',T.channels.gcash.amount],['Bank transfer',T.channels.bank.amount],['Refunds released',T.refundTotal],['Total collected (net)',T.net],[],['Date','OR #','Student','Channel','Status','Amount']].concat(T.pays.map(p=>[p.date,p.orNum,p.studentName,CHANNEL_LABEL[p.channel],pStatus(p),p.amount])));
      auditLog('Report downloaded','reports',0,`${_cash.type} cash report: ${R.label}`)}

    /* ═══════════════ SAMPLE DATA (demo / testing) ═══════════════
       Every section gets realistic students. Balances are produced by the same ledger() used everywhere,
       so payments, discounts, vouchers, refunds and balances always agree. Seeded random = same data each time. */
    const DATA_VER=3;
    function samplePdf(text){
      const t=String(text).replace(/[()\\]/g,'');
      const objs=['<< /Type /Catalog /Pages 2 0 R >>','<< /Type /Pages /Kids [3 0 R] /Count 1 >>','<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>',null,'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>'];
      const stream=`BT /F1 20 Tf 60 760 Td (${t}) Tj 0 -30 Td /F1 12 Tf (Sample document generated for MTCGS demo data - not a real record.) Tj ET`;
      objs[3]=`<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`;
      let out='%PDF-1.4\n';const off=[];objs.forEach((o,i)=>{off.push(out.length);out+=`${i+1} 0 obj\n${o}\nendobj\n`});
      const x=out.length;out+=`xref\n0 ${objs.length+1}\n0000000000 65535 f \n`+off.map(o=>String(o).padStart(10,'0')+' 00000 n \n').join('')+`trailer\n<< /Size ${objs.length+1} /Root 1 0 R >>\nstartxref\n${x}\n%%EOF`;
      return new Blob([out],{type:'application/pdf'});
    }
    async function storeSampleFiles(){
      try{for(const[k,l]of REQS){const id='sample-'+k;if(!(await FILES.get(id)))await FILES.put({id,name:`sample-${k}.pdf`,type:'application/pdf',size:samplePdf(l).size,blob:samplePdf('SAMPLE: '+l),uploadedAt:new Date().toISOString(),by:'Sample data'})}}catch(e){console.warn('Sample files not stored:',e.message)}
    }
    function generateSampleData(){
      const R=rng(20261118);const pick=a=>a[Math.floor(R()*a.length)];const between=(a,b)=>a+Math.floor(R()*(b-a+1));
      const MALE=['Juan Miguel','Paolo','Gabriel','Rafael','Joshua','Carlo','Miguel','Nathaniel','Jerome','Kenneth','Mark Anthony','John Lloyd','Christian','Adrian','Vincent','Bryan','Lance','Ethan','Andrei','Joaquin','Daniel','Renz','Kyle','Francis'];
      const FEMALE=['Angelica','Maria Clara','Princess','Kristine','Bea','Andrea','Nicole','Samantha','Erica','Jasmine','Patricia','Kimberly','Joanna','Althea','Sofia','Rhea','Camille','Danica','Hannah','Mikaela','Trisha','Bianca','Janine','Alyssa'];
      const LAST=['Dela Cruz','Santos','Reyes','Garcia','Mendoza','Torres','Villanueva','Ramos','Castillo','Bautista','Aquino','Navarro','Salazar','Domingo','Gonzales','Lopez','Morales','Pascual','Rivera','Manalo','Soriano','Mercado','Valdez','Francisco','Cabrera','Agustin','De Leon','Panganiban','Lacson','Ocampo','Sison','Tolentino','Gatchalian','Samonte','Javier','Del Rosario','Esguerra','Malabanan','Dimaculangan','Macaraeg'];
      const TOWNS=['Noveleta','Rosario','Kawit','Cavite City','General Trias','Tanza'];const BRGY=['Poblacion','San Antonio','Santa Rosa','Magdiwang','San Juan','Salinas','Ligtong','Wawa','Bagbag','Sapa'];
      const JOBS=['Teacher','Nurse','Seafarer','Sales clerk','Driver','Engineer','Call center agent','Vendor','Office staff','OFW','Farmer','Fisherman','Housewife','Electrician','Government employee'];
      const REL=['Mother','Mother','Mother','Father','Father','Grandmother','Aunt'];
      const today=localDate();const days=[];for(let d=new Date('2026-06-08T00:00');ymd(d)<=today;d.setDate(d.getDate()+1))if(d.getDay()!==0)days.push(ymd(d));
      const dayIn=(lo,hi)=>days[Math.min(days.length-1,between(Math.floor(lo*(days.length-1)),Math.floor(hi*(days.length-1))))];
      const sections=getSections().slice().sort((a,b)=>a.grade-b.grade||a.name.localeCompare(b.name));
      const users=(DB.get('users')||[]).filter(u=>u.role!=='parent'||u.email==='parent@mtcgs.edu.ph');
      let uid=users.reduce((m,u)=>Math.max(m,u.id),0)+1;
      const students=[],payments=[],refunds=[],adjust=[];let seq=0,pid=0,orSeq=1800;
      const guardians=[];const sibGroups=[];
      const scen=['full','partial','unpaid','vapproved','vpending','partial','discount','excess'];
      sections.forEach((sec,si)=>{
        const n=5+(si%3===0?1:0);
        for(let k=0;k<n;k++){
          seq++;const female=R()<0.5;const lvl=levelOf(sec.grade);
          let lname=pick(LAST),gRec=null,isSib=false;
          /* about every 6th student is a younger/older sibling of someone already enrolled in a lower grade */
          if(seq%6===0&&guardians.length&&students.length){const older=students.filter(s=>s.grade<sec.grade&&!sibGroups.some(g=>g.includes(s.id)))[between(0,Math.max(0,students.filter(s=>s.grade<sec.grade).length-1))];
            if(older){lname=older.lname;gRec=guardians.find(g=>g.id===older.guardianId);isSib=true;sibGroups.push([older.id,seq])}}
          const fname=pick(female?FEMALE:MALE);
          const lrn=`109001${String(26-(Number(sec.grade)-7)).padStart(2,'0')}${String(seq).padStart(4,'0')}`;
          if(!gRec){
            const rel=pick(REL);const gf=pick(['Mother','Grandmother','Aunt'].includes(rel)?FEMALE:MALE).split(' ')[0];
            gRec={id:uid++,role:'parent',fname:gf,lname:rel==='Aunt'||rel==='Grandmother'?pick(LAST):lname,username:guardianUsername(lname,lrn),email:'',relationship:rel,contact:'09'+String(between(100000000,999999999)),branch:sec.branch,status:'active',initials:'',createdAt:'2026-06-01T08:00:00.000Z',sample:true};
            gRec.initials=(gRec.fname[0]+gRec.lname[0]).toUpperCase();guardians.push(gRec);
          }
          const sc=isSib?(R()<0.7?'sibling':'partial'):scen[(k+si)%scen.length];
          const voucher=['vapproved','vpending','excess'].includes(sc)||R()<0.25?(lvl==='SHS'?'SHS':'ESC'):'';
          const vStatus=!voucher?'none':sc==='vpending'?'pending':sc==='vapproved'||sc==='excess'?'approved':(R()<0.5?'approved':'pending');
          const discount=sc==='sibling'?'sibling':sc==='discount'?pick(['alumni','employee','honor']):'none';
          const age=Number(sec.grade)+5+between(0,1);const dob=`${2026-age}-${String(between(1,12)).padStart(2,'0')}-${String(between(1,28)).padStart(2,'0')}`;
          const town=pick(TOWNS);
          const s={id:seq,lrn,fname,lname,grade:String(sec.grade),sectionId:sec.id,section:sec.name,strand:lvl==='SHS'?strandKey(sec.strand).replace('TVL - ICT / Arts and Design','TVL').replace('TVL - Home Economics','TVL'):'JHS',branch:sec.branch,sy:SY_KEY,status:'enrolled',
            fees:feesFor(sec.grade),voucher,voucherAmt:voucher?VOUCHER_AMT[voucher]:0,voucherStatus:vStatus,discount,guardianId:gRec.id,enrolledAt:'2026-06-0'+between(1,5)+'T09:00:00.000Z',enrolledBy:'Jose Reyes',sample:true,
            ...(vStatus==='approved'?{voucherApprovedBy:'Ana Cruz',voucherApprovedAt:dayIn(.05,.5)+'T10:00:00.000Z'}:{}),
            requirements:Object.fromEntries(REQS.map(([key])=>{const r=R();const st=r<0.72?'completed':r<0.86?'submitted':'pending';return[key,st==='pending'?{status:'pending'}:{status:st,file:{id:'sample-'+key,name:`sample-${key}.pdf`,type:'application/pdf',size:900,uploadedAt:'2026-06-03T09:00:00.000Z',by:'Jose Reyes'},updatedAt:'2026-06-03T09:00:00.000Z',by:'Jose Reyes',...(st==='completed'?{completedBy:'Jose Reyes',completedAt:'2026-06-04T09:00:00.000Z'}:{})}]})),
            enrollmentDetails:{gender:female?'Female':'Male',dob,age:String(age),birthplace:town+', Cavite',religion:pick(['Roman Catholic','Roman Catholic','Roman Catholic','Iglesia ni Cristo','Born Again Christian']),siblings:String(between(0,4)),transferee:R()<0.1?'yes':'no',schoolLastAttended:pick(['Noveleta Elementary School','Rosario Central School','Kawit National High School','MTCGS']),
              vaccinated:R()<0.8?'yes':'no',guardianName:fullName(gRec),guardianRelationship:gRec.relationship,guardianOccupation:pick(JOBS),guardianIncome:'₱'+between(12,60)+',000',address:`Brgy. ${pick(BRGY)}, ${town}, Cavite`,contact:gRec.contact,
              motherName:pick(FEMALE).split(' ')[0]+' '+pick(LAST),motherOccupation:pick(JOBS),fatherName:pick(MALE).split(' ')[0]+' '+lname,fatherOccupation:pick(JOBS),verifiedBy:'Jose Reyes',verifiedAt:'Jun 3, 09:00 AM'}};
          students.push(s);
          /* payments that make the scenario true */
          const before=ledger({...s,voucherStatus:sc==='excess'?'pending':s.voucherStatus},[],[]);
          const target=sc==='full'||sc==='excess'?before.net:sc==='unpaid'?0:Math.round(before.net*(0.25+R()*0.5)/500)*500;
          let left=target;const parts=left?between(1,Math.min(4,Math.ceil(left/5000))):0;
          for(let i=0;i<parts;i++){
            const amt=i===parts-1?left:Math.min(left,i===0?5000:Math.round(left/(parts-i)/500)*500);if(amt<=0)continue;left-=amt;
            const ch=R()<0.5?'cash':R()<0.6?'gcash':'bank';const date=dayIn(i/parts*.97,(i+1)/parts);
            payments.push({id:++pid,studentId:s.id,studentName:`${s.lname}, ${s.fname}`,amount:amt,channel:ch,type:i===0?'enrollment':R()<0.85?'tuition':'misc',orNum:`2026-${String(++orSeq).padStart(5,'0')}`,date,ts:date+'T09:30:00.000Z',notes:i===0?'Upon enrollment':'',ref:ch==='cash'?'':`${ch==='gcash'?'GC':'BT'}-${between(100000,999999)}`,status:'verified',branch:s.branch,byId:1,by:pick(['Maria Santos','Carla Mendoza']),firstEnrollment:i===0});
          }
          if(sc==='partial'&&R()<0.35){const date=dayIn(.9,1);payments.push({id:++pid,studentId:s.id,studentName:`${s.lname}, ${s.fname}`,amount:2000,channel:'gcash',type:'tuition',orNum:`2026-${String(++orSeq).padStart(5,'0')}`,date,ts:date+'T15:00:00.000Z',notes:'',ref:'GC-'+between(100000,999999),status:'pending',branch:s.branch,byId:9,by:'Carla Mendoza',firstEnrollment:!payments.some(p=>p.studentId===s.id)})}
          const mine=payments.filter(p=>p.studentId===s.id);const L=ledger(s,mine,[]);
          if(sc==='excess'){adjust.push({id:adjust.length+1,studentId:s.id,studentName:`${s.lname}, ${s.fname}`,kind:'Voucher approved',before:{net:before.net,balance:before.balance-target,excess:0},after:{net:L.net,balance:L.balance,excess:L.excess},note:`${voucher} voucher ${peso(VOUCHER_AMT[voucher])}`,by:'Ana Cruz',at:s.voucherApprovedAt});
            refunds.push({id:refunds.length+1,studentId:s.id,studentName:`${s.lname}, ${s.fname}`,guardianId:gRec.id,amount:L.excess,status:'eligible',reason:`${voucher} voucher approved after payment`,createdAt:s.voucherApprovedAt,createdBy:'Ana Cruz',branch:s.branch,history:[]})}
          else if(vStatus==='approved')adjust.push({id:adjust.length+1,studentId:s.id,studentName:`${s.lname}, ${s.fname}`,kind:'Voucher approved',before:{net:L.net+L.voucher,balance:L.balance+L.voucher,excess:0},after:{net:L.net,balance:L.balance,excess:L.excess},note:`${voucher} voucher`,by:'Ana Cruz',at:s.voucherApprovedAt});
          Object.assign(s,{balance:L.balance,excess:L.excess,netFee:L.net});
        }
      });
      /* demo guardian: the parent@mtcgs.edu.ph account is the guardian of the first sibling pair */
      const demo=users.find(u=>u.email==='parent@mtcgs.edu.ph');
      if(demo&&sibGroups.length){const kid=students.find(s=>s.id===sibGroups[0][0]);const sib=students.find(s=>s.id===sibGroups[0][1]);const g=guardians.find(x=>x.id===kid.guardianId);
        Object.assign(demo,{fname:g.fname,lname:g.lname,username:g.username,relationship:g.relationship,contact:g.contact,branch:kid.branch,initials:g.initials,studentId:undefined});
        [kid,sib].forEach(x=>{x.guardianId=demo.id;x.enrollmentDetails.guardianName=fullName(demo)});guardians.splice(guardians.indexOf(g),1);}
      DB.set('users',users.concat(guardians));
      DB.set('students',students);DB.set('payments',payments);DB.set('refunds',refunds);DB.set('fee_adjustments',adjust);
      DB.set('removed_students',[]);DB.set('cash_reports',[]);DB.set('lrn_seq',seq);
      /* the three demo log lines from the original seed describe records that no longer exist; drop them before the log is sealed */
      {const a=DB.get('audit')||[];if(!a.some(e=>e.hash))DB.set('audit',a.filter(e=>!(e.id<=3&&!e.at&&/^May 2\d,/.test(e.ts||'')&&/2025-05|Kevin/.test(e.detail||''))))}
      DB.set('notifications',(DB.get('notifications')||[]).filter(n=>n.forRole));
      DB.set('dataVer',DATA_VER);
      return{students:students.length,guardians:guardians.length+(demo?1:0),payments:payments.length,siblings:sibGroups.length};
    }
    /* runs once per browser after an upgrade */
    function upgradeData(){
      /* repair: older versions gave several demo accounts the same id; ids must be unique for updates and links */
      {const list=DB.get('users')||[];const seen=new Set();let max=list.reduce((m,u)=>Math.max(m,u.id||0),0),fixed=0;
        list.forEach(u=>{if(seen.has(u.id)){u.id=++max;fixed++}seen.add(u.id)});
        if(fixed){DB.set('users',list);DB.set('dataVer',0)}}
      /* only the report card, good moral certificate and PSA are tracked now; drop entries for documents no longer required */
      {const keep=new Set(REQS.map(([k])=>k));const st=getStudents();let ch=false;st.forEach(x=>{if(!x.requirements)return;Object.keys(x.requirements).forEach(k=>{if(!keep.has(k)){delete x.requirements[k];ch=true}})});if(ch)DB.set('students',st)}
      const users=DB.get('users')||[];
      /* old single-child parent link → guardian link on the student */
      users.filter(u=>u.role==='parent'&&u.studentId).forEach(u=>{const s=getStudents().find(x=>x.id===u.studentId);if(s&&!s.guardianId)DB.update('students',s.id,{guardianId:u.id})});
      if(DB.get('dataVer')!==DATA_VER){const r=generateSampleData();sealAudit();auditLog('Sample data loaded','students',0,`${r.students} students, ${r.guardians} guardian accounts, ${r.payments} payments, ${r.siblings} sibling links`)}
      else sealAudit();
      /* voucher states from older versions */
      const st=getStudents();let ch=false;st.forEach(s=>{if(s.voucherStatus==='verified'){s.voucherStatus='approved';ch=true}if(s.voucher&&!s.voucherStatus){s.voucherStatus='pending';ch=true}if(!s.fees){s.fees=feesFor(s.grade);ch=true}});if(ch)DB.set('students',st);
      /* the school's own file double-books some teachers and leaves a few periods empty; fix those once */
      if(DB.get('tt_repair')!==1){try{resolveScheduleIssues()}catch(e){console.error(e)}DB.set('tt_repair',1)}
      storeSampleFiles();
    }

    /* ═══════════════ SCHOOL PAGES (updated) ═══════════════ */
    function ttEntries(tt){
      const sec=sectionById(tt.sectionId);if(!sec)return[];
      const out=[];
      (tt.rows||[]).forEach(r=>{
        if(r.k==='flag'){if(sec.adviser)WEEKDAYS.forEach((d,i)=>out.push({teacher:sec.adviser,day:i,s:r.s,e:r.e,mins:i===0?0:JHS_CREDIT.flagDay,label:i===0?'Flag Ceremony':'RHGP (homeroom)',sectionId:sec.id,kind:'flag'}));return}
        if(r.k!=='sub')return;
        (r.c||[]).forEach((c,i)=>{if(!c||!c.sub)return;const t=c.t==='@adviser'?sec.adviser:c.t;if(!t)return;out.push({teacher:t,day:i,s:r.s,e:r.e,mins:r.m,label:subjLabel(c.sub,sec),sectionId:sec.id,kind:'sub',room:c.room||''})});
      });
      return out;
    }
    /* opts.edit: cells become buttons; opts.bad: Map "day|start" → issue type; otherwise issues are looked up */
    function ttGridHTML(tt,opts={}){
      const sec=sectionById(tt.sectionId);const tot=ttTotals(tt);
      let bad=opts.bad;
      if(!bad){bad=new Map();(opts.issues||[]).forEach(x=>[x.a,x.b].filter(Boolean).forEach(e=>{if(e.sectionId===tt.sectionId)bad.set(e.day+'|'+e.s,x.type)}))}
      const B=sec&&BATCHES[sec.batch];
      const body=(tt.rows||[]).map((r,ri)=>{
        const time=`<th scope="row" class="ttx-time">${fmtRange(r.s,r.e)}</th>`;
        if(r.k==='brk')return`<tr class="ttx-brk">${time}<td colspan="7">Break time</td></tr>`;
        if(r.k==='flag')return`<tr class="ttx-flagrow">${time}<td class="n">${JHS_CREDIT.flagDay}</td><td class="ttx-flag${bad.get('0|'+r.s)?' ttx-c-'+bad.get('0|'+r.s):''}">Flag Ceremony</td><td colspan="4" class="ttx-rhgp${bad.get('1|'+r.s)?' ttx-c-'+bad.get('1|'+r.s):''}">RHGP<span class="ttx-t">${esc(sec&&sec.adviser?tName(sec.adviser):'Adviser not set')}</span></td><td class="n">${JHS_CREDIT.flagWeek}</td></tr>`;
        const wk=r.m*(r.c||[]).filter(c=>c&&c.sub).length;
        return`<tr${r.warn?' class="ttx-warnrow"':''}>${time}<td class="n">${r.m}</td>${(r.c||[]).map((c,d)=>{
          const type=bad.get(d+'|'+r.s)||(c&&c.sub&&!(c.t==='@adviser'?sec&&sec.adviser:c.t)?'unassigned':null);
          const inner=!c||!c.sub?'<span class="ttx-empty">—</span>':`<span class="ttx-sub">${esc(subjLabel(c.sub,sec))}</span><span class="ttx-t">${esc((c.t==='@adviser'?sec&&sec.adviser:c.t)?tName(c.t==='@adviser'?sec.adviser:c.t):'No teacher yet')}</span>${c.room?`<span class="ttx-room">${esc(c.room)}</span>`:''}${type?`<span class="ttx-flagtxt">${ISSUE_LABEL[type]}</span>`:''}`;
          const cls=type?` ttx-c-${type}`:'';
          return opts.edit?`<td class="ttx-edit${cls}"><button type="button" onclick="editCell(${ri},${d})" aria-label="${WEEKDAYS[d]} ${fmtRange(r.s,r.e)}: ${c&&c.sub?esc(subjLabel(c.sub,sec)):'free period'}. Edit">${inner}</button></td>`:`<td class="${cls.trim()}">${inner}</td>`}).join('')}<td class="n">${wk}</td></tr>`;
      }).join('');
      const src=tt.edited?'Edited manually':tt.source==='generated'?'AI generated':tt.source==='adjusted'?'Adjusted to fix overlaps':'From school file';
      return`<div class="ttx-wrap">
        <div class="ttx-head"><div><div class="ttx-title">${esc(secLabel(sec))}</div>
          <div class="ttx-meta">${sec?esc(sec.level==='SHS'?(sec.strand||'Senior High'):'Junior High'):''}${B?' · '+B.label:''} · Adviser: ${esc(sec&&sec.adviser?tName(sec.adviser):'not set')} · S.Y. ${SY}</div></div>
          <span class="badge ${tt.edited?'bg-purple':tt.source==='generated'?'bg-gold':tt.source==='adjusted'?'bg-blue':'bg-navy'}">${src}</span></div>
        <div class="table-scroll"><table class="ttx"><caption class="sr-only">Class program of ${esc(secLabel(sec))}</caption>
          <thead><tr><th scope="col">Time</th><th scope="col">No. of minutes per day</th>${WEEKDAYS.map(d=>`<th scope="col">${d}</th>`).join('')}<th scope="col">No. of minutes per week</th></tr></thead>
          <tbody>${body}</tbody>
          <tfoot><tr><th scope="row">Total no. of minutes per day</th><td class="n">${tot.day}</td><th scope="row" colspan="5" class="ttx-wklabel">Total number of minutes per week</th><td class="n">${tot.week}</td></tr></tfoot>
        </table></div>
        ${sec&&sec.level==='JHS'?'<p class="ttx-note">Minutes are credited per the Region IV-A harmonized template: 45 per subject period, 15 per day for flag ceremony/RHGP.</p>':''}
      </div>`;
    }
    let _viewPrint=null;
    function openView(title,html,opts={}){
      document.getElementById('view-title').textContent=title;
      document.getElementById('view-body').innerHTML=html;
      const pb=document.getElementById('view-print');if(pb)pb.style.display=opts.noPrint?'none':'';
      _viewPrint={title,html:opts.printHTML||html};
      openModal('modal-view');
    }
    function printView(){if(_viewPrint)printDoc(_viewPrint.title,_viewPrint.html)}
    function viewSectionTT(secId){
      const tt=getTimetables().find(t=>t.sectionId===secId);const sec=sectionById(secId);
      if(!tt){openView(secLabel(sec),'<div class="empty-state"><h3>No class program yet</h3><p>Generate one from the AI Timetable page.</p></div>',{noPrint:true});return}
      const mode=canManageSchool()?`<div class="seg mode-toggle no-print" role="group" aria-label="Class program mode"><button type="button" class="active" aria-pressed="true">View</button><button type="button" aria-pressed="false" onclick="closeModal('modal-view');openTTEditor(${secId})">Edit</button></div>`:'';
      openView('Class program',mode+ttGridHTML(tt,{issues:scheduleIssues()}),{printHTML:ttGridHTML(tt)});
    }

    function renderTimetablePage(){
      const teacher=currentUser().role==='teacher';   /* teachers see their own schedule first, then every class program read-only */
      const secs=mySections();const tts=getTimetables();
      const issues=scheduleIssues();
      const jhs=secs.filter(s=>s.level==='JHS'),shs=secs.filter(s=>s.level==='SHS');
      const manage=canManageSchool();
      const nIss=id=>issues.filter(x=>x.a.sectionId===id||(x.b&&x.b.sectionId===id));
      const progCfg=(id,list,cap)=>dataTable(id,{rows:list,caption:cap,placeholder:'Search section or adviser…',search:s=>`${secLabel(s)} ${s.strand||''} ${s.adviser?tName(s.adviser):''}`,
        filters:[gradeFilter,{k:'batch',label:'Batch',opts:[['morning','Morning'],['afternoon','Afternoon']],get:s=>s.batch},{k:'iss',label:'Clashes',opts:[['yes','Has clashes'],['no','No clashes']],test:(s,v)=>(nIss(s.id).length>0)===(v==='yes')}],
        cols:[{h:'Section',v:s=>`<span class="td-bold">${esc(secLabel(s))}</span>${s.strand?`<div>${chip('strand',strandKey(s.strand),s.strand)}</div>`:''}`},{h:'Batch',v:s=>batchChip(s.batch)},
          {h:'Homeroom adviser',v:s=>s.adviser?esc(tName(s.adviser)):'<span class="badge bg-warn">Not set</span>'},
          {h:'Program',v:s=>{const tt=tts.find(t=>t.sectionId===s.id);return!tt?'<span class="badge bg-warn">None</span>':tt.edited?'<span class="badge bg-purple">Edited</span>':tt.source==='generated'?'<span class="badge bg-gold">AI generated</span>':tt.source==='adjusted'?'<span class="badge bg-blue">Adjusted</span>':'<span class="badge bg-navy">School file</span>'}},
          {h:'Min/day',cls:'n',v:s=>{const tt=tts.find(t=>t.sectionId===s.id);return tt?ttTotals(tt).day:'—'}},{h:'Min/week',cls:'n',v:s=>{const tt=tts.find(t=>t.sectionId===s.id);return tt?ttTotals(tt).week:'—'}},
          {h:'Clashes',v:s=>{const l=nIss(s.id);if(!l.length)return'<span class="badge bg-green">None</span>';const by={};l.forEach(x=>by[x.type]=(by[x.type]||0)+1);return Object.entries(by).map(([k,n])=>chip('conflict',k,`${n} ${ISSUE_LABEL[k].toLowerCase()}`)).join(' ')}},
          {h:'<span class="sr-only">Actions</span>',label:false,v:s=>`<div class="row-actions"><button class="btn-primary btn-sm" onclick="viewSectionTT(${s.id})" aria-label="View class program of ${esc(secLabel(s))}">${ic('eye')} View</button>${manage?(tts.some(t=>t.sectionId===s.id)?`<button class="btn-gold btn-sm" onclick="openTTEditor(${s.id})" aria-label="Edit class program of ${esc(secLabel(s))}">${ic('edit')} Edit</button>`:`<button class="btn-gold btn-sm" disabled title="No class program yet: generate one first">${ic('edit')} Edit</button>`):''}${canEditSections()?`<button class="btn-outline btn-sm" onclick="openSectionForm(${s.id},true)">Rename</button>`:''}${manage&&s.level==='JHS'?`<button class="btn-outline btn-sm" onclick="runGenerate('sec:${s.id}')">Regenerate</button>`:''}</div>`}]});
      const progCards=`<div class="card fade-up d3" style="margin-bottom:1rem"><div class="card-header"><div class="card-title">Junior High class programs</div><span class="badge bg-navy">${jhs.length} sections</span></div><div class="card-body">${progCfg('ttj',jhs,'Junior High sections')}</div></div>
      <div class="card fade-up d4"><div class="card-header"><div class="card-title">Senior High class programs</div><span class="badge bg-navy">${shs.length} sections</span></div><div class="card-body">${progCfg('tts',shs,'Senior High sections')}<p class="ttx-note">Senior High programs come from the school's schedule file. They can be edited by hand and count in every clash check.</p></div></div>`;
      if(teacher){renderMySchedule();document.getElementById('main-content').insertAdjacentHTML('beforeend',progCards);return}
      document.getElementById('main-content').innerHTML=`
      ${_ttEdit?ttEditorHTML():''}
      ${manage?`<div class="ai-panel fade-up">
        <div class="ai-panel-title">✦ AI Timetable Generator — Junior High (Grades 7–10)</div>
        <div class="ai-panel-sub">Builds class programs on the harmonized template: morning batch 6:15–11:50 and afternoon batch 12:30–6:05, Monday flag ceremony and RHGP, eight 45-minute subjects with a 15-minute break. It uses each section's preferred teachers, teacher availability, and every saved JHS and SHS schedule so no teacher is booked twice. Generated programs can then be edited by hand.</div>
        <div class="tt-gen-row">
          <label class="sr-only" for="tt-scope">Sections to generate</label>
          <select class="form-input" id="tt-scope">
            <option value="all">All JHS sections (${jhs.length})</option>
            <option value="morning">Morning batch — ${[...new Set(jhs.filter(s=>s.batch==='morning').map(s=>s.grade))].map(g=>'Grade '+g).join(', ')||'none'}</option>
            <option value="afternoon">Afternoon batch — ${[...new Set(jhs.filter(s=>s.batch==='afternoon').map(s=>s.grade))].map(g=>'Grade '+g).join(', ')||'none'}</option>
            ${jhs.map(s=>`<option value="sec:${s.id}">${esc(secLabel(s))} only</option>`).join('')}
          </select>
          <button class="btn-gold" onclick="runGenerate(document.getElementById('tt-scope').value)" ${jhs.length?'':'disabled'}>✦ Generate</button>
        </div>
      </div>`:''}
      <div id="tt-draft">${_ttDraft?draftHTML():''}</div>
      <div class="card fade-up d2" style="margin-bottom:1rem">
        <div class="card-header"><div><div class="card-title">Schedule check</div><div class="card-sub">Teacher, room and homeroom clashes across every saved JHS and SHS program</div></div><button class="btn-outline btn-sm" onclick="viewAllClashes()">View all schedule clashes</button></div>
        <div class="card-body">${issuesSummaryHTML(issues,manage)}</div>
      </div>
      ${progCards}`;
    }

    function renderTeachers(){
      const list=myTeachers();const ents=allEntries();const secs=getSections();
      const users=DB.get('users')||[];const manage=canManageSchool();
      document.getElementById('main-content').innerHTML=`
      <div class="stats-grid fade-up">
        <div class="stat-card sc-gold"><div class="stat-icon si-gold">${ic('users')}</div><div class="stat-label">Teachers</div><div class="stat-val">${list.length}</div></div>
        <div class="stat-card sc-navy"><div class="stat-icon si-navy">${ic('grid')}</div><div class="stat-label">Junior High</div><div class="stat-val">${list.filter(t=>(t.dept||[]).includes('JHS')).length}</div></div>
        <div class="stat-card sc-green"><div class="stat-icon si-green">${ic('grid')}</div><div class="stat-label">Senior High</div><div class="stat-val">${list.filter(t=>(t.dept||[]).includes('SHS')).length}</div></div>
        <div class="stat-card sc-red"><div class="stat-icon si-red">${ic('user-check')}</div><div class="stat-label">Homeroom advisers</div><div class="stat-val">${list.filter(t=>secs.some(s=>s.adviser===t.id)).length}</div></div>
      </div>
      <div class="card fade-up d2"><div class="card-header"><div><div class="card-title">Faculty</div><div class="card-sub">Subjects decide who the AI can schedule; availability blocks periods</div></div>${manage?'<button class="btn-primary btn-sm" onclick="openTeacherForm(null)">+ Add teacher</button>':''}</div>
      <div class="card-body">${dataTable('tch',{rows:list,caption:'Teachers',placeholder:'Search name, subject or specialization…',search:t=>`${t.name} ${t.spec||''} ${(t.subjects||[]).join(' ')} ${(t.shs||[]).join(' ')} ${t.note||''}`,
        filters:[{k:'dept',label:'Department',opts:[['JHS','Junior High'],['SHS','Senior High']],test:(t,v)=>(t.dept||[]).includes(v)},{k:'sub',label:'Subject',opts:JHS_SUBJECTS.map(s=>[s,s]),test:(t,v)=>(t.subjects||[]).includes(v)},
          {k:'adv',label:'Adviser',opts:[['yes','Homeroom adviser'],['no','Not an adviser']],test:(t,v)=>secs.some(s=>s.adviser===t.id)===(v==='yes')}],
        cols:[{h:'Teacher',v:t=>`<span class="td-bold">${esc(t.name)}</span>${t.note?`<div class="td-muted">${esc(t.note)}</div>`:''}`},{h:'Specialization',v:t=>`${esc(t.spec||'')}<div class="td-muted">${(t.dept||[]).join(' · ')}</div>`},
          {h:'Subjects',v:t=>`<div class="chips">${(t.subjects||[]).map(s=>chip('subject',s,s)).join('')}${(t.shs||[]).map(s=>`<span class="chip chip-alt">${esc(s)}</span>`).join('')}</div>`},
          {h:'Advisory',v:t=>{const adv=secs.filter(s=>s.adviser===t.id);return adv.length?adv.map(s=>esc(secLabel(s))).join('<br>'):'<span class="td-muted">—</span>'}},{h:'Load (min/week)',cls:'n',v:t=>teacherLoad(t.id,ents).week},
          {h:'Login',v:t=>{const u=users.find(x=>x.teacherId===t.id);return`<span class="td-muted mono">${u?esc(u.email):'—'}</span>`}},
          {h:'<span class="sr-only">Actions</span>',label:false,v:t=>`<div class="row-actions"><button class="btn-outline btn-sm" onclick="viewTeacherSchedule('${t.id}')">Schedule</button>${manage?`<button class="btn-outline btn-sm" onclick="openTeacherForm('${t.id}')">Edit</button><button class="btn-danger btn-sm" onclick="removeTeacher('${t.id}')">Remove</button>`:''}</div>`}]})}</div></div>`;
    }
    function renderSections(){
      const list=mySections();const studs=getStudents();
      document.getElementById('main-content').innerHTML=`
      <div class="card fade-up"><div class="card-header"><div><div class="card-title">Sections</div><div class="card-sub">Rename a section here and it updates everywhere: programs, teacher schedules and student records</div></div>${canManageSchool()?'<button class="btn-primary btn-sm" onclick="openSectionForm(null)">+ Add section</button>':''}</div>
      <div class="card-body">${dataTable('sec',{rows:list,caption:'Sections',placeholder:'Search section, strand or adviser…',search:s=>`${s.name} ${s.strand||''} grade ${s.grade} ${s.adviser?tName(s.adviser):''}`,
        filters:[gradeFilter,{k:'lvl',label:'Level / strand',opts:[['JHS','Junior High'],['STEM','STEM'],['ABM','ABM'],['HUMSS','HUMSS'],['TVL','TVL']],test:(s,v)=>v==='JHS'?s.level==='JHS':strandKey(s.strand).startsWith(v)},{k:'batch',label:'Batch',opts:[['morning','Morning'],['afternoon','Afternoon']],get:s=>s.batch},{k:'adv',label:'Adviser',opts:[['set','Adviser set'],['none','No adviser']],test:(s,v)=>!!s.adviser===(v==='set')}],
        cols:[{h:'Grade',v:s=>gradeChip(s.grade)},{h:'Section',v:s=>sectionChip(s)},{h:'Level / strand',v:s=>s.level==='SHS'?chip('strand',strandKey(s.strand),s.strand||'Senior High'):chip('strand','JHS','Junior High')},{h:'Batch',v:s=>batchChip(s.batch)},
          {h:'Homeroom adviser',v:s=>s.adviser?esc(tName(s.adviser)):'<span class="badge bg-warn">Not set</span>'},{h:'Students',cls:'n',v:s=>studs.filter(x=>x.sectionId===s.id).length},
          {h:'<span class="sr-only">Actions</span>',label:false,v:s=>`<div class="row-actions"><button class="btn-outline btn-sm" onclick="viewSectionTT(${s.id})">Program</button>${canEditSections()?`<button class="btn-outline btn-sm" onclick="openSectionForm(${s.id},true)">Rename</button>`:''}${canManageSchool()?`<button class="btn-outline btn-sm" onclick="openSectionForm(${s.id})">Edit</button>`:''}</div>`}]})}</div></div>`;
    }
    function renderStudents(){
      const isTeacher=currentUser().role==='teacher';
      const st=getStudents().filter(s=>isTeacher?mySectionIds().includes(s.sectionId):inMyBranch(s)).sort((a,b)=>a.lname.localeCompare(b.lname));
      const canEnroll=['registrar','branch'].includes(currentUser().role);
      document.getElementById('main-content').innerHTML=`
      <div class="card fade-up"><div class="card-header"><div><div class="card-title">${isTeacher?'Students in my classes':'Student records'}</div><div class="card-sub">${st.length} enrolled · S.Y. ${SY}</div></div>
        <div class="row-actions">${canEnroll?`<button class="btn-primary btn-sm" onclick="navigate('enroll')">+ Enroll student</button>`:''}<button class="btn-outline btn-sm" onclick="dtExport('stu','MTCGS_Students.csv')">Export shown (CSV)</button>${canRemoveStudents()?`<button class="btn-outline btn-sm" onclick="viewRemovedStudents()">Removed students</button>`:''}</div></div>
      <div class="card-body">${dataTable('stu',{rows:st,caption:'Students',placeholder:'Search name or LRN…',search:stuSearch,
        filters:[gradeFilter,sectionFilter(),{k:'strand',label:'Strand',opts:[['JHS','JHS'],['STEM','STEM'],['ABM','ABM'],['HUMSS','HUMSS'],['TVL','TVL']],get:s=>s.strand==='Arts & Design'?'TVL':s.strand},statFilter],
        rowAttr:s=>`onclick="openStudentDetail(${s.id})" tabindex="0"`,
        cols:[{h:'Student',v:stuName},{h:'Grade',v:s=>gradeChip(s.grade)},{h:'Section',v:s=>sectionChip(sectionById(s.sectionId))},{h:'Strand',v:s=>chip('strand',strandKey(s.strand==='JHS'?'':s.strand),s.strand||'JHS')},
          {h:'Voucher',v:s=>voucherChip(s.voucher,s.voucherStatus)},{h:'Discount',v:s=>s.discount&&s.discount!=='none'?discountChip(s.discount):'<span class="td-muted">—</span>'},
          ...(isTeacher?[]:[{h:'Balance',cls:'n',v:s=>s.excess?`<span style="color:var(--blue,#1E40AF)">+${peso(s.excess)}</span>`:`<strong>${peso(s.balance)}</strong>`},{h:'Status',v:acctBadge}]),
          {h:'<span class="sr-only">Actions</span>',label:false,v:s=>`<div class="row-actions"><button class="btn-icon" onclick="event.stopPropagation();openStudentDetail(${s.id})" title="View" aria-label="View ${esc(s.fname)} ${esc(s.lname)}">${ic('eye')}</button>${canRemoveStudents()?`<button class="btn-icon" style="color:var(--red)" onclick="event.stopPropagation();removeStudent(${s.id})" title="Remove" aria-label="Remove ${esc(s.fname)} ${esc(s.lname)}">${ic('trash')}</button>`:''}</div>`}],
        csv:{h:['LRN','Name','Grade','Section','Strand','Balance','Voucher','Voucher status','Discount'],v:s=>[s.lrn,`${s.lname}, ${s.fname}`,s.grade,s.section||'',s.strand,s.balance,s.voucher||'',s.voucherStatus||'',s.discount||'none']}})}</div></div>`;
    }
    function viewRemovedStudents(){
      const list=(DB.get('removed_students')||[]).filter(inMyBranch).slice().reverse();
      openView('Removed students',dataTable('rmv',{rows:list,caption:'Removed students',placeholder:'Search name, LRN, reason…',empty:'No students have been removed.',search:s=>`${s.lname} ${s.fname} ${s.lrn} ${(s.reasons||[]).join(' ')} ${s.removedBy}`,
        cols:[{h:'Student',v:s=>`<span class="td-bold">${esc(s.lname)}, ${esc(s.fname)}</span><div class="td-muted">LRN ${esc(s.lrn)} · Grade ${esc(s.grade)}</div>`},{h:'Reason',v:s=>(s.reasons||[]).map(esc).join('<br>')},
          {h:'Removed',v:s=>`<span class="td-muted">${esc(new Date(s.removedAt).toLocaleString('en-PH',{dateStyle:'medium',timeStyle:'short'}))}</span>`},{h:'By',v:s=>`${esc(s.removedBy)}<div>${roleChip(s.removedByRole)}</div>`},{h:'Guardian account',v:s=>s.guardianDeleted?'Deleted':'Kept'}]}),{noPrint:true});
    }

    document.addEventListener('visibilitychange',()=>{if(document.hidden&&currentPage==='enroll'&&document.getElementById('enroll-content')){captureEnrollStep();saveEnrollDraft()}});
    /* ── INIT ── */
    document.addEventListener('DOMContentLoaded',()=>{
      seedData();
      migrateData();
      seedSchool();
      upgradeData();
      migratePasswords();
      try{ensureDailySnapshots()}catch(e){console.error(e)}   /* finished days are saved even if nobody opens the cash page */
      a11yPass();
      showScreen('login-screen');
      /* Production: check session token here
         const token = sessionStorage.getItem('mtcgs_jwt');
         if(token) fetch('/api/auth/me',{headers:{Authorization:'Bearer '+token}}).then(r=>r.json()).then(user=>{if(user.id){SESSION.user=user;launchApp(user)}}) */
    });
    document.addEventListener('keydown',e=>{
      if(e.key==='Enter'&&document.getElementById('login-screen').classList.contains('active')) doLogin();
    });