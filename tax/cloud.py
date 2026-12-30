import sys, os, json, re, hashlib, html, datetime, base64, ssl, smtplib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import urlopen,Request
from email.message import EmailMessage
from email.utils import parseaddr,formatdate,make_msgid
E=os.environ
today=str(datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8))).date())
live=E['GITHUB_EVENT_NAME']=='schedule' and today>='2027-01-01'
def read(path): return json.loads(Path(path).read_text(encoding='utf-8-sig'))
statefile='tax/status.json'
prev=read(statefile) if Path(statefile).exists() else {}
def digest(s): return hashlib.sha256(s.encode()).hexdigest()[:24]
if live and prev.get('sent')==today:
    print('Already delivered')
    sys.exit()
if not live and E['GITHUB_EVENT_NAME']=='schedule': sys.exit()
cats=['企业税','登记规费','雇主税']
import subprocess, time, collections
import tempfile,shutil,threading
browser_slots=threading.BoundedSemaphore(4)
def rendered(url):
    chrome=shutil.which('google-chrome')
    if not chrome:return ''
    with browser_slots,tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        try:
            r=subprocess.run([chrome,'--headless','--disable-gpu','--disable-extensions','--no-first-run','--user-data-dir='+tmp,'--virtual-time-budget=7500','--dump-dom',url],timeout=15,capture_output=True)
            doc=r.stdout.decode('utf8','replace')
            if r.returncode or len(doc)>12000000 or re.search('chrome-error:|ERR_CERT|privacy error|security-error|This site can.t be reached|NET::ERR_|captcha challenge|ERR_CONNECTION|ERR_NAME',doc,re.I):return ''
            return doc
        except Exception:return ''

contexts={}
rawhits={}
texts={}
failures={}
def fetch(task):
    st,k,url=task
    for attempt in range(2):
        try:
            with urlopen(Request(url,headers={'User-Agent':'MXK8 public state notice monitor/1.0'}),timeout=18) as r:
                if not r.url.startswith('https://'):failures[task]='insecure';return
                typ=r.headers.get_content_type()
                data=r.read(12000001)
                if len(data)>12000000:failures[task]='oversize';return
                if data.startswith(b'%PDF-'):
                    pdf=subprocess.run(['pdftotext','-f','1','-l','180','-layout','-','-'],input=data,capture_output=True,timeout=20)
                    if pdf.returncode:failures[task]='pdf';return
                    raw=pdf.stdout.decode('utf8','ignore')
                elif 'html' in typ or typ=='text/plain':
                    raw=data.decode('utf-8','ignore')
                else:failures[task]=typ;return
            break
        except Exception as err:
            reason=str(getattr(err,'code',type(getattr(err,'reason',err)).__name__))
            if reason=='SSLCertVerificationError':
                print('TLS verification',url.split('/')[2],getattr(getattr(err,'reason',err),'verify_code',0))
                raw=rendered(url) if getattr(err.reason,'verify_code',0)==20 else ''
                if raw:break
            if attempt or reason not in ('TimeoutError','ConnectionResetError','502','503','504','408','RemoteDisconnected','gaierror'):
                failures[task]=reason;return
            time.sleep(3)
    try:
        if len(re.sub(r'(?is)<(script|style).*?</\1>|<[^>]*>','',raw).strip())<250 and '<script' in raw.lower():
            raw=rendered(url) or raw
        raw=re.sub(r'(?is)<(script|style|nav|footer|noscript|svg)\b.*?</\1>',' ',raw)
        for table in re.findall(r'(?is)<table\b[^>]*>(.*?)</table>',raw):
            rows=[]
            for tr in re.findall(r'(?is)<tr\b[^>]*>(.*?)</tr>',table):
                cells=[' '.join(html.unescape(re.sub('<[^>]+>',' ',cell)).split()) for cell in re.findall(r'(?is)<t[dh]\b[^>]*>(.*?)</t[dh]>',tr)]
                if cells:rows.append(cells)
            if not rows:continue
            for row in rows[1:]:
                for cell in row:
                    if cell and re.search(r'\$|%',cell):contexts.setdefault((task,digest(cell.lower())),[]).append([rows[0],row])
        raw=re.sub(r'(?i)</(?:p|tr|li|h[1-6]|div|article|section)>|<br[^>]*>', '\n',raw)
        lines=[' '.join(html.unescape(x).split()) for x in re.sub('<[^>]{1,1500}>',' ',raw).splitlines()]
        if sum(map(len,lines))<250 or re.search('unusual activity blocked|request blocked|access denied|just a moment|request rejected|verify you are human|page not found|enable javascript to continue',' '.join(lines)[:1200],re.I):failures[task]='short' if sum(map(len,lines))<250 else 'blocked';return
        texts[task]=" ".join(lines)
        hits={}
        for line in lines:
            if len(line)>1100 or not re.search(r'tax|wage base|filing|annual report|fee|withholding|contribution|franchise|premium',line,re.I): continue
            if not re.search(r'\$\s*\d|\d\s*%|effective|increas|decreas|new rate|chang|reduc|adjust|202[7-9]|203\d',line,re.I): continue
            hits[digest(line.lower())]=line
        rawhits.setdefault(task,list(hits.items()))
        return (st,k,url,list(hits.items()))
    except Exception as err:failures[task]=str(getattr(err,'code',type(err).__name__));return
from urllib.parse import urlsplit
from decimal import Decimal
def proof(line):
    if re.search(r'\b(propos\w*|pending|would|may|draft|could|if|unless|bill|estimated|projected|repealed|expired|superseded|example)\b',line,re.I):return
    amounts=r'(?:\$[0-9,]+(?:\.\d+)?|\d+(?:\.\d+)?%)'
    pair=re.findall(r'\bfrom\s+('+amounts+r')\s+to\s+('+amounts+r')',line,re.I)
    date=re.findall(r'\beffective\s+(?:on\s+)?([A-Za-z]+\.?\s+\d{1,2},?\s+20\d\d)',line,re.I)
    if len(pair)!=1 or len(date)!=1:return
    a,b=pair[0]
    if a.endswith('%')!=b.endswith('%'):return
    def val(x):return Decimal(x.strip('$%').replace(',',''))
    if val(a)==val(b):return
    d=None
    for fmt in ('%B %d %Y','%b %d %Y'):
        try:d=datetime.datetime.strptime(date[0].replace('.','').replace(',',''),fmt).date()
        except ValueError:pass
    if not d or d.year<2027:return
    names=re.findall(r'\b(?:corporate (?:net )?income tax|franchise tax|sales (?:and use )?tax|taxable wage base|annual report (?:filing )?fee|articles of organization (?:filing )?fee|unemployment insurance tax|minimum tax|withholding tax)\b',line.lower())
    if len(set(names))!=1:return
    return names[0],val(a),val(b),a.endswith('%'),str(d),bool(re.search(r'\bLLC\b|limited liability compan',line,re.I))
def corroborate(results,old,tasks,rawhits):
    bykey=collections.defaultdict(list);records=[];approved=[];pending=[];done=set()
    for (st,k,url),hits in results.items():
        for h,line in hits:
            key=proof(line)
            if key:bykey[st,k,key].append((url,line))
    for task,allhits in rawhits.items():
        st,k,url=task
        prior=old.get(digest(url))
        if prior is None:continue
        seen=set()
        for h,line in allhits:
            if h in prior or h in seen:continue
            seen.add(h)
            key=proof(line)
            status='待人工核实'
            peers=[]
            if task not in results:status='复查失败或内容不一致'
            elif key:
                peers=[dict(url=u,text=t) for u,t in bykey[st,k,key] if urlsplit(u).hostname.removeprefix('www.')!=urlsplit(url).hostname.removeprefix('www.')]
                status='双来源一致' if peers else '缺少独立官方佐证'
            context=contexts.get((task,h),[])
            parallel=any(len(head)==len(row) and re.search('online',' '.join(head),re.I) and re.search('mail|in.person',' '.join(head),re.I) and not re.search(r'20\d\d|effective|before|after|new rate|prior',' '.join(head+row),re.I) for head,row in context)
            if parallel and not key:status='同表不同办理渠道，非新旧标准'
            records.append(dict(state=st,category=cats[k],url=url,text=line,hash=h,status=status,corroboration=peers,table=context[:3]))
            if parallel and not key:continue
            if not peers:pending.append([tasks.index(task),h]);continue
            if (st,k,key) not in done:
                approved.append([st,cats[k],line,url,peers[0]['url']])
                done.add((st,k,key))
        if task in results:
            for h in set(prior)-{h for h,_ in allhits}:
                records.append(dict(state=st,category=cats[k],url=url,hash=h,text=None,status='原条目移除，按指纹查前次快照'))
                pending.append([tasks.index(task),h])
    return records,approved,pending
def archive():
    target='tax/evidence/'+E['GITHUB_RUN_ID']+'-'+E['GITHUB_RUN_ATTEMPT']+'.json'
    url='https://api.github.com/repos/'+E['GITHUB_REPOSITORY']+'/contents/'+target
    obj={'message':'Archive encrypted source checks '+today,'branch':'main','content':base64.b64encode(Path('sealed.json').read_bytes()).decode()}
    req=Request(url,data=json.dumps(obj).encode(),headers={'Authorization':'Bearer '+E['TOKEN'],'Content-Type':'application/json'},method='PUT')
    with urlopen(req,timeout=45) as r:assert r.status==201
    print('Archive saved',target)
def selftest():
    a='Effective January 1, 2027 the annual report fee for LLCs increases from $75 to $100.'
    assert proof(a) and not proof('Proposed '+a) and not proof(a.replace('January','February').replace('1,','31,'))
    tasks=[('IL',1,'https://a.example/'),('IL',1,'https://b.example/')]
    raw={t:[(digest(a),a)] for t in tasks}
    old={digest(t[2]):[] for t in tasks}
    assert len(corroborate(raw,old,tasks,raw)[1])==1
    assert not corroborate({tasks[0]:raw[tasks[0]]},old,tasks,raw)[1]
    b=a.replace('$100','$110')
    raw[tasks[1]]=[(digest(b),b)]
    assert not corroborate(raw,old,tasks,raw)[1]
    print('Verification checks passed')

def scan():
    selftest()
    src=read('tax/sources.json')
    assert len(src)==50 and all(len(g)==3 and all(g) for g in src.values())
    tasks=[(st,k,u) for st,g in src.items() for k,a in enumerate(g) for u in a]
    orig=len(tasks)
    for code,links in read('tax/additional.json').items():
        for link in links:
            task=(code[:2],int(code[2]),link)
            if task not in tasks:tasks.append(task)
    routes=read('tax/routes.json')
    assert len(routes)==105
    for index,route in routes.items():
        st,k,origin=tasks[int(index)]
        for u in route['urls']:
            assert u.startswith('https://')
            if (st,k,u) not in tasks:tasks.append((st,k,u))
    old=prev.get('pages',{}); pages=old.copy();changes=[];good=set();seen=set();count=0
    import unicodedata
    def norm(x):return ' '.join(unicodedata.normalize('NFKC',x).lower().split())
    def verify(task):
        first=fetch(task)
        if not first:return
        st,k,url,hits=first
        prior=old.get(digest(url))
        if prior is None or set(prior)=={h for h,_ in hits}:return first
        time.sleep(2)
        second=fetch(task)
        if not second or {norm(x) for _,x in second[3]}!={norm(x) for _,x in hits}:
            failures[task]='unstable';return
        return first
    results={}
    with ThreadPoolExecutor(16) as pool:
        for res in pool.map(verify,tasks):
            if not res:continue
            st,k,url,hits=res
            ident=digest(url); good.add((st,k));count+=1
            pages[ident]=[h for h,_ in hits]
            results[st,k,url]=hits
    records,changes,pending=corroborate(results,old,tasks,rawhits)
    fallback=[]
    for index,route in routes.items():
        task=tasks[int(index)]
        st,k,origin=task
        candidates=[]
        for u in route['urls']:
            other=(st,k,u)
            if other not in results or u==origin:continue
            body=texts[other]
            match=re.search(route['terms'],body,re.I)
            if not match:continue
            candidates.append(dict(url=u,excerpt=body[max(0,match.start()-70):match.end()+140],index=tasks.index(other)))
        fallback.append(dict(index=int(index),state=st,topic=route['topic'],source=origin,error=failures.get(task),candidates=candidates))
    stats=[sum(not x['error'] for x in fallback),sum(bool(x['error'] and x['candidates']) for x in fallback),sum(bool(x['error'] and not x['candidates']) for x in fallback)]
    print('Fallback stats',stats,'unmatched',[x['index'] for x in fallback if x['error'] and not x['candidates']])
    evidence=dict(fallback=fallback,day=today,run=E['GITHUB_RUN_ID'],time=datetime.datetime.now(datetime.timezone.utc).isoformat(),records=records,sources=[dict(index=i,state=t[0],category=cats[t[1]],url=t[2],error=failures.get(t),hits=rawhits.get(t,[])) for i,t in enumerate(tasks)])
    Path('evidence.json').write_text(json.dumps(evidence,ensure_ascii=False))
    print('Evidence rows',len(records))
    print('IL readable',[(i,len(pages.get(digest(t[2]),[]))) for i,t in enumerate(tasks) if t[:2]==('IL',1) and t not in failures])
    missing=[s+' '+cats[k] for s in src for k in range(3) if (s,k) not in good]
    print('Review count',len(pending))
    print('Original pages',sum(t not in failures for t in tasks[:orig]),'of',orig,'Errors',dict(collections.Counter(failures.values())))
    print('Pages',count,'of',len(tasks),'category gaps',len(missing),'signals',len(changes))
    print('Gaps:',','.join(missing))
    if E['GITHUB_EVENT_NAME']=='workflow_dispatch':
        print('PENDING',json.dumps(pending[:40]))
        print('CHECKFAIL',json.dumps({i:failures[t] for i,t in enumerate(tasks) if t in failures},separators=(',',':')))
        print('CHECKDIFF',json.dumps([[tasks.index((st,cats.index(cat),url)),digest(line.lower())] for st,cat,line,url,peer in changes]))
        sys.exit(0) if E.get('DIAG')=='true' else None
    Path('packet.json').write_text(json.dumps(dict(routeStats=stats,pages=pages,review=pending,missing=missing,changes=changes,count=count,total=len(tasks),errors={i:failures[t] for i,t in enumerate(tasks) if t in failures},references=[[tasks.index((st,cats.index(cat),url)),digest(line.lower())] for st,cat,line,url,peer in changes])))
def publish(state):
    path='https://api.github.com/repos/'+E['GITHUB_REPOSITORY']+'/contents/'+statefile
    hdr={'Authorization':'Bearer '+E['TOKEN'],'Content-Type':'application/json'}
    obj={'message':'Update daily public-source fingerprints '+today,'content':base64.b64encode(json.dumps(state,separators=(',',':')).encode()).decode(),'branch':'main'}
    if Path(statefile).exists():obj['sha']=json.load(urlopen(Request(path,headers=hdr),timeout=25))['sha']
    with urlopen(Request(path,data=json.dumps(obj).encode(),headers=hdr,method='PUT'),timeout=30) as r:json.load(r)
def deliver():
    data=read('packet.json');changes=data.pop('changes'); missing=data['missing']
    note=f"50 州 · 读取 {data['count']}/{data['total']} 个页面 · {len(changes)} 条双来源一致的调整"
    if data.get('review'):note+=' · 另有 '+str(len(data['review']))+' 条未核实差异，未列为调整'
    if missing:note+=' · 部分来源未完成'
    if not prev.get('pages'):note+=' · 首次建立基线'
    preview=E['GITHUB_EVENT_NAME']=='workflow_dispatch' and E.get('PREVIEW')=='true'
    title=('【云端测试】' if preview else '')+'美国企业税费日报｜'+today
    intro='同州两处不同官方域名的项目、金额和生效日期一致才列入明细。未通过核验的记录已加密留存。'
    body=title+'\n'+note+'\n'+intro+'\n'
    esc=html.escape
    content='<div style="max-width:840px;margin:auto;font:15px/1.6 Arial,sans-serif;color:#203841"><div style="background:#103f46;color:white;border-top:5px solid #32b89d;padding:20px">MXK8　/　'+title+'<br>'+note+'</div><p>'+intro+'</p>'
    if changes:
        content+='<table width="100%" cellpadding="7" cellspacing="0"><tr bgcolor="#dceeea"><th>州</th><th>项目及原文摘要</th><th>调整前</th><th>调整后</th><th>生效日</th><th>官方链接</th></tr>'
        for i,(st,cat,line,url,peer) in enumerate(changes[:80]):
            pair=re.search(r'from\s+(\$?[\d,.]+%?)\s+to\s+(\$?[\d,.]+%?)',line,re.I)
            a,b=pair.groups() if pair else ('待核','待核')
            date=re.search(r'effective\s+(?:on\s+)?([A-Z][a-z]+\.?\s+\d{1,2},?\s+20\d\d)',line,re.I)
            d=date[1] if date else '待核'
            body+=f'{st} {cat} {line} {url} {peer}\n'
            content+='<tr bgcolor="'+('#f4f8f9' if i%2 else 'white')+'">'+''.join('<td>'+esc(x)+'</td>' for x in (st,cat+' · '+line,a,b,d))+'<td><a href="'+esc(url)+'">原文</a> · <a href="'+esc(peer)+'">佐证</a></td></tr>'
        content+='</table>'
        if len(changes)>80:
            content+='<p>更多线索见纯文本版本。</p>'
            for entry in changes[80:]:body+=' '.join(entry)+'\n'
    else:
        content+='<p>本轮没有通过双来源一致性核验的新增记录。</p>'
    if missing:
        gap='未能读取的类别（网络错误、页面失效或访问限制）：'+'、'.join(missing)
        content+='<p>'+esc(gap)+'</p>';body+=gap
    extra_links=0
    if data.get('routeStats'):
        direct,related,unresolved=data['routeStats']
        info=f'上次失败的 105 个网址中，原址本轮可读 {direct} 个，找到可读且正文匹配主题的其他官方入口 {related} 个，其余 {unresolved} 个仍待补充。备用入口仅提供相关信息，未必包含原网页的全部内容。'
        content+='<h3>来源复测</h3><p>'+info+'</p>'
        body+='\n'+info+'\n'
        if preview:
            audit=read('evidence.json')['fallback']
            examples=[];used=set()
            for x in audit:
                if x['error'] and x['candidates'] and x['state'] not in used:
                    used.add(x['state']);examples.append(x)
            if examples:
                content+='<table width="100%" cellpadding="7" cellspacing="0"><tr bgcolor="#dceeea"><th>州</th><th>核对主题</th><th>备用官方链接（节选）</th></tr>'
                for x in examples[:8]:
                    u=x['candidates'][0]['url']
                    content+='<tr><td>'+esc(x['state'])+'</td><td>'+esc(x['topic'])+'</td><td><a href="'+esc(u)+'">'+esc(urlsplit(u).hostname)+'</a></td></tr>'
                    body+=x['state']+' '+x['topic']+' '+u+'\n'
                    extra_links+=1
                content+='</table>'
            unresolved_topics=sorted(set(x['state']+' '+x['topic'] for x in audit if x['error'] and not x['candidates']))
            if unresolved_topics:
                remark='仍需补查：'+'、'.join(unresolved_topics)
                content+='<p>'+esc(remark)+'</p>';body+=remark+'\n'
    if preview and json.loads(E['PREVIEWCFG']).get('notes'):
        checks=json.loads(E['PREVIEWCFG']).get('notes',[])
        content+='<h3>专项核对（非新增调价）</h3>'
        body+='\n专项核对（非新增调价）\n'
        for name,desc,link in checks:
            content+='<p><b>'+esc(name)+'</b><br>'+esc(desc)+' <a href="'+esc(link)+'">官方依据</a></p>'
            body+=name+' '+desc+' '+link+'\n'
            extra_links+=1
    cfg=json.loads(E['PREVIEWCFG' if preview else 'MAILCFG'])
    if preview:
        import time
        if live or E['GITHUB_RUN_ATTEMPT']!='1' or len(cfg['to'])!=1 or cfg['cc'] or time.time()>cfg['until']:raise ValueError('invalid preview')
    user=E['USERNAME'].strip();sender=parseaddr(E['SENDER'] or user)[1]
    if E['HOST'].strip().lower()!='smtp.qq.com' or sender.lower()!=cfg['expected'] or user.lower() not in (sender.lower(),sender.split('@')[0]):raise ValueError('configuration')
    m=EmailMessage();m['From']=sender;m['To']=', '.join(cfg['to'])
    if cfg['cc']:m['Cc']=', '.join(cfg['cc'])
    m['Subject']=title;m['Date']=formatdate(localtime=True);m['Message-ID']=make_msgid(domain='qq.com')
    m.set_content(body,cte='base64');m.add_alternative(content+'</div>',subtype='html',cte='base64')
    port=int(E['PORT'] or 465);ctx=ssl.create_default_context()
    if port not in (465,587):raise ValueError('port')
    data.update(day=today,signals=len(changes),sent=prev.get('sent',''),run=E['GITHUB_RUN_ID'])
    with (smtplib.SMTP_SSL('smtp.qq.com',port,timeout=30,context=ctx) if port==465 else smtplib.SMTP('smtp.qq.com',port,timeout=30)) as s:
        if port==587:s.starttls(context=ctx)
        s.login(user,E['PASSWORD'])
        print('SMTP validated')
        if preview:
            from email.parser import BytesParser
            from email.policy import default
            parsed=BytesParser(policy=default).parsebytes(m.as_bytes())
            rich=parsed.get_body(('html',)).get_content()
            if str(parsed['To'])!=cfg['to'][0] or parsed['Cc'] or parsed['Bcc'] or note not in rich or title not in rich or rich.count('<a href=')!=extra_links+2*min(len(changes),80) or (missing and gap not in rich) or not parsed.get_body(('plain',)):raise ValueError('preview validation')
            print('MIME checked: HTML + text, recipients=1 cc=0, rows=',min(len(changes),80))
            if s.send_message(m,from_addr=sender,to_addrs=cfg['to']):raise ValueError('delivery')
            print('Preview SMTP accepted')
            return
        if live and cfg['to']:
            if prev.get('attempt')==today:raise ValueError('ambiguous prior delivery')
            publish(dict(prev,attempt=today))
            if s.send_message(m,from_addr=sender,to_addrs=cfg['to']+cfg['cc']):raise ValueError('partial delivery')
            data['sent']=today
            print('SMTP accepted')
    if live or not prev.get('pages') or today<'2027-01-01':publish(data)
try:
    if sys.argv[1]=='scan':scan()
    elif sys.argv[1]=='archive':archive()
    else:deliver()
except Exception as ex:
    print('::error::'+type(ex).__name__+' '+str(getattr(ex,'code','')))
    sys.exit(1)


