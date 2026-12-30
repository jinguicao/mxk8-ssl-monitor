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
browser_slots=threading.BoundedSemaphore(3)
def rendered(url):
    chrome=shutil.which('google-chrome')
    if not chrome:return ''
    with browser_slots,tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        try:
            r=subprocess.run([chrome,'--headless','--disable-gpu','--disable-extensions','--no-first-run','--user-data-dir='+tmp,'--virtual-time-budget=7500','--dump-dom',url],timeout=30,capture_output=True)
            doc=r.stdout.decode('utf8','replace')
            if r.returncode or len(doc)>12000000 or re.search('chrome-error:|ERR_CERT|privacy error|security-error|This site can.t be reached|NET::ERR_|captcha challenge|ERR_CONNECTION|ERR_NAME',doc,re.I):return ''
            return doc
        except Exception:return ''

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
                elif 'html' in typ:
                    raw=data.decode('utf-8','ignore')
                else:failures[task]=typ;return
            break
        except Exception as err:
            reason=str(getattr(err,'code',type(getattr(err,'reason',err)).__name__))
            if reason=='SSLCertVerificationError':
                print('TLS verification',url.split('/')[2],getattr(getattr(err,'reason',err),'verify_code',0))
                raw=rendered(url)
                if raw:break
            if attempt or reason not in ('TimeoutError','ConnectionResetError','502','503','504','408','RemoteDisconnected','gaierror'):
                failures[task]=reason;return
            time.sleep(3)
    try:
        if len(re.sub(r'(?is)<(script|style).*?</\1>|<[^>]*>','',raw).strip())<250 and '<script' in raw.lower():
            raw=rendered(url) or raw
        raw=re.sub(r'(?is)<(script|style|nav|footer|noscript|svg)\b.*?</\1>',' ',raw)
        raw=re.sub(r'(?i)</(?:p|tr|li|h[1-6]|div|article|section)>|<br[^>]*>', '\n',raw)
        lines=[' '.join(html.unescape(x).split()) for x in re.sub('<[^>]{1,1500}>',' ',raw).splitlines()]
        if sum(map(len,lines))<250 or re.search('unusual activity blocked|request blocked|access denied|just a moment|request rejected|verify you are human|page not found|enable javascript to continue',' '.join(lines)[:1200],re.I):failures[task]='short' if sum(map(len,lines))<250 else 'blocked';return
        hits={}
        for line in lines:
            if len(line)>1100 or not re.search(r'tax|wage base|filing|annual report|fee|withholding|contribution|franchise|premium',line,re.I): continue
            if not re.search(r'\$\s*\d|\d\s*%|effective|increas|decreas|new rate|chang|reduc|adjust|202[7-9]|203\d',line,re.I): continue
            hits[digest(line.lower())]=line[:360]
        return (st,k,url,list(hits.items())[:180])
    except Exception as err:failures[task]=str(getattr(err,'code',type(err).__name__));return
def scan():
    src=read('tax/sources.json')
    assert len(src)==50 and all(len(g)==3 and all(g) for g in src.values())
    tasks=[(st,k,u) for st,g in src.items() for k,a in enumerate(g) for u in a]
    orig=len(tasks)
    for code,links in read('tax/additional.json').items():
        for link in links:
            task=(code[:2],int(code[2]),link)
            if task not in tasks:tasks.append(task)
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
    pending=[]
    with ThreadPoolExecutor(16) as pool:
        for res in pool.map(verify,tasks):
            if not res:continue
            st,k,url,hits=res
            ident=digest(url); good.add((st,k));count+=1
            pages[ident]=[h for h,_ in hits]
            if ident not in old:continue
            for h,line in hits:
                if h not in old[ident] and (st,h) not in seen:
                    seen.add((st,h))
                    paired=re.search(r'from\s+(?:\$[\d,.]+|[\d,.]+%)\s+to\s+(?:\$[\d,.]+|[\d,.]+%)',line,re.I)
                    dated=re.search(r'effective\s+(?:on\s+)?[A-Z][a-z]+\.?\s+\d{1,2},?\s+20\d\d',line,re.I)
                    if not paired or not dated or re.search(r'propos|pending|would|if approved|draft|bill may|could',line,re.I):
                        pending.append([tasks.index((st,k,url)),h]);continue
                    changes.append([st,cats[k],line,url])
            if set(old[ident])-set(pages[ident]) and not (set(pages[ident])-set(old[ident])):pending.append([tasks.index((st,k,url)),'removed'])
    print('IL readable',[(i,len(pages.get(digest(t[2]),[]))) for i,t in enumerate(tasks) if t[:2]==('IL',1) and t not in failures])
    missing=[s+' '+cats[k] for s in src for k in range(3) if (s,k) not in good]
    print('Review count',len(pending))
    print('Original pages',sum(t not in failures for t in tasks[:orig]),'of',orig,'Errors',dict(collections.Counter(failures.values())))
    print('Pages',count,'of',len(tasks),'category gaps',len(missing),'signals',len(changes))
    print('Gaps:',','.join(missing))
    if E['GITHUB_EVENT_NAME']=='workflow_dispatch':
        print('PENDING',json.dumps(pending[:40]))
        print('CHECKFAIL',json.dumps({i:failures[t] for i,t in enumerate(tasks) if t in failures},separators=(',',':')))
        print('CHECKDIFF',json.dumps([[tasks.index((st,cats.index(cat),url)),digest(line.lower())] for st,cat,line,url in changes]))
        sys.exit(0) if E.get('DIAG')=='true' else None
    Path('packet.json').write_text(json.dumps(dict(pages=pages,review=pending,missing=missing,changes=changes,count=count,total=len(tasks),errors={i:failures[t] for i,t in enumerate(tasks) if t in failures},references=[[tasks.index((st,cats.index(cat),url)),digest(line.lower())] for st,cat,line,url in changes])))
def publish(state):
    path='https://api.github.com/repos/'+E['GITHUB_REPOSITORY']+'/contents/'+statefile
    hdr={'Authorization':'Bearer '+E['TOKEN'],'Content-Type':'application/json'}
    obj={'message':'Update daily public-source fingerprints '+today,'content':base64.b64encode(json.dumps(state,separators=(',',':')).encode()).decode(),'branch':'main'}
    if Path(statefile).exists():obj['sha']=json.load(urlopen(Request(path,headers=hdr),timeout=25))['sha']
    with urlopen(Request(path,data=json.dumps(obj).encode(),headers=hdr,method='PUT'),timeout=30) as r:json.load(r)
def deliver():
    data=read('packet.json');changes=data.pop('changes'); missing=data['missing']
    note=f"50 州 · 读取 {data['count']}/{data['total']} 个页面 · {len(changes)} 条含日期及新旧标准的线索"
    if data.get('review'):note+=' · 另有 '+str(len(data['review']))+' 条未核实差异，未列为调整'
    if missing:note+=' · 部分来源未完成'
    if not prev.get('pages'):note+=' · 首次建立基线'
    preview=E['GITHUB_EVENT_NAME']=='workflow_dispatch' and E.get('PREVIEW')=='true'
    title=('【云端测试】' if preview else '')+'美国企业税费日报｜'+today
    intro='对比州政府页面的税费相关文字。页面更新不代表政策已生效，金额和日期以官方原文为准。'
    body=title+'\n'+note+'\n'+intro+'\n'
    esc=html.escape
    content='<div style="max-width:840px;margin:auto;font:15px/1.6 Arial,sans-serif;color:#203841"><div style="background:#103f46;color:white;border-top:5px solid #32b89d;padding:20px">MXK8　/　'+title+'<br>'+note+'</div><p>'+intro+'</p>'
    if changes:
        content+='<table width="100%" cellpadding="7" cellspacing="0"><tr bgcolor="#dceeea"><th>州</th><th>项目及原文摘要</th><th>调整前</th><th>调整后</th><th>生效日</th><th>官方链接</th></tr>'
        for i,(st,cat,line,url) in enumerate(changes[:80]):
            pair=re.search(r'from\s+(\$?[\d,.]+%?)\s+to\s+(\$?[\d,.]+%?)',line,re.I)
            a,b=pair.groups() if pair else ('待核','待核')
            date=re.search(r'effective\s+(?:on\s+)?([A-Z][a-z]+\.?\s+\d{1,2},?\s+20\d\d)',line,re.I)
            d=date[1] if date else '待核'
            body+=f'{st} {cat} {line} {url}\n'
            content+='<tr bgcolor="'+('#f4f8f9' if i%2 else 'white')+'">'+''.join('<td>'+esc(x)+'</td>' for x in (st,cat+' · '+line,a,b,d))+'<td><a href="'+esc(url)+'">原文</a></td></tr>'
        content+='</table>'
        if len(changes)>80:
            content+='<p>更多线索见纯文本版本。</p>'
            for entry in changes[80:]:body+=' '.join(entry)+'\n'
    else:
        content+='<p>本轮没有同时满足复读一致、生效日期与新旧标准齐全的新增记录。</p>'
    if missing:
        gap='未能读取的类别（网络错误、页面失效或访问限制）：'+'、'.join(missing)
        content+='<p>'+esc(gap)+'</p>';body+=gap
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
            if str(parsed['To'])!=cfg['to'][0] or parsed['Cc'] or parsed['Bcc'] or note not in rich or title not in rich or rich.count('<a href=')!=min(len(changes),80) or (missing and gap not in rich) or not parsed.get_body(('plain',)):raise ValueError('preview validation')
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
    else:deliver()
except Exception as ex:
    print('::error::'+type(ex).__name__+' '+str(getattr(ex,'code','')))
    sys.exit(1)

