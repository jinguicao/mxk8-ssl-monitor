import os
import ssl
import socket
import smtplib
import subprocess
import sys
import html
import math
from datetime import datetime, timezone
from datetime import timedelta
import json, re
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from email.utils import formatdate

DOMAINS = [
    "www.mxkpay.com", "img.mxkpay.com", "api.mxkpay.com",
    "www.mxk8us.com", "www.mxk8.com", "job.mxk8.com",
    "nacos.mxk8.com", "business.mxk8.com", "api.business.mxk8.com",
    "creator.mxk8.com", "api.creator.mxk8.com", "cards.mxk8.com",
    "img.mxk8.com", "api.mxk8.com", "www.mxk8creater.com",
    "user.mxkservice.com", "www.mengxiang1688.com",
    "ship.mxk8.com", "api.ship.mxk8.com",
]

RECIPIENT = os.getenv("ALERT_EMAIL_TO", "tim@mxk8.com")
ALERT_DAYS = 7
TIMEOUT = 12
BEIJING = timezone(timedelta(hours=8))


def get_certificate(host):
    """通过SNI读取服务器当前呈现的证书。"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    with socket.create_connection((host, 443), timeout=TIMEOUT) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)

    p = subprocess.run(
        ["openssl", "x509", "-inform", "DER", "-noout",
         "-enddate", "-issuer"],
        input=der, capture_output=True, check=True, timeout=12
    )

    fields = {}
    for line in p.stdout.decode("utf-8", errors="replace").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            fields[k.strip()] = v.strip()

    if "notAfter" not in fields:
        raise RuntimeError("无法解析证书到期时间")

    expiry = datetime.strptime(
        fields["notAfter"], "%b %d %H:%M:%S %Y %Z"
    ).replace(tzinfo=timezone.utc)

    return expiry, fields.get("issuer", "未知")


def verify_certificate(host):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=TIMEOUT) as raw:
        with ctx.wrap_socket(raw, server_hostname=host):
            pass


def check_domain(host, now):
    item = {
        "host": host,
        "expiry": None,
        "days": None,
        "issuer": None,
        "expired": False,
        "soon": False,
        "errors": [],
    }

    try:
        item["expiry"], item["issuer"] = get_certificate(host)
        seconds = (item["expiry"] - now).total_seconds()

        if seconds <= 0:
            item["expired"] = True
            item["days"] = math.floor(seconds / 86400)
            return item

        item["days"] = math.ceil(seconds / 86400)
        item["soon"] = seconds <= ALERT_DAYS * 86400

    except Exception as exc:
        item["errors"].append(
            f"证书获取失败：{type(exc).__name__}: {exc}"
        )
        return item

    try:
        verify_certificate(host)
    except Exception as exc:
        item["errors"].append(
            f"TLS证书链/主机名验证失败：{type(exc).__name__}: {exc}"
        )

    return item



def recipients(raw):
    out = {}
    for addr in re.split(r'[,;，；\s]+', raw.strip()):
        if not addr:
            continue
        if len(addr) > 254 or '..' in addr or not re.fullmatch(
                r"[a-zA-Z0-9_+%-]+(?:\.[a-zA-Z0-9_+%-]+)*@(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}", addr):
            raise ValueError('Invalid recipient')
        out.setdefault(addr.lower(), addr)
    if not 1 <= len(out) <= 50:
        raise ValueError('Expected 1-50 recipients')
    return list(out.values())


def status(item):
    if item["expired"]:
        return "已过期"
    if item["errors"]:
        return "检测异常"
    return "即将到期" if item["soon"] else "正常"


def build_email(results, now, test=False):
    stamp = now.astimezone(BEIJING).strftime('%Y-%m-%d %H:%M 北京时间')
    if test:
        return "MXK8 · SMTP 测试", "这是一封测试邮件。"+stamp, "<p>邮件通道测试 · "+stamp+"</p>"
    issues = sum(status(x) != '正常' for x in results)
    subject = f"MXK8 SSL 证书报告 · {issues} 项需关注 / 共 {len(results)} 项"
    lines = [subject, stamp, f"预警阈值 {ALERT_DAYS} 天"]
    rows = []
    for r in sorted(results, key=lambda x: (status(x)=='正常',x['days'] if x['days'] is not None else -999999)):
        expiry = r['expiry'].astimezone(BEIJING).strftime('%Y-%m-%d %H:%M') if r['expiry'] else '—'
        cells = [r['host'], status(r), expiry, str(r['days']) if r['days'] is not None else '—', '；'.join(r['errors'])]
        lines.append(' | '.join(cells))
        rows.append('<tr>'+''.join('<td style="padding:9px;border-bottom:1px solid #ddd">'+html.escape(x)+'</td>' for x in cells)+'</tr>')
    body = f'<h2 style="color:#00675b">{subject}</h2><p>{stamp} · 提前 {ALERT_DAYS} 天预警</p>'
    body += '<table><tr><th>域名</th><th>状态</th><th>到期时间（北京）</th><th>剩余天</th><th>异常</th></tr>'+''.join(rows)+'</table>'
    return subject, '\n'.join(lines), body


def send_one(addr, content):
    host = os.environ["SMTP_HOST"]
    port = int(os.getenv("SMTP_PORT") or "465")
    user = os.environ["SMTP_USER"]
    msg = EmailMessage()
    msg["From"] = os.getenv("SMTP_FROM") or user
    msg["To"] = addr
    msg["Date"] = formatdate(localtime=True)
    msg["Subject"] = content[0]
    msg.set_content(content[1])
    msg.add_alternative(content[2], subtype="html")
    context = ssl.create_default_context()
    client = smtplib.SMTP_SSL(host, port, timeout=20, context=context) if port == 465 else smtplib.SMTP(host, port, timeout=20)
    with client as server:
        if port != 465:
            server.starttls(context=context)
        server.login(user, os.environ["SMTP_PASSWORD"])
        if server.send_message(msg, to_addrs=[addr]):
            raise RuntimeError("SMTP rejected recipient")


def deliver(addresses, content):
    def send(address):
        try:
            send_one(address, content)
            return True
        except Exception:
            return False
    with ThreadPoolExecutor(max_workers=4) as pool:
        accepted = sum(pool.map(send, addresses))
    return dict(accepted=accepted, failed=len(addresses)-accepted)


def main():
    global ALERT_DAYS
    now = datetime.now(timezone.utc)
    cfg = json.loads(os.getenv("MONITOR_CONFIG") or '{}')
    ALERT_DAYS = int(cfg.get('days',7))
    mode = os.getenv('MODE') or 'scheduled'
    hosts = cfg.get('domains', DOMAINS)
    if not isinstance(hosts,list) or not 1 <= len(hosts) <= 100 or not 1 <= ALERT_DAYS <= 90:
        raise ValueError("Invalid settings")
    for host in hosts:
        if len(host)>253 or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', host):
            raise ValueError("Invalid host")
    if mode not in ('scheduled','check','report','test'):
        raise ValueError("Invalid mode")
    results = []
    if mode != 'test':
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(lambda host: check_domain(host, now), hosts))
    data = dict(version='4.1',at=now.isoformat(),mode=mode,days=ALERT_DAYS,results=results,mail={'state':'skipped'})
    should_send = mode in ('report','test') or (mode=='scheduled' and (
        cfg.get('notify','all')=='all' or any(status(r)!='正常' for r in results)))
    if should_send:
        try:
            addresses = recipients(RECIPIENT)
            sent = deliver(addresses, build_email(results, now, mode=='test'))
            data['mail'] = dict(state='failed' if sent['failed'] else 'accepted', **sent)
        except Exception:
            data['mail'] = dict(state='failed')
    with open('ssl-report.json','w',encoding='utf-8') as f:
        json.dump(data,f,ensure_ascii=False,default=lambda dt:dt.isoformat())
    print('Checked',len(results),'Mail:',data['mail'])
    return 1 if data['mail']['state']=='failed' else 0


if __name__ == '__main__':
    sys.exit(main())
