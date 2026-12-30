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


MAIL_COLORS = {
    "已过期": ("#be3039", "#ffeded"),
    "即将到期": ("#9a6205", "#fff4ce"),
    "检测异常": ("#b94e0b", "#fff0e3"),
    "正常": ("#05775e", "#e2f7ef"),
}
MAIL_TABLE = 'width="100%" cellpadding="0" cellspacing="0" border="0"'
MAIL_CELL = 'padding:11px 14px;border-bottom:1px solid #e6ecf3;'


def expiry_text(item):
    if not item["expiry"]:
        return "未获取", ""
    stamp = item["expiry"].astimezone(BEIJING).strftime("%Y-%m-%d %H:%M")
    days = item["days"]
    if days is None:
        return stamp, ""
    if item["expired"]:
        return stamp, f"已过期 {abs(days)} 天" if days else "刚刚过期"
    return stamp, f"剩余 {days} 天"


def error_label(reason):
    if "gaierror" in reason:
        return "DNS 解析失败"
    if "ConnectionRefusedError" in reason:
        return "连接被拒绝"
    if "TimeoutError" in reason or "timed out" in reason:
        return "连接超时"
    if "验证失败" in reason:
        return "TLS 验证失败"
    if "SSLError" in reason:
        return "TLS 握手异常"
    return "证书获取异常"


def certificate_table(items, color, tint):
    head = 'padding:9px 14px;font-size:12px;font-weight:normal;color:#50637b;'
    rows = []
    for item in items:
        expiry, duration = expiry_text(item)
        rows.append(f"""
        <tr>
          <td style="{MAIL_CELL}font-weight:600;word-break:break-all;">{html.escape(item['host'])}</td>
          <td style="{MAIL_CELL}color:#455973;">{expiry}<span class="on-phone" style="display:none;mso-hide:all;"> 到期</span></td>
          <td align="right" style="{MAIL_CELL}">
            <span style="display:inline-block;padding:3px 9px;border-radius:5px;background:{tint};color:{color};font-size:13px;font-weight:600;">{duration}</span>
          </td>
        </tr>""")
    return f"""
    <table {MAIL_TABLE} class="cert" style="table-layout:fixed;border-collapse:collapse;font-size:14px;line-height:20px;">
      <thead><tr bgcolor="#f3f6fa">
        <th scope="col" align="left" width="42%" style="{head}">域名</th>
        <th scope="col" align="left" width="33%" style="{head}">到期时间（北京）</th>
        <th scope="col" align="right" width="25%" style="{head}">有效期状态</th>
      </tr></thead>
      <tbody>{''.join(rows)}</tbody>
    </table>"""


def error_table(items, color, tint):
    # Group only identical diagnostics. A failed verification may still have a known expiry.
    groups = {}
    for item in items:
        groups.setdefault(tuple(item["errors"]), []).append(item)
    rows = []
    for errors, members in groups.items():
        raw = "；".join(errors)
        domains = []
        for item in members:
            name = html.escape(item["host"])
            if item["expiry"]:
                expiry, duration = expiry_text(item)
                name += f' <span style="font-weight:400;color:#50637b;">（{expiry} 到期，{duration}）</span>'
            domains.append(f'<span class="domain" style="display:inline-block;min-width:31%;max-width:100%;margin-right:7px;overflow-wrap:anywhere;word-wrap:break-word;">{name}</span>')
        rows.append(f"""
        <tr><td style="padding:15px 16px;border-bottom:1px solid #e6ecf3;">
          <span style="display:inline-block;background:{tint};color:{color};font-weight:600;font-size:13px;padding:3px 9px;border-radius:5px;">{error_label(raw)}</span>
          <span style="font-size:13px;color:#52667e;"> &nbsp; {len(members)} 个域名</span>
          <div style="margin-top:7px;font-weight:600;line-height:25px;">{' '.join(domains)}</div>
          <div style="margin-top:5px;color:#576b83;font-size:12px;line-height:18px;overflow-wrap:anywhere;word-wrap:break-word;">{html.escape(raw)}</div>
        </td></tr>""")
    return f"""
    <table {MAIL_TABLE} role="presentation" style="table-layout:fixed;border-collapse:collapse;background:#f8fafd;font-size:14px;line-height:20px;">
      {''.join(rows)}
    </table>"""


def build_email(results, now, test=False):
    stamp = now.astimezone(BEIJING).strftime('%Y-%m-%d %H:%M 北京时间')
    if test:
        return "MXK8 · SMTP 测试", "这是一封测试邮件。"+stamp, "<p>邮件通道测试 · "+stamp+"</p>"

    groups = {label: [] for label in MAIL_COLORS}
    for item in results:
        groups[status(item)].append(item)
    issues = len(results) - len(groups["正常"])
    subject = f"MXK8 SSL 证书报告 · {issues} 项需关注 / 共 {len(results)} 项"
    summary = f"共检测 {len(results)} 个域名，" + (f"{issues} 个需关注" if issues else "全部正常")
    threshold = f"提前 {ALERT_DAYS} 天预警"
    counts = "  |  ".join(f"{label} {len(items)}" for label, items in groups.items())
    lines = [subject, f"{stamp} · {threshold}", counts]
    stats, sections = [], []
    for label, items in groups.items():
        color, tint = MAIL_COLORS[label]
        border = 'border-left:1px solid #e2e9f1;' if stats else ''
        stats.append(f"""
        <td width="25%" align="center" style="{border}font-size:13px;color:#435770;line-height:21px;">
          <div style="color:{color};font-size:28px;font-weight:700;line-height:35px;">{len(items)}</div>
          {label}
        </td>""")
        if not items:
            continue
        items.sort(key=lambda x: (x["expiry"] is None, x["expiry"], x["host"]))
        lines.extend(["", f"{label}（{len(items)}）"])
        for item in items:
            expiry, duration = expiry_text(item)
            cells = [item["host"], f"到期时间 {expiry}", duration, "；".join(item["errors"])]
            lines.append(" | ".join(filter(None, cells)))
        table = error_table if label == "检测异常" else certificate_table
        sections.append(f"""
        <tr><td class="pad" style="padding:24px 28px 0;">
          <h2 style="margin:0 0 12px;color:#142e4d;font-size:17px;line-height:22px;border-left:4px solid {color};padding-left:10px;">
            {label} <span style="font-size:14px;color:{color};">&nbsp;{len(items)}</span>
          </h2>
          {table(items, color, tint)}
        </td></tr>""")

    note = "所有时间均为北京时间。"
    if groups["检测异常"]:
        note += "检测异常表示证书获取或验证失败，无法据此判断证书已过期。"
    lines.extend(["", note])
    body = f"""<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{subject}</title>
<style>
  @media only screen and (max-width:540px) {{
    .outer {{ padding:0!important; }}
    .pad {{ padding-left:14px!important;padding-right:14px!important; }}
    .cert td,.cert th {{ padding:9px 4px!important;font-size:12px!important; }}
    .cert span {{ padding:3px 4px!important;font-size:12px!important; }}
  }}
  @media only screen and (max-width:420px) {{
    .cert,.cert tbody,.cert tr,.domain {{ display:block!important; }}
    .cert thead {{ display:none; }}
    .cert tr {{ padding:10px 0;border-bottom:1px solid #e6ecf3; }}
    .cert td {{ display:inline-block;padding:0!important;border:0!important;vertical-align:middle; }}
    .cert td:first-child {{ display:block;margin-bottom:4px;font-size:14px!important; }}
    .cert td:nth-child(2) {{ width:59%; }}
    .cert td:last-child {{ width:38%; }}
    .cert .on-phone {{ display:inline!important;padding:0!important; }}
  }}
</style>
</head>
<body style="margin:0;padding:0;background:#eef3f9;">
<table {MAIL_TABLE} role="presentation" bgcolor="#eef3f9" style="font-family:Arial,'Microsoft YaHei','PingFang SC',sans-serif;color:#192f4a;">
<tr><td align="center" class="outer" style="padding:26px 12px;">
<!--[if mso]><table width="760" role="presentation" cellpadding="0" cellspacing="0" border="0"><tr><td><![endif]-->
<table {MAIL_TABLE} role="presentation" bgcolor="#ffffff" align="center" style="max-width:760px;border:1px solid #dce5ef;border-radius:14px;overflow:hidden;text-align:left;">
  <tr><td class="pad" bgcolor="#142f53" style="padding:23px 28px 25px;color:#ffffff;">
    <table {MAIL_TABLE} role="presentation"><tr>
      <td style="color:#ffffff;font-size:23px;font-style:italic;font-weight:900;letter-spacing:-1px;">MXK<span style="color:#5be0cc;">8</span></td>
      <td align="right" style="color:#cfdeef;font-size:13px;">{stamp}</td>
    </tr></table>
    <h1 style="font-size:25px;line-height:34px;margin:20px 0 8px;color:#ffffff;">SSL 证书监控报告</h1>
    <table {MAIL_TABLE} role="presentation"><tr>
      <td style="font-size:14px;line-height:22px;color:#ebf3ff;">{summary}</td>
      <td align="right" style="font-size:13px;color:#cfdeef;">{threshold}</td>
    </tr></table>
  </td></tr>
  <tr><td style="padding:19px 0;border-bottom:1px solid #e1e9f2;">
    <table {MAIL_TABLE} role="presentation"><tr>{''.join(stats)}</tr></table>
  </td></tr>
  {''.join(sections)}
  <tr><td class="pad" style="padding:20px 28px 23px;color:#566b82;font-size:12px;line-height:20px;">
    {note}
  </td></tr>
</table>
<!--[if mso]></td></tr></table><![endif]-->
</td></tr></table>
</body></html>"""
    return subject, "\n".join(lines), body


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
