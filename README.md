# MXK8 SSL 证书监控 V4.1

默认按北京时间 10:00 和 15:00 检查 19 个网站。超过预警阈值且校验成功为正常。到期、临期、证书链及主机名异常均纳入报告。定时任务实际执行时间可能延迟。

保留现有 SMTP_HOST、SMTP_PORT、SMTP_USER、SMTP_PASSWORD、SMTP_FROM 仓库 Secrets。ALERT_EMAIL_TO 使用仓库 Secret 配置，支持 1 至 50 个邮箱，换行、逗号或分号分隔，去重后逐个发送。未设置时沿用此前的默认收件人。不要把收件人清单或密码提交到仓库。

Actions 手动运行时，check 只检查，report 检查并发送完整报告，test 只发测试邮件。SMTP 接受不代表最终送达。投递部分失败会标记工作流失败，请先检查计数再决定是否重试。

可使用仓库变量 SSL_CONFIG 配置 JSON，例如 {"days":7,"notify":"issues"}，notify 可选 all 或 issues，domains 为可选的域名数组。SSL_TIMES 可选 10、15 或 both。未配置时每次定时检查都发报告。工作流上传 ssl-report.json，保留 30 天。公开仓库的构建产物可能被他人下载，只监控可公开的域名。报告不包含收件地址或 SMTP 凭据。
